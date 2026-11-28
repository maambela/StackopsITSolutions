[CmdletBinding()]
param(
    [string]$ArchivePath = 'D:/PrivateArchive/stackctrl-company1',
    [switch]$Once
)

# Version 1 publishes immutable gzip segments and ends each table with a zero-row segment.
# Use file metadata for sizes and throttle decompression for exact row counts.
$ErrorActionPreference = 'Stop'
$share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete

function Get-FooterCount([byte[]]$Bytes, [int]$Length, [int]$PageSize) {
    $tail = [Text.Encoding]::UTF8.GetString($Bytes, 0, $Length).TrimEnd([char[]]"`r`n")
    $footer = $tail.Substring($tail.LastIndexOf("`n") + 1) | ConvertFrom-Json
    if ($null -eq $footer.count -or $footer.count -is [string] -or
        $footer.count -lt 0 -or $footer.count -gt $PageSize -or
        [long]$footer.count -ne $footer.count -or $footer.digest -cnotmatch '^[a-f0-9]{64}$') {
        throw 'Checkpoint footer is unavailable.'
    }
    return [long]$footer.count
}

function Read-SmallFooter($Part) {
    $file = [IO.File]::Open($Part.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try {
        $zip = [IO.Compression.GZipStream]::new($file, [IO.Compression.CompressionMode]::Decompress, $true)
        try {
            $bytes = [byte[]]::new(2048)
            $length = 0
            while ($length -lt $bytes.Length) {
                $read = $zip.Read($bytes, $length, $bytes.Length - $length)
                if ($read -eq 0) { return Get-FooterCount $bytes $length $Part.Table.PageSize }
                $length += $read
            }
            # A very small gzip file can still contain a large, repetitive data page.
            return $null
        } finally { $zip.Dispose() }
    } finally { $file.Dispose() }
}

function Add-FooterCount($Progress, $Part, [long]$Count) {
    $Progress.KnownRows += $Count
    $Progress.CountedFiles++
    if ($Count -eq 0) { $Part.Table.Done = $true }
}

function Read-GzipInputSize([string]$Path, [byte[]]$Buffer) {
    $file = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try {
        # The producer writes one gzip stream. ISIZE is the input size modulo 2^32.
        $null = $file.Seek(-4, [IO.SeekOrigin]::End)
        if ($file.Read($Buffer, 0, 4) -ne 4) { throw 'Incomplete gzip size trailer.' }
        return [long][BitConverter]::ToUInt32($Buffer, 0)
    } finally {
        $file.Dispose()
    }
}

function Find-SealedParts($Progress, $Tables, [bool]$ReadFooters, [bool]$MeasureRate) {
    foreach ($table in $Tables) {
        if ($table.Done -and $ReadFooters) { continue }
        while ($true) {
            $path = Join-Path $table.Path ('{0:D9}.ndjson.gz' -f $table.Files)
            $file = [IO.FileInfo]::new($path)
            if (!$file.Exists) { break }
            $table.Files++
            $table.Bytes += $file.Length
            $table.LastSeal = $file.LastWriteTimeUtc
            if ($MeasureRate) {
                try { $Progress.InputBytes += Read-GzipInputSize $path $Progress.SizeTrailer }
                catch { $Progress.UnreadableSizes++ }
            }
            if (!$ReadFooters) { continue }
            $Progress.RowUpperBound += $table.PageSize
            $part = @{ Path = $path; Table = $table }
            if ($file.Length -le 1024) {
                try {
                    $count = Read-SmallFooter $part
                    if ($null -ne $count) {
                        Add-FooterCount $Progress $part $count
                        $Progress.RowUpperBound -= $table.PageSize - $count
                        if ($table.Done) { break }
                        continue
                    }
                } catch { # The bounded reader below can retry after a transient file error.
                }
            }
            $Progress.Pending.Enqueue($part)
        }
    }
}

function Close-FooterReader($Progress) {
    if ($null -ne $Progress.Reader) {
        $Progress.Reader.Zip.Dispose()
        $Progress.Reader.File.Dispose()
        $Progress.Reader = $null
    }
}

function Read-PendingFooters($Progress) {
    $budget = [Diagnostics.Stopwatch]::StartNew()
    $bytesRead = 0L
    while (($Progress.Reader -or $Progress.Pending.Count) -and
           $budget.ElapsedMilliseconds -lt 300 -and $bytesRead -lt 16MB) {
        try {
            if (!$Progress.Reader) {
                $part = $Progress.Pending.Dequeue()
                $file = [IO.File]::Open($part.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
                try {
                    $zip = [IO.Compression.GZipStream]::new($file, [IO.Compression.CompressionMode]::Decompress, $true)
                    $Progress.Reader = @{ Part = $part; File = $file; Zip = $zip; TailLength = 0 }
                } catch { $file.Dispose(); throw }
            }
            $reader = $Progress.Reader
            $read = $reader.Zip.Read($Progress.Buffer, 0, $Progress.Buffer.Length)
            if ($read -eq 0) {
                $count = Get-FooterCount $Progress.Tail $reader.TailLength $reader.Part.Table.PageSize
                Add-FooterCount $Progress $reader.Part $count
                $Progress.RowUpperBound -= $reader.Part.Table.PageSize - $count
                Close-FooterReader $Progress
                continue
            }
            $bytesRead += $read
            $copy = [Math]::Min($read, $Progress.Tail.Length)
            $keep = [Math]::Min($reader.TailLength, $Progress.Tail.Length - $copy)
            [Buffer]::BlockCopy($Progress.Tail, $reader.TailLength - $keep, $Progress.Tail, 0, $keep)
            [Buffer]::BlockCopy($Progress.Buffer, $read - $copy, $Progress.Tail, $keep, $copy)
            $reader.TailLength = $keep + $copy
        } catch {
            $Progress.UnreadableFooters++
            Close-FooterReader $Progress
        }
    }
}

function Get-Forecast($Tables, [long]$ObservedFiles) {
    $pending = @($Tables | Where-Object { !$_.Done })
    $finished = @($Tables | Where-Object { $_.Done -and $_.Files -gt 1 })
    $minimum = $ObservedFiles + $pending.Count
    $forecast = @{ MinFiles = $minimum; Files = $null; RemainingBytes = $null; Exact = $false }
    if ($pending.Count -eq 0) {
        $forecast.Files = $minimum
        $forecast.RemainingBytes = 0
        $forecast.Exact = $true
        return $forecast
    }
    $nonEmptyPending = @($pending | Where-Object { !$_.KnownEmpty })
    if ($finished.Count -lt 3 -and $nonEmptyPending.Count -gt 0) { return $forecast }
    $forecast.Files = $minimum
    $forecast.Exact = $nonEmptyPending.Count -eq 0
    $remainingBytes = 0.0
    $bytesForecastUsable = $true
    foreach ($table in $nonEmptyPending) {
        $peers = @($finished | Where-Object { $_.PageSize -eq $table.PageSize })
        if ($peers.Count -lt 2) { $peers = $finished }
        $avgFiles = ($peers | ForEach-Object { $_.Files } | Measure-Object -Average).Average
        $avgBytes = ($peers | ForEach-Object { $_.Bytes } | Measure-Object -Average).Average
        $forecast.Files += [long][Math]::Max(0, [Math]::Ceiling($avgFiles) - ($table.Files + 1))
        if ($table.Files -gt 0 -and $table.Bytes -ge $avgBytes) { $bytesForecastUsable = $false }
        $remainingBytes += [Math]::Max(0, $avgBytes - $table.Bytes)
    }
    if ($bytesForecastUsable) { $forecast.RemainingBytes = $remainingBytes }
    return $forecast
}

function Format-Duration([double]$Seconds) {
    $span = [TimeSpan]::FromSeconds([Math]::Max(0, [Math]::Floor($Seconds)))
    return '{0:00}:{1:00}:{2:00}' -f [Math]::Floor($span.TotalHours), $span.Minutes, $span.Seconds
}

$archive = [IO.Path]::GetFullPath($ArchivePath)
$manifestPath = Join-Path $archive 'manifest.json'
$completePath = Join-Path $archive 'complete.json'
$progress = @{
    KnownRows = 0L; RowUpperBound = 0L; CountedFiles = 0L; UnreadableFooters = 0L
    InputBytes = 0L; UnreadableSizes = 0L; SizeTrailer = [byte[]]::new(4)
    Pending = [Collections.Generic.Queue[object]]::new(); Reader = $null
    Buffer = [byte[]]::new(65536); Tail = [byte[]]::new(1024)
}
$manifest = $null
$certificate = $null
$samples = [Collections.Generic.Queue[object]]::new()
$clock = [Diagnostics.Stopwatch]::StartNew()

try {
    do {
        $refreshStart = $clock.Elapsed.TotalSeconds
        if (!$Once -and ![Console]::IsOutputRedirected) { Clear-Host }
        Write-Host 'StackCTRL Company 1 archive progress'
        Write-Host $archive
        Write-Host ''
        if (!$manifest -and [IO.File]::Exists($manifestPath)) {
            $manifest = [IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
            if ($manifest.version -ne 1 -or [string]$manifest.companyId -ne '1' -or @($manifest.tables).Count -lt 1) {
                throw 'Expected a version 1 Company 1 archive manifest.'
            }
            $capturedAt = [DateTimeOffset]$manifest.capturedAt
            $tables = @(
                foreach ($table in $manifest.tables) {
                    if ($table.name -cnotmatch '^[A-Za-z0-9_]+$' -or [int]$table.pageSize -lt 1) {
                        throw 'Invalid table metadata in archive manifest.'
                    }
                    @{
                        Name = $table.name; Path = Join-Path $archive $table.name
                        PageSize = [int]$table.pageSize; KnownEmpty = $null -eq $table.upper
                        Files = 0L; Bytes = 0L; Done = $false; LastSeal = $null
                    }
                }
            )
        }
        if (!$manifest) {
            Write-Host 'Status                     Waiting for manifest.json'
        } else {
            $certificate = $null
            if ([IO.File]::Exists($completePath)) {
                $certificate = [IO.File]::ReadAllText($completePath) | ConvertFrom-Json
                if ($certificate.archiveId -ne $manifest.archiveId -or [string]$certificate.companyId -ne '1') {
                    throw 'Completion certificate does not match the archive.'
                }
            }
            Find-SealedParts $progress $tables ($null -eq $certificate) ($samples.Count -gt 0 -and $null -eq $certificate)
            if (!$certificate) { Read-PendingFooters $progress }

            $now = [DateTimeOffset]::UtcNow
            $observedFiles = [long](($tables | ForEach-Object { $_.Files } | Measure-Object -Sum).Sum)
            $observedBytes = [long](($tables | ForEach-Object { $_.Bytes } | Measure-Object -Sum).Sum)
            $done = @($tables | Where-Object { $_.Done }).Count
            $active = $tables | Where-Object { !$_.Done } | Select-Object -First 1
            $rows = $progress.KnownRows
            $totalRows = 'unknown'
            $stopAt = $now
            if ($certificate) {
                $rows = 0L
                foreach ($table in $tables) {
                    $summary = $certificate.tables.PSObject.Properties[$table.Name]
                    if (!$summary -or $summary.Value.finished -ne $true -or $summary.Value.parts -ne $table.Files) {
                        throw 'Completion certificate does not match the sealed files.'
                    }
                    $rows += [long]$summary.Value.rows
                }
                $totalRows = '{0:N0}' -f $rows
                $done = $tables.Count
                $active = $null
                $stopAt = [DateTimeOffset][IO.File]::GetLastWriteTimeUtc($completePath)
            } elseif ($done -eq $tables.Count -and $progress.CountedFiles -eq $observedFiles) {
                $totalRows = '{0:N0}' -f $rows
            }

            $samples.Enqueue(@{
                Time = $clock.Elapsed.TotalSeconds; Bytes = $observedBytes
                InputBytes = $progress.InputBytes; UnreadableSizes = $progress.UnreadableSizes
            })
            $latest = $samples.ToArray()[-1]
            while ($samples.Count -gt 2 -and $latest.Time - $samples.Peek().Time -gt 35) { $null = $samples.Dequeue() }
            $rate = $null
            $inputRate = $null
            if ($samples.Count -ge 2) {
                $oldest = $samples.Peek()
                $seconds = $latest.Time - $oldest.Time
                $rate = ($latest.Bytes - $oldest.Bytes) / $seconds
                if ($latest.UnreadableSizes -eq $oldest.UnreadableSizes) {
                    $inputRate = ($latest.InputBytes - $oldest.InputBytes) / $seconds
                }
            }
            $forecast = if ($certificate) { @{ Files = $observedFiles; RemainingBytes = 0; Exact = $true } }
                        else { Get-Forecast $tables $observedFiles }
            $fileTotal = if ($null -eq $forecast.Files) { 'unknown (at least {0:N0})' -f $forecast.MinFiles }
                         elseif ($forecast.Exact) { '{0:N0}' -f $forecast.Files }
                         else { '~{0:N0} (rough estimate)' -f $forecast.Files }
            $rowDisplay = '{0:N0}' -f $rows
            $rowSuffix = ''
            if (!$certificate -and $progress.CountedFiles -lt $observedFiles) {
                $rowDisplay = "at least $rowDisplay"
                $rowSuffix = ' (counted from {0:N0}/{1:N0} files, at most {2:N0} sealed rows)' -f
                    $progress.CountedFiles, $observedFiles, $progress.RowUpperBound
            }
            $speed = if ($certificate) { 'Finished' }
                     elseif ($null -eq $rate) { 'Measuring' }
                     else { '{0:N3} MB/s (recent sealed bytes)' -f ($rate / 1000000) }
            $inputSpeed = if ($certificate) { 'Finished' }
                          elseif ($null -eq $rate) { 'Measuring' }
                          elseif ($null -eq $inputRate) { 'Unavailable (gzip size unreadable)' }
                          else { '~{0:N3} MB/s (uncompressed NDJSON, estimated)' -f ($inputRate / 1000000) }
            $eta = if ($certificate) { '00:00:00' }
                   elseif ($rate -gt 0 -and $forecast.RemainingBytes -gt 0) {
                       '~{0} (rough estimate)' -f (Format-Duration ($forecast.RemainingBytes / $rate))
                   } else { 'Unknown (insufficient size or throughput data)' }
            $lastSeal = $tables | ForEach-Object { $_.LastSeal } | Where-Object { $null -ne $_ } |
                Sort-Object -Descending | Select-Object -First 1
            $recentPartial = $false
            if ($active -and [IO.Directory]::Exists($active.Path)) {
                $stagingPattern = '{0:D9}.ndjson.gz.*.partial' -f $active.Files
                foreach ($staging in [IO.Directory]::EnumerateFiles($active.Path, $stagingPattern)) {
                    if (($now.UtcDateTime - [IO.File]::GetLastWriteTimeUtc($staging)).TotalSeconds -lt 15) {
                        $recentPartial = $true
                        break
                    }
                }
            }
            $status = if ($certificate) { 'Archive sealed (completion certificate published)' }
                      elseif (!$active) { 'All tables sealed, waiting for completion certificate' }
                      elseif ($recentPartial) { 'Recent staging activity for the current checkpoint' }
                      elseif ($lastSeal -and ($now.UtcDateTime - $lastSeal).TotalSeconds -gt 30) {
                          'No new sealed file for {0}. May be reading, writing or retrying.' -f
                              (Format-Duration ($now.UtcDateTime - $lastSeal).TotalSeconds)
                      } else { 'Exporting or preparing next checkpoint' }

            Write-Host ('Overall completion         {0:N1}% (tables, unweighted)' -f (100 * $done / $tables.Count))
            Write-Host ('Current table              {0}' -f $(if ($active) { $active.Name } else { 'None' }))
            Write-Host ('Tables completed           {0:N0} / {1:N0}' -f $done, $tables.Count)
            Write-Host ('Records exported           {0} / {1}{2}' -f $rowDisplay, $totalRows, $rowSuffix)
            Write-Host ('Files downloaded           {0:N0} / {1} (sealed segments)' -f $observedFiles, $fileTotal)
            Write-Host ('Total downloaded           {0:N2} MB / {1:N3} GB (sealed compressed bytes)' -f ($observedBytes / 1000000), ($observedBytes / 1000000000))
            Write-Host ('Export speed               {0}' -f $speed)
            Write-Host ('Before compression         {0}' -f $inputSpeed)
            Write-Host ('Elapsed time               {0} (since manifest capture)' -f (Format-Duration ($stopAt - $capturedAt).TotalSeconds))
            Write-Host ('Estimated remaining time   {0}' -f $eta)
            Write-Host ('Status                     {0}' -f $status)
            if (!$certificate -and $progress.UnreadableFooters) {
                Write-Host ('Checkpoint footers unread  {0:N0}' -f $progress.UnreadableFooters)
            }
        }
        if (!$Once -and !$certificate) {
            $wait = [Math]::Max(0, 5 - ($clock.Elapsed.TotalSeconds - $refreshStart))
            Start-Sleep -Milliseconds ([int]($wait * 1000))
        }
    } while (!$Once -and !$certificate)
} finally {
    Close-FooterReader $progress
}
