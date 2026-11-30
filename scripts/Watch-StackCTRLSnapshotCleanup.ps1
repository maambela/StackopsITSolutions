[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CoveragePath,
    [Parameter(Mandatory)][string]$JournalPath,
    [long]$BeforeAllocatedBytes = -1,
    [long]$CurrentAllocatedBytes = -1,
    [switch]$ArchiveReadyOnly,
    [switch]$Once
)

$ErrorActionPreference = 'Stop'
$plan = Get-Content -LiteralPath $CoveragePath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($plan.companyId -ne 1 -or !$plan.groups) { throw 'Supply a Company 1 snapshot coverage file.' }
$coverageHash = (Get-FileHash -LiteralPath $CoveragePath -Algorithm SHA256).Hash.ToLowerInvariant()
$inventory = @{}
$totalRows = 0L
$heldRows = 0L
foreach ($group in $plan.groups) {
    $id = [string]$group.snapshotId
    if ($inventory.ContainsKey($id)) { throw 'Coverage contains a duplicate snapshot ID.' }
    $rows = [long](($group.expected.PSObject.Properties | ForEach-Object Value | Measure-Object -Sum).Sum)
    $bytes = [long](($group.archived.PSObject.Properties | ForEach-Object { $_.Value.serializedBytes } | Measure-Object -Sum).Sum)
    if ($group.holds) {
        $heldRows += $rows
        if ($ArchiveReadyOnly) { continue }
    }
    $inventory[$id] = @{ Rows = $rows; Bytes = $bytes; Held = [bool]$group.holds }
    $totalRows += $rows
}

do {
    $committed = @{}
    $absent = @{}
    $held = @{}
    $status = 'Waiting for an approved batch'
    $lastEvent = $null
    $lastSnapshot = $null
    if (Test-Path -LiteralPath $JournalPath -PathType Leaf) {
        $journal = Get-Content -LiteralPath $JournalPath -Raw -Encoding UTF8
        # Consume only sealed NDJSON lines. A reader can observe an append in progress.
        if ($journal -and $journal.Contains("`n")) {
            $lines = $journal.Substring(0,$journal.LastIndexOf("`n")) -split "`n"
            foreach ($line in $lines) {
                if (![string]::IsNullOrWhiteSpace($line)) {
                    $event = $line | ConvertFrom-Json
                    $id = [string]$event.snapshotId
                    if ($event.coverageHash -ceq $coverageHash -and $event.event -in @('apply_finished','apply_stopped')) {
                        $lastEvent = $event
                    }
                    if ($event.coverageHash -ceq $coverageHash -and $inventory.ContainsKey($id)) {
                        if ($event.event -eq 'committed') {
                            $count = [long](($event.counts.PSObject.Properties | ForEach-Object Value | Measure-Object -Sum).Sum)
                            if ($count -ne $inventory[$id].Rows -or $inventory[$id].Held) { throw 'Committed batch differs from the coverage plan.' }
                            $committed[$id] = $true
                            $absent.Remove($id)
                            $held.Remove($id)
                        } elseif ($event.event -eq 'reconciled_absent' -and !$committed.ContainsKey($id)) {
                            $absent[$id] = $true
                            $held.Remove($id)
                        } elseif ($event.event -eq 'held' -and !$committed.ContainsKey($id) -and !$absent.ContainsKey($id)) {
                            $held[$id] = $true
                        }
                        if ($event.event -in @('intent','committed','reconciled_absent','suspended')) {
                            $lastEvent = $event
                            $lastSnapshot = $id
                        }
                    }
                }
            }
        }
    }
    if ($lastEvent) {
        $status = switch ($lastEvent.event) {
            intent { 'Batch in progress or awaiting reconciliation' }
            committed { 'Last batch committed' }
            reconciled_absent { 'Last batch confirmed absent during resume' }
            suspended { 'Suspended (' + $lastEvent.code + ')' }
            apply_stopped { 'Cleanup stopped (' + $lastEvent.code + ')' }
            apply_finished { 'Cleanup apply finished. Verify and release the fence.' }
        }
    }
    $deletedRows = 0L
    $deletedBytes = 0L
    $absentRows = 0L
    $liveHeldRows = 0L
    foreach ($id in $committed.Keys) { $deletedRows += $inventory[$id].Rows; $deletedBytes += $inventory[$id].Bytes }
    foreach ($id in $absent.Keys) { $absentRows += $inventory[$id].Rows }
    foreach ($id in $held.Keys) { $liveHeldRows += $inventory[$id].Rows }
    if (!$Once -and ![Console]::IsOutputRedirected) { Clear-Host }
    [pscustomobject]@{
        Status = $status
        CandidateRecords = $totalRows
        RecordsDeletedConfirmed = $deletedRows
        RecordsConfirmedAbsentOnResume = $absentRows
        CandidateRecordsRemaining = $totalRows - $deletedRows - $absentRows
        CandidateRecordsPending = $totalRows - $deletedRows - $absentRows - $liveHeldRows
        CandidateGroups = $inventory.Count
        GroupsDeletedConfirmed = $committed.Count
        GroupsConfirmedAbsentOnResume = $absent.Count
        GroupsHeldDuringCleanup = $held.Count
        RecordsHeldDuringCleanup = $liveHeldRows
        ArchivedLineageOrCoverageHeldRecords = $heldRows
        DeletedLogicalGiB = [Math]::Round($deletedBytes / 1GB, 4)
        PhysicalAllocationChangeGiB = if ($BeforeAllocatedBytes -ge 0 -and $CurrentAllocatedBytes -ge 0) {
            [Math]::Round(($BeforeAllocatedBytes - $CurrentAllocatedBytes) / 1GB, 4)
        } else { 'Unmeasured' }
        LatestSnapshotID = $lastSnapshot
    } | Format-List
    if (!$Once) { Start-Sleep -Seconds 5 }
} while (!$Once)
