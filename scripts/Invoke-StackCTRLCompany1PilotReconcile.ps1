[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CoveragePath,
    [Parameter(Mandatory)][string]$JournalPath,
    [Parameter(Mandatory)][ValidatePattern('^[1-9][0-9]{0,19}$')][string]$SnapshotID
)

$ErrorActionPreference = 'Stop'
$settings = @('DB_HOST','DB_PORT','DB_NAME','DB_USER','DB_PASSWORD','DB_SOCKET_PATH')
$previous = @{}
foreach ($setting in $settings) { $previous[$setting] = [Environment]::GetEnvironmentVariable($setting) }

$username = (Read-Host 'Read-only MySQL username').Trim()
if (!$username -or $username -eq 'root') { throw 'Use the approved read-only database account.' }
$credentials = [System.Management.Automation.PSCredential]::new($username, (Read-Host 'MySQL password' -AsSecureString))
try {
    $env:DB_HOST = '127.0.0.1'
    $env:DB_PORT = '13306'
    $env:DB_NAME = 'consultation_db'
    $env:DB_USER = $username
    $env:DB_PASSWORD = $credentials.GetNetworkCredential().Password
    [Environment]::SetEnvironmentVariable('DB_SOCKET_PATH', $null)
    $result = @(node (Join-Path $PSScriptRoot 'stackctrl-company-archive.js') snapshot-reconcile-one $CoveragePath $JournalPath $SnapshotID)
    if ($LASTEXITCODE -ne 0) { throw "Pilot reconciliation exited with code $LASTEXITCODE." }
    $summary = ($result -join "`n") | ConvertFrom-Json
    $result | Write-Output
    if ($summary.verified -ne 1 -or $summary.held -ne 0) { throw 'Pilot hash or relational dependency check did not pass. See the journal for the hold.' }
} finally {
    foreach ($setting in $settings) { [Environment]::SetEnvironmentVariable($setting, $previous[$setting]) }
}
