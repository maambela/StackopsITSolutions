[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Pause','Resume')][string]$Action,
    [Parameter(Mandatory)][string]$StatePath,
    [string]$ReviewPath,
    [string]$CoveragePath,
    [Parameter(Mandatory)][string]$Confirm
)

$ErrorActionPreference = 'Stop'
$project = 'stackops-backend-475222'
$region = 'us-central1'
$service = 'stackops-backend'
$runScope = @("--project=$project", "--region=$region")

function Invoke-MaintenanceGcloud {
    param([string[]]$Command)
    $result = & gcloud @Command
    if ($LASTEXITCODE -ne 0) { throw "gcloud command failed. Keep the recorded maintenance state at $StatePath." }
    $result
}

function Get-MaintenanceRunState {
    $data = Invoke-MaintenanceGcloud (@('run','services','describe',$service,'--format=json(metadata.annotations,status.traffic,status.url)') + $runScope)
    ($data -join "`n") | ConvertFrom-Json
}

if ($Action -eq 'Pause') {
    if ($Confirm -cne 'PAUSE APPROVED COMPANY 1 WRITERS') { throw 'The exact pause confirmation is required.' }
    if (Test-Path -LiteralPath $StatePath) { throw 'Use a fresh state file. Preserve any existing state for rollback.' }
    & node scripts/stackctrl-company1-manual-cleanup.js check-review $CoveragePath $ReviewPath
    if ($LASTEXITCODE -ne 0) { throw 'The exact reader clearance and scope approval are required before pausing.' }
    $review = Get-Content -LiteralPath $ReviewPath -Raw | ConvertFrom-Json
    if (-not ($review.PSObject.Properties.Name -contains 'writerSchedulerJobs') -or $review.writerSchedulerJobs -isnot [array]) {
        throw 'Add the reviewed writerSchedulerJobs array to the review file. Use an empty array only if there are no writer Scheduler jobs.'
    }
    $state = Get-MaintenanceRunState
    $annotations = $state.metadata.annotations
    $scale = if ($annotations.'run.googleapis.com/scalingMode' -eq 'manual') {
        [string]$annotations.'run.googleapis.com/manualInstanceCount'
    } else { 'auto' }
    $tags = @($state.status.traffic | Where-Object tag | ForEach-Object { "$($_.tag)=$($_.revisionName)" })
    if ($scale -notmatch '^(auto|[0-9]+)$' -or ($tags | Where-Object { $_ -match '=$' })) {
        throw 'The existing Cloud Run scaling or tag configuration could not be recorded.'
    }
    $enabledJobs = @(
        foreach ($job in $review.writerSchedulerJobs) {
            if ($job.id -notmatch '^[A-Za-z0-9_-]+$' -or $job.location -notmatch '^[a-z]+-[a-z]+[0-9]+$') {
                throw 'Writer Scheduler entries require the exact job id and location.'
            }
            $value = Invoke-MaintenanceGcloud @('scheduler','jobs','describe',$job.id,"--location=$($job.location)","--project=$project",'--format=value(state)')
            if ($value -eq 'ENABLED') { $job }
            elseif ($value -ne 'PAUSED' -and $value -ne 'DISABLED') { throw 'A writer Scheduler job has an unexpected state.' }
        }
    )
    @{ scaling = $scale; tags = $tags; jobs = $enabledJobs } | ConvertTo-Json -Depth 5 |
        Set-Content -LiteralPath $StatePath -Encoding utf8
    foreach ($job in $enabledJobs) {
        Invoke-MaintenanceGcloud @('scheduler','jobs','pause',$job.id,"--location=$($job.location)","--project=$project")
    }
    if ($tags.Count) { Invoke-MaintenanceGcloud (@('run','services','update-traffic',$service,'--clear-tags') + $runScope) }
    if ($scale -ne '0') { Invoke-MaintenanceGcloud (@('run','services','update',$service,'--scaling=0') + $runScope) }
    $disabled = Get-MaintenanceRunState
    if ($disabled.metadata.annotations.'run.googleapis.com/scalingMode' -ne 'manual' -or
        [string]$disabled.metadata.annotations.'run.googleapis.com/manualInstanceCount' -ne '0' -or
        ($disabled.status.traffic | Where-Object tag)) { throw 'The backend scale or tag disable could not be verified.' }
    foreach ($job in $enabledJobs) {
        $value = Invoke-MaintenanceGcloud @('scheduler','jobs','describe',$job.id,"--location=$($job.location)","--project=$project",'--format=value(state)')
        if ($value -ne 'PAUSED') { throw "Writer Scheduler job $($job.id) was not paused." }
    }
    Write-Output "Cloud writers paused. Use the database lock and drain checks next. Saved Cloud Run state: $StatePath"
} else {
    if ($Confirm -cne 'CONFIRM STUDIO FINISHED AND WRITER ACCOUNTS RESTORED') {
        throw 'Finish Studio, stop the preparation session and restore the recorded accounts before resuming Cloud Run.'
    }
    $original = Get-Content -LiteralPath $StatePath -Raw | ConvertFrom-Json
    if ($original.scaling -notmatch '^(auto|[0-9]+)$') { throw 'The saved scaling state is missing or invalid.' }
    Invoke-MaintenanceGcloud (@('run','services','update',$service,"--scaling=$($original.scaling)") + $runScope)
    if ($original.tags.Count) {
        Invoke-MaintenanceGcloud (@('run','services','update-traffic',$service,"--set-tags=$($original.tags -join ',')") + $runScope)
    }
    if ($original.scaling -ne '0') {
        $restored = Get-MaintenanceRunState
        $health = Invoke-RestMethod -Uri ($restored.status.url.TrimEnd('/') + '/health') -TimeoutSec 30
        if ($health.status -ne 'healthy') { throw 'Wait for backend health before resuming Scheduler.' }
    }
    foreach ($job in $original.jobs) {
        $value = Invoke-MaintenanceGcloud @('scheduler','jobs','describe',$job.id,"--location=$($job.location)","--project=$project",'--format=value(state)')
        if ($value -eq 'PAUSED') {
            Invoke-MaintenanceGcloud @('scheduler','jobs','resume',$job.id,"--location=$($job.location)","--project=$project")
        } elseif ($value -ne 'ENABLED') { throw "Unexpected state for writer Scheduler job $($job.id)." }
    }
}
