#requires -Version 5.1
<#
.SYNOPSIS
Previews reviewed local hardening actions, or explicitly applies selected actions from a saved plan.
.DESCRIPTION
Preview is the default. Apply requires -Apply -Approved and selected control IDs. No automatic restart
or rollback occurs. Backups are durable recovery evidence, not executable restore scripts.
.EXAMPLE
.\Invoke-WintelSecurityHardening.ps1 -BaselinePath .\Baselines\customer.json -ClientName 'Customer A'
.EXAMPLE
.\Invoke-WintelSecurityHardening.ps1 -Apply -Approved -BaselinePath .\Baselines\customer.json -PlanPath .\HardeningReports\run\HardeningPlan.json -ControlId CUSTOM-001
#>
[CmdletBinding()]
param(
    [string]$BaselinePath,
    [string]$OutputDirectory,
    [string]$ClientName='',
    [string]$PlanPath,
    [string[]]$ControlId=@(),
    [string]$ControlListPath,
    [string]$ExceptionsPath,
    [switch]$Apply,
    [switch]$Approved,
    [guid]$RunId=[guid]::NewGuid()
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess -or $ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'Use 64-bit Windows PowerShell 5.1 in an approved FullLanguage session.' }
    if (-not $BaselinePath) { $BaselinePath=Join-Path $PSScriptRoot 'Baselines\windows-server-foundation.v1.json' }
    if (-not $OutputDirectory) { $OutputDirectory=Join-Path $PSScriptRoot 'HardeningReports' }
    if (-not $Apply -and ($Approved -or $PlanPath -or $ControlListPath -or $ControlId.Count -gt 0)) { throw 'PlanPath, selected control IDs and Approved are apply-only parameters. Use -Apply to execute a reviewed plan.' }
    if ($Apply -and (-not $Approved -or -not $PlanPath)) { throw 'Apply requires -Approved and a saved -PlanPath.' }
    if ($ControlListPath) {
        if ($ControlId.Count -gt 0) { throw 'Specify either ControlId or ControlListPath, not both.' }
        $list=Get-Item -LiteralPath $ControlListPath -ErrorAction Stop
        if ($list.PSIsContainer -or $list.Length -gt 1MB) { throw 'ControlListPath must be a text file smaller than 1 MB.' }
        $ControlId=@(Get-Content -LiteralPath $list.FullName -Encoding UTF8 | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if ($Apply -and $ControlId.Count -eq 0) { throw 'Select controls explicitly with -ControlId or -ControlListPath.' }
    Import-Module (Join-Path $PSScriptRoot 'Modules\Assessment.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot 'Modules\Collectors.psm1') -Force
    Import-Module (Join-Path $PSScriptRoot 'Modules\Hardening.psm1') -Force
    $baseline=Import-WskBaseline -Path $BaselinePath
    $hash=(Get-FileHash -LiteralPath $BaselinePath -Algorithm SHA256).Hash
    $exceptions=@(Import-WskExceptions -Path $ExceptionsPath)
    $outputRoot=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    $runFolder='Hardening-{0}-{1}' -f ([datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')),$RunId.ToString('N')
    $runDirectory=Join-Path $outputRoot $runFolder
    $null=[IO.Directory]::CreateDirectory($outputRoot)
    $null=New-Item -ItemType Directory -Path $runDirectory -ErrorAction Stop
    if ($Apply) {
        $planFile=Get-Item -LiteralPath $PlanPath -ErrorAction Stop
        if ($planFile.PSIsContainer -or $planFile.Length -gt 20MB) { throw 'PlanPath must be a JSON file smaller than 20 MB.' }
        $plan=Get-Content -LiteralPath $planFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($ClientName -cne $plan.ClientName) { throw 'ClientName differs from the reviewed plan. Supply the same customer identity used during preview.' }
        $document=Invoke-WskHardeningPlan -Plan $plan -Baseline $baseline -BaselineSha256 $hash -ControlId $ControlId -BackupDirectory (Join-Path $outputRoot 'Backups') -Approved -RunId $RunId -Exceptions $exceptions
        Write-Host "Backup: $($document.BackupPath)"
        $paths=Export-WskHardeningReport -Document $document -OutputDirectory $runDirectory -Kind Result
        Write-Host "Restart flagged: $($document.RequiresRestart). No restart was performed."
        $code=0
        if ($document.Results.Count -eq 0) { $code=3 }
        elseif (@($document.Results | Where-Object { $_.Status -ne 'Applied' -or -not $_.Verified }).Count -gt 0) { $code=1 }
    } else {
        $context=Get-WskContext
        if (-not $context.Supported) { throw 'Hardening preview requires a supported Windows Server.' }
        $factNames=@($baseline.Controls | Where-Object { $_.Assessment -eq 'Automated' -and $context.Role -cin $_.Roles -and $context.ServerRelease -cin $_.Releases } | Select-Object -ExpandProperty Fact -Unique)
        $facts=Get-WskFacts -FactNames $factNames
        $document=New-WskHardeningPlan -Baseline $baseline -BaselineSha256 $hash -Context $context -Facts $facts -ClientName $ClientName -RunId $RunId -Exceptions $exceptions
        $paths=Export-WskHardeningReport -Document $document -OutputDirectory $runDirectory -Kind Plan
        $ready=@($document.Actions | Where-Object Status -eq 'Ready').Count
        Write-Host "Preview only: $ready action(s) Ready. No settings were changed."
        $code=0; if ($ready -eq 0) { $code=3 }
    }
    Write-Host "JSON: $($paths.JsonPath)"
    Write-Host "HTML: $($paths.HtmlPath)"
    Write-Host "WSK_HARDENING_DIR=$runFolder"
    exit $code
} catch {
    Write-Error -Message "Hardening could not complete. $($_.Exception.Message)" -ErrorAction Continue
    exit 2
}
