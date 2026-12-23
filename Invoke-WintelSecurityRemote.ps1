#requires -Version 5.1
<#
.SYNOPSIS
Assesses remote Windows Servers over WinRM or PsExec, or previews/applies reviewed hardening on one server.
.DESCRIPTION
WinRM uses current credentials unless PromptForCredential is selected. PsExec uses only
the current Windows account and requires explicit PsExec license acceptance. This command does not
configure WinRM, change execution policy, or persist credentials. Hardening requires
a single computer, a reviewed plan, explicitly selected controls and Approved.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName=@(), [string]$ComputerListPath, [string]$BaselinePath,
    [string]$ExceptionsPath, [string]$ClientName='', [string]$OutputDirectory,
    [switch]$PromptForCredential, [switch]$UseSSL,
    [ValidateSet('WinRM','PsExec')][string]$Transport='WinRM', [string]$PsExecPath, [switch]$AcceptPsExecEula,
    [ValidateSet('Assess','Preview','Apply')][string]$Operation='Assess',
    [string]$PlanPath, [string[]]$ControlId=@(), [string]$ControlListPath,
    [switch]$Approved, [guid]$RunId=[guid]::NewGuid()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
try {
    Import-Module (Join-Path $PSScriptRoot 'Modules\Remote.psm1') -Force -ErrorAction Stop
    Assert-WskRemoteRuntime
    if ($Transport -eq 'PsExec' -and ($PromptForCredential -or $UseSSL)) { throw 'PsExec uses the current Windows account. PromptForCredential and UseSSL are WinRM-only options.' }
    $null = Resolve-WskRemoteTargets -ComputerName $ComputerName -ComputerListPath $ComputerListPath
    if ([string]::IsNullOrWhiteSpace($BaselinePath)) { $BaselinePath=Join-Path $PSScriptRoot 'Baselines\windows-server-foundation.v1.json' }
    if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory=Join-Path $PSScriptRoot 'Reports' }
    $parameters = @{ComputerName=$ComputerName;ComputerListPath=$ComputerListPath;KitRoot=$PSScriptRoot;BaselinePath=$BaselinePath;ExceptionsPath=$ExceptionsPath;ClientName=$ClientName;OutputDirectory=$OutputDirectory;UseSSL=$UseSSL;Transport=$Transport;PsExecPath=$PsExecPath;AcceptPsExecEula=$AcceptPsExecEula;Operation=$Operation;PlanPath=$PlanPath;ControlId=$ControlId;ControlListPath=$ControlListPath;Approved=$Approved;RunId=$RunId}
    if ($PromptForCredential) {
        $credential = Get-Credential -Message 'Credentials for the selected remote Windows Server computers'
        if ($null -eq $credential) { throw 'Credential prompt was cancelled.' }
        $parameters.Credential=$credential
    }
    $result = Invoke-WskRemoteOperation @parameters
    Write-Host "Output: $($result.OutputDirectory)"
    Write-Host "WSK_REPORT_DIR=$([IO.Path]::GetFileName($result.OutputDirectory))"
    exit $result.ExitCode
} catch {
    Write-Error -Message "Remote operation could not complete. $($_.Exception.Message)" -ErrorAction Continue
    exit 2
}
