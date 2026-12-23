#requires -Version 5.1
<# Fixed, signable PsExec worker. Receives data only through request.json. #>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$StagePath)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$exitCode = 1
$completion = $null
try {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess -or
        $ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'Target requires approved FullLanguage, 64-bit Windows PowerShell 5.1.' }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'PsExec target worker requires an elevated administrator token.' }
    $leaf = [IO.Path]::GetFileName($StagePath)
    if ($leaf -cnotmatch '^WintelSecurityKit-PsExec-[a-f0-9]{32}$') { throw 'Invalid PsExec staging directory name.' }
    $expected = Join-Path (Join-Path $env:windir 'Temp') $leaf
    if (-not [string]::Equals([IO.Path]::GetFullPath($StagePath),[IO.Path]::GetFullPath($expected),[StringComparison]::OrdinalIgnoreCase)) { throw 'PsExec staging must be the reserved directory beneath Windows Temp.' }
    $pending = [Collections.Generic.Stack[string]]::new(); $pending.Push($StagePath); $pending.Push((Join-Path $env:windir 'Temp'))
    while ($pending.Count) {
        $item = Get-Item -LiteralPath $pending.Pop() -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Refusing PsExec staging through a reparse point.' }
        if ($item -is [IO.DirectoryInfo] -and $item.FullName -ne (Join-Path $env:windir 'Temp')) {
            foreach ($child in Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop) { $pending.Push($child.FullName) }
        }
    }
    $requestFile = Get-Item -LiteralPath (Join-Path $StagePath 'request.json') -ErrorAction Stop
    if ($requestFile -isnot [IO.FileInfo] -or $requestFile.Length -gt 5MB) { throw 'Invalid PsExec request file.' }
    $request = Get-Content -LiteralPath $requestFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    $runId = [guid]::ParseExact([string]$request.RunId,'N')
    if ($runId -eq [guid]::Empty -or $request.Operation -cnotin @('Assess','Preview','Apply') -or
        $request.Approved -isnot [bool] -or $request.HasExceptions -isnot [bool]) { throw 'Invalid PsExec request identity or operation.' }
    $completion = [pscustomobject]@{RunId=$runId.ToString('N');Operation=$request.Operation;Success=$false;PayloadJson=$null;Error=''}
    Import-Module (Join-Path $StagePath 'Modules\Remote.psm1') -Force -ErrorAction Stop
    $json = Invoke-WskRemoteWorker -StagePath $StagePath -Operation $request.Operation -ClientName $request.ClientName -RunId $request.RunId -ControlId @($request.ControlId) -Approved $request.Approved -HasExceptions $request.HasExceptions -RequestedComputerName $request.RequestedComputerName
    if ($json -isnot [string]) { throw 'Target worker did not return one JSON payload.' }
    $completion.PayloadJson=$json; $completion.Success=$true; $exitCode=0
} catch {
    if ($completion) { $completion.Error=$_.Exception.Message }
    else { Write-Error -Message $_.Exception.Message -ErrorAction Continue }
} finally {
    if ($completion) {
        # Publish the completion marker only after execution has returned.
        [IO.File]::WriteAllText((Join-Path $StagePath 'completion.tmp'),($completion | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath (Join-Path $StagePath 'completion.tmp') -Destination (Join-Path $StagePath 'completion.json') -ErrorAction Stop
    }
}
exit $exitCode
