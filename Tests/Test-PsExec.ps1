#requires -Version 5.1
<# Offline PsExec transport tests. No PsExec executable or remote host is contacted. #>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $PSScriptRoot ('Output\psexec-' + [guid]::NewGuid().ToString('N').Substring(0,8))
$null = New-Item -Path $output -ItemType Directory
$module = Import-Module (Join-Path $root 'Modules\PsExec.psm1') -Force -PassThru
& $module {
    param($root,$output)
    $script:checks=0
    function Assert-PsExec([bool]$Condition,[string]$Message) {
        if (-not $Condition) { throw "PsExec test failed: $Message" }
        $script:checks++
    }
    function Assert-Rejected([scriptblock]$Action,[string]$Pattern) {
        $message=''
        try { & $Action | Out-Null } catch { $message=$_.Exception.Message }
        Assert-PsExec ([bool]$message -and $message -match $Pattern) "Expected '$Pattern', received '$message'."
    }
    foreach ($name in @('SERVER1','server.example.test','192.168.1.2')) { Assert-WskPsExecComputerName $name; $script:checks++ }
    foreach ($name in @('*','server,other','server;whoami','-server','server..test','https://server','server:445','127.1','256.2.3.4','01.2.3.4')) {
        Assert-Rejected { Assert-WskPsExecComputerName $name } 'name|address'
    }
    Assert-PsExec ((ConvertTo-WskNativeArgument '') -ceq '""') 'empty native argument'
    Assert-PsExec ((ConvertTo-WskNativeArgument 'a b') -ceq '"a b"') 'space-containing native argument'
    Assert-PsExec ((ConvertTo-WskNativeArgument 'x"y') -ceq '"x\"y"') 'embedded quote native argument'
    Assert-PsExec ((ConvertTo-WskNativeArgument 'C:\path\') -ceq '"C:\path\\"') 'trailing backslash native argument'
    $backupId='12345678-abcd-4567-89ab-123456789abc'
    $backup=ConvertTo-WskPsExecBackupShare -ComputerName server1 -BackupDirectory ('D:\Data\WintelSecurityKit\Backups\' + $backupId)
    Assert-PsExec ($backup -ceq ('\\server1\D$\Data\WintelSecurityKit\Backups\' + $backupId)) 'non-C backup drive maps to its administrative share'
    foreach ($path in @('\\other\share\file',('C:\Data\..\WintelSecurityKit\Backups\'+$backupId),('C:\Data\Wrong\Backups\'+$backupId),'C:\Data\WintelSecurityKit\Backups\bad','C:\Data\WintelSecurityKit\Backups\00000000-0000-0000-0000-000000000000')) {
        Assert-Rejected { ConvertTo-WskPsExecBackupShare -ComputerName server1 -BackupDirectory $path } 'backup'
    }

    # Staging copies the static signable worker, modules and inputs unchanged.
    $stage=Join-Path $output 'local-stage'
    $null=New-Item -Path (Join-Path $stage 'Modules') -ItemType Directory -Force
    $request=[pscustomobject]@{Operation='Assess';ClientName="Customer '; whoami";RunId=[guid]::NewGuid().ToString('N');ControlId=@();Approved=$false;HasExceptions=$false;RequestedComputerName='server1'}
    Write-WskPsExecStageInputs -StagePath $stage -KitRoot $root -BaselinePath (Join-Path $root 'Baselines\windows-server-foundation.v1.json') -Request $request
    Assert-PsExec ((Get-FileHash -LiteralPath (Join-Path $stage 'worker.ps1')).Hash -ceq (Get-FileHash -LiteralPath (Join-Path $root 'Tools\Invoke-WskPsExecWorker.ps1')).Hash) 'worker bytes preserved for Authenticode signatures'
    Assert-PsExec (@(Get-ChildItem -LiteralPath (Join-Path $stage 'Modules')).Count -eq 4) 'assessment stages only four required modules'
    $readRequest=Get-Content -LiteralPath (Join-Path $stage 'request.json') -Raw | ConvertFrom-Json
    Assert-PsExec ($readRequest.ClientName -ceq $request.ClientName -and $readRequest.ControlId -is [array] -and $readRequest.ControlId.Count -eq 0) 'user values remain JSON data and empty selection remains an array'
    $completionPath=Join-Path $stage 'completion.json'
    $completion=[pscustomobject]@{RunId=$request.RunId;Operation='Assess';Success=$true;PayloadJson='{}';Error=''}
    $completion | ConvertTo-Json | Set-Content -LiteralPath $completionPath -Encoding UTF8
    $readCompletion=Read-WskPsExecCompletion -StagePath $stage -RunId ([guid]$request.RunId) -Operation Assess
    Assert-PsExec ($readCompletion.Success -is [bool] -and $readCompletion.Success) 'completion retains typed success'
    Assert-Rejected { Read-WskPsExecCompletion -StagePath $stage -RunId ([guid]::NewGuid()) -Operation Assess } 'full run ID'
    Assert-Rejected { Read-WskPsExecCompletion -StagePath $stage -RunId ([guid]$request.RunId) -Operation Apply } 'full run ID'

    # Signature and product identity verification without executing a binary.
    $fixtureExe=Join-Path $output 'PsExec.exe'
    [IO.File]::WriteAllText($fixtureExe,'Synthetic executable; never executed.')
    Assert-Rejected { Resolve-WskPsExecExecutable -PsExecPath $fixtureExe } 'valid Microsoft'
    $signature=[pscustomobject]@{Status='Valid';SignerCertificate=[pscustomobject]@{Subject='CN=Microsoft Corporation, O=Microsoft Corporation'}}
    Assert-WskPsExecIdentity -Signature $signature -ProductName 'Sysinternals PsExec'
    $script:checks++
    Assert-Rejected { Assert-WskPsExecIdentity -Signature $signature -ProductName 'Microsoft Windows' } 'product identity'
    $signature.SignerCertificate.Subject='CN=Different Publisher'
    Assert-Rejected { Assert-WskPsExecIdentity -Signature $signature -ProductName 'Sysinternals PsExec' } 'valid Microsoft'

    # Cleanup checks its exact owned GUID path before any filesystem operation.
    $script:cleanupPath=''
    function Assert-WskPsExecNoReparsePoint { param($Path,[switch]$Recurse) }
    function Remove-Item { param($LiteralPath,[switch]$Recurse,[switch]$Force,$ErrorAction); $script:cleanupPath=$LiteralPath }
    $stageId=[guid]::NewGuid().ToString('N')
    $expectedStage='\\server1\ADMIN$\Temp\WintelSecurityKit-PsExec-'+$stageId
    Assert-Rejected { Remove-WskPsExecStage -ComputerName server1 -StagePath '\\server1\ADMIN$\Temp' -StageId $stageId } 'outside'
    Assert-Rejected { Remove-WskPsExecStage -ComputerName other -StagePath $expectedStage -StageId $stageId } 'outside'
    Assert-PsExec (-not $script:cleanupPath) 'rejected cleanup never reaches Remove-Item'
    Remove-WskPsExecStage -ComputerName server1 -StagePath $expectedStage -StageId $stageId
    Assert-PsExec ($script:cleanupPath -ceq $expectedStage) 'cleanup uses the exact operation staging path'

    # Full per-target orchestration: all external and network actions mocked.
    $script:calls=[Collections.Generic.List[object]]::new()
    $script:mode='success'; $script:runId=[guid]::NewGuid(); $script:operation='Assess'; $script:request=$null
    function Resolve-WskPsExecExecutable { param($PsExecPath); $script:calls.Add('Resolve'); return $PsExecPath }
    function New-WskPsExecStage { param($StagePath); $script:calls.Add('Stage') }
    function Write-WskPsExecStageInputs { param($StagePath,$KitRoot,$BaselinePath,$ExceptionsPath,$PlanPath,$Request); $script:request=$Request; $script:calls.Add('Upload') }
    function Invoke-WskPsExecProcess {
        param($PsExecPath,$Arguments,$TimeoutSeconds)
        $script:calls.Add('Execute')
        Assert-PsExec ($Arguments.Count -eq 14 -and $Arguments[0] -ceq '\\server1') 'exactly one explicit target'
        Assert-PsExec ($Arguments -contains '-h' -and $Arguments -contains '-accepteula' -and $Arguments -notcontains '-s' -and $Arguments -notcontains '-u' -and $Arguments -notcontains '-p') 'current-account elevated execution with explicit EULA and no credentials or SYSTEM'
        Assert-PsExec ($Arguments[4] -ceq '15' -and $TimeoutSeconds -eq 300) 'connection and worker limits'
        $bootstrap=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Arguments[13]))
        Assert-PsExec ($bootstrap -match '\$env:windir' -and $bootstrap -match "worker\.ps1" -and $bootstrap -notmatch 'Customer|whoami|ExecutionPolicy') 'bootstrap uses target Windows path, static worker and no user data or execution-policy bypass'
        if ($script:mode -eq 'start-failure') { $exception=[Exception]::new('Synthetic process start failure'); $exception.Data['WskProcessStarted']=$false; throw $exception }
        return [pscustomobject]@{TimedOut=($script:mode -eq 'timeout');ExitCode=0;StdOut='';StdErr=''}
    }
    function Read-WskPsExecCompletion {
        param($StagePath,$RunId,$Operation)
        $script:calls.Add('Completion')
        if ($script:mode -eq 'disconnect') { throw 'Synthetic missing completion after disconnect' }
        $id=if ($script:mode -eq 'wrong-payload') {[guid]::NewGuid().ToString('N')} else {$RunId.ToString('N')}
        $payload=[pscustomobject]@{RunId=$id;Operation=$Operation;Document=[pscustomobject]@{RunId=$id;Marker=$true};BackupDirectory=('D:\Data\WintelSecurityKit\Backups\'+$backupId)} | ConvertTo-Json -Depth 8 -Compress
        return [pscustomobject]@{RunId=$RunId.ToString('N');Operation=$Operation;Success=($script:mode -ne 'worker-failure');PayloadJson=$payload;Error='Synthetic worker failure'}
    }
    function Copy-WskPsExecArtifacts {
        param($ComputerName,$StagePath,$OutputDirectory,$Operation,$Payload)
        $script:calls.Add('Download')
        if ($script:mode -eq 'download-failure') { throw 'Synthetic artifact transfer failure' }
    }
    function Remove-WskPsExecStage { param($ComputerName,$StagePath,$StageId); $script:calls.Add('Cleanup') }
    $base=@{ComputerName='server1';KitRoot=$root;BaselinePath='synthetic-baseline.json';ClientName="Customer '; whoami";OutputDirectory=$output;RunId=$script:runId;PsExecPath=$fixtureExe;AcceptPsExecEula=$true}
    $document=Invoke-WskPsExecTarget @base
    Assert-PsExec ($document.Marker -is [bool] -and $document.Marker -and $script:calls -contains 'Cleanup') 'assessment returns typed document and cleans completed staging'
    Assert-PsExec ($script:request.ClientName -ceq $base.ClientName -and $script:request.Approved -eq $false) 'untrusted customer text remains in request data'
    $script:calls.Clear()
    $null=Invoke-WskPsExecTarget @base -Operation Preview
    Assert-PsExec ($script:request.Operation -ceq 'Preview' -and $script:calls -contains 'Download') 'preview uses same transport and downloads artifacts'
    $script:calls.Clear()
    $null=Invoke-WskPsExecTarget @base -Operation Apply -PlanPath plan.json -ControlId WSK-001 -Approved
    Assert-PsExec ($script:request.Approved -and $script:request.ControlId.Count -eq 1 -and $script:calls -contains 'Cleanup') 'apply forwards explicit control selection and approval'
    foreach ($mode in @('timeout','disconnect','wrong-payload','worker-failure')) {
        $script:calls.Clear(); $script:mode=$mode
        Assert-Rejected { Invoke-WskPsExecTarget @base -Operation Apply -PlanPath plan.json -ControlId WSK-001 -Approved } 'outcome UNKNOWN'
        Assert-PsExec ($script:calls -notcontains 'Cleanup' -and @($script:calls | Where-Object {$_ -eq 'Execute'}).Count -eq 1) "Uncertain $mode apply retains staging and never retries."
    }
    $script:calls.Clear(); $script:mode='download-failure'
    Assert-Rejected { Invoke-WskPsExecTarget @base -Operation Apply -PlanPath plan.json -ControlId WSK-001 -Approved } 'apply completed.*returning its artifacts failed'
    Assert-PsExec ($script:calls -notcontains 'Cleanup') 'completed apply with failed transfer retains recovery artifacts'
    $script:calls.Clear(); $script:mode='timeout'
    Assert-Rejected { Invoke-WskPsExecTarget @base } 'may still be running'
    Assert-PsExec ($script:calls -notcontains 'Cleanup') 'assessment timeout retains files until remote process is confirmed stopped'
    $script:calls.Clear(); $script:mode='worker-failure'
    Assert-Rejected { Invoke-WskPsExecTarget @base } 'target worker failed'
    Assert-PsExec ($script:calls -contains 'Cleanup') 'confirmed failed assessment cleans owned staging'
    $script:calls.Clear(); $script:mode='start-failure'
    Assert-Rejected { Invoke-WskPsExecTarget @base -Operation Apply -PlanPath plan.json -ControlId WSK-001 -Approved } '^Synthetic process start failure$'
    Assert-PsExec ($script:calls -contains 'Cleanup') 'failed local process start is not falsely reported as unknown remote apply'
    $script:calls.Clear(); $script:mode='success'
    $credential=[pscredential]::new('EXAMPLE\synthetic',(ConvertTo-SecureString 'synthetic-password' -AsPlainText -Force))
    Assert-Rejected { Invoke-WskPsExecTarget @base -Credential $credential } 'signed-in Windows account'
    Assert-Rejected { Invoke-WskPsExecTarget @base -UseSSL } 'WinRM-only'
    $withoutEula=@{}; foreach ($key in $base.Keys) {if ($key -ne 'AcceptPsExecEula') {$withoutEula[$key]=$base[$key]}}
    Assert-Rejected { Invoke-WskPsExecTarget @withoutEula } 'explicitly select'
    Assert-Rejected { Invoke-WskPsExecTarget @base -Operation Apply } 'reviewed PlanPath'
    Assert-Rejected { Invoke-WskPsExecTarget @base -Approved } 'require Operation Apply'
    Assert-PsExec ($script:calls.Count -eq 0) 'invalid requests never resolve executable or contact a target'
    Write-Host "PASS: $script:checks PsExec identity, quoting, data, staging, correlation, transport, outcome and cleanup assertions. No remote connections were made."
} $root $output
