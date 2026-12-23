#requires -Version 5.1
<# Offline remote orchestration tests. No WinRM connection or machine changes are made. #>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$output = Join-Path $PSScriptRoot ('Output\remote-' + [guid]::NewGuid().ToString('N').Substring(0,8))
$null = New-Item -Path $output -ItemType Directory
$module = Import-Module (Join-Path $root 'Modules\Remote.psm1') -Force -PassThru
& $module {
    param($root,$output)
    $script:checks = 0
    function Assert-Remote([bool]$Condition,[string]$Message) {
        if (-not $Condition) { throw "Remote test failed: $Message" }
        $script:checks++
    }
    function Assert-Rejected([scriptblock]$Action,[string]$Pattern='') {
        $message = ''
        try { & $Action | Out-Null } catch { $message=$_.Exception.Message }
        Assert-Remote ([bool]$message -and (-not $Pattern -or $message -match $Pattern)) "Expected rejection matching '$Pattern'; got '$message'."
    }
    $list = Join-Path $output 'computers.txt'
    [IO.File]::WriteAllLines($list,@(' SERVER1 ','','server1','server2.example.test','192.168.1.2'))
    $targets = @(Resolve-WskRemoteTargets -ComputerListPath $list)
    Assert-Remote ($targets.Count -eq 3 -and $targets[0] -ceq 'SERVER1' -and $targets[2] -ceq '192.168.1.2') 'target file parsing, trim and case-insensitive deduplication'
    foreach ($invalid in @('', ' ', '*', 'server?', 'https://server', 'server:5986', '..', '.server', 'server.', '-server', 'server..example', '256.2.3.4', '127.1', '01.2.3.4', 'server;whoami')) {
        Assert-Rejected { Resolve-WskRemoteTargets -ComputerName $invalid }
    }
    Assert-Rejected { Resolve-WskRemoteTargets }
    Assert-Rejected { Resolve-WskRemoteTargets -ComputerName server1 -ComputerListPath $list } 'not both'
    $controlFile = Join-Path $output 'controls.txt'
    [IO.File]::WriteAllLines($controlFile,@(' WSK-001 ','wsk-001','WSK-002'))
    $ids = @(Resolve-WskRemoteControlIds -ControlListPath $controlFile)
    Assert-Remote ($ids.Count -eq 2 -and $ids[0] -ceq 'WSK-001') 'selected control file parsing'
    Assert-Rejected { Resolve-WskRemoteControlIds -ControlId '*' }

    $id = [guid]::NewGuid()
    $typedReport = [pscustomobject]@{RunId=$id.ToString('N');Results=@([pscustomobject]@{Actual=$true},[pscustomobject]@{Actual=14},[pscustomobject]@{Actual=@('one','two')})}
    $serialized = [pscustomobject]@{Operation='Assess';RunId=$id.ToString('N');Document=$typedReport;BackupDirectory=$null} | ConvertTo-Json -Depth 10 -Compress
    $payload = ConvertFrom-WskRemotePayload -Json $serialized -RunId $id -Operation Assess
    Assert-Remote ($payload.Document.Results[0].Actual -is [bool] -and $payload.Document.Results[1].Actual -is [int] -and $payload.Document.Results[2].Actual -is [array]) 'JSON transport preserves boolean, numeric and array evidence'
    Assert-Rejected { ConvertFrom-WskRemotePayload -Json $serialized -RunId ([guid]::NewGuid()) -Operation Assess } 'run ID'
    Assert-Rejected { ConvertFrom-WskRemotePayload -Json $serialized -RunId $id -Operation Apply } 'run ID'

    $cleanup = Get-WskRemoteCleanupScript
    $stageId = [guid]::NewGuid().ToString('N')
    $owned = Join-Path ([IO.Path]::GetTempPath()) ('WintelSecurityKit-Remote-' + $stageId)
    $null = New-Item -Path $owned -ItemType Directory
    [IO.File]::WriteAllText((Join-Path $owned 'marker.txt'),'owned fixture')
    try {
        Assert-Rejected { & $cleanup -StagePath $output -StageId $stageId } 'Refusing cleanup'
        Assert-Remote ([IO.File]::Exists((Join-Path $owned 'marker.txt')) -and [IO.Directory]::Exists($output)) 'rejected cleanup preserves unrelated and owned files'
        Assert-Rejected { & $cleanup -StagePath $owned -StageId ([guid]::NewGuid().ToString('N')) } 'Refusing cleanup'
    } finally { & $cleanup -StagePath $owned -StageId $stageId }
    Assert-Remote (-not [IO.Directory]::Exists($owned)) 'verified GUID staging directory is removed'

    # Keep the real per-host function for transport tests after batch mocking.
    $realTarget = (Get-Command Invoke-WskRemoteTarget -CommandType Function).ScriptBlock
    function Assert-WskRemoteRuntime { }
    $script:targetCalls = [Collections.Generic.List[object]]::new()
    $script:hardeningReady = $false
    $script:hardeningFailed = $false
    $script:testCredential = [pscredential]::new('EXAMPLE\synthetic-user',(ConvertTo-SecureString 'synthetic-only-password' -AsPlainText -Force))
    function Invoke-WskRemoteTarget {
        param($ComputerName,$KitRoot,$BaselinePath,$ExceptionsPath,$ClientName,$OutputDirectory,$Credential,$UseSSL,$Operation,$PlanPath,$ControlId,$Approved,$RunId)
        $script:targetCalls.Add([pscustomobject]@{Computer=$ComputerName;Credential=$Credential;UseSSL=$UseSSL;Operation=$Operation})
        if ($ComputerName -eq 'broken') { throw 'Synthetic <denied> & disconnected' }
        $null = [IO.Directory]::CreateDirectory($OutputDirectory)
        if ($Operation -eq 'Preview') {
            $status = if ($script:hardeningReady) { 'Ready' } else { 'Blocked' }
            return [pscustomobject]@{RunId=$RunId.ToString('N');Actions=@([pscustomobject]@{Status=$status})}
        }
        if ($Operation -eq 'Apply') {
            $status = if ($script:hardeningFailed) { 'Failed' } else { 'Applied' }
            return [pscustomobject]@{RunId=$RunId.ToString('N');Results=@([pscustomobject]@{Status=$status;Verified=(-not $script:hardeningFailed)})}
        }
        [IO.File]::WriteAllText((Join-Path $OutputDirectory 'SecurityAssessment.html'),'<html>Mock report</html>')
        return [pscustomobject]@{RunId=$RunId.ToString('N');Summary=[pscustomobject]@{Pass=1;Fail=0;Review=0;Error=0;Excepted=0;Evaluated=1}}
    }
    $base = @{KitRoot=$root;BaselinePath=(Join-Path $root 'Baselines\windows-server-foundation.v1.json');OutputDirectory=$output;ClientName='<Example & customer>'}
    $batchId = [guid]::NewGuid()
    $batch = Invoke-WskRemoteOperation @base -ComputerName @('good1','broken','good2') -Credential $script:testCredential -UseSSL -RunId $batchId
    Assert-Remote ($script:targetCalls.Count -eq 3 -and $batch.Document.Targets[0].Status -eq 'Completed' -and $batch.Document.Targets[1].Status -eq 'Failed' -and $batch.Document.Targets[2].Status -eq 'Completed') 'per-host failure does not stop later targets'
    Assert-Remote ($batch.ExitCode -eq 1 -and $batch.Document.RunId -ceq $batchId.ToString('N')) 'batch failure code and full run correlation'
    foreach ($call in $script:targetCalls) { Assert-Remote ([object]::ReferenceEquals($call.Credential,$script:testCredential) -and $call.UseSSL) 'same credential and SSL choice pass in memory to each target' }
    $batchJson = Get-Content -LiteralPath (Join-Path $batch.OutputDirectory 'BatchAssessment.json') -Raw
    $batchHtml = Get-Content -LiteralPath (Join-Path $batch.OutputDirectory 'BatchAssessment.html') -Raw
    Assert-Remote ($batchHtml -match '&lt;Example &amp; customer&gt;' -and $batchHtml -match 'Synthetic &lt;denied&gt; &amp; disconnected' -and $batchHtml -match '001-good1/SecurityAssessment.html') 'batch HTML escapes data and links local reports'
    Assert-Remote ($batchJson -notmatch 'synthetic-only-password|synthetic-user|Credential' -and $batchHtml -notmatch 'synthetic-only-password|synthetic-user|Credential') 'credentials are not persisted in the batch artifacts'
    $badBatch = [pscustomobject]@{RunId=$batchId.ToString('N');ClientName='x';Targets=@([pscustomobject]@{ComputerName='server';Status='Completed';Error='';ReportPath='../outside.html';Summary=$null})}
    Assert-Rejected { Export-WskRemoteBatch -Batch $badBatch -OutputDirectory $output } 'relative report link'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName @('one','two') -Operation Preview } 'exactly one'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName @('one','two') -Operation Apply -Approved -PlanPath 'unused.json' -ControlId WSK-001 } 'exactly one'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName one -Operation Apply } 'reviewed PlanPath'
    Assert-Remote ($script:targetCalls.Count -eq 3) 'invalid hardening requests do not contact targets'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName one -Operation Preview -Approved } 'require Operation Apply'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName one -Operation Assess -ControlId WSK-001 } 'require Operation Apply'
    $preview = Invoke-WskRemoteOperation @base -ComputerName one -Operation Preview
    Assert-Remote ($preview.ExitCode -eq 3) 'preview with no eligible action is incomplete, not successful'
    $script:hardeningReady = $true
    $preview = Invoke-WskRemoteOperation @base -ComputerName one -Operation Preview
    Assert-Remote ($preview.ExitCode -eq 0) 'preview with a Ready action returns success'
    $planPath = Join-Path $output 'reviewed-plan.json'
    [pscustomobject]@{ClientName=$base.ClientName} | ConvertTo-Json | Set-Content -LiteralPath $planPath -Encoding UTF8
    $apply = Invoke-WskRemoteOperation @base -ComputerName one -Operation Apply -PlanPath $planPath -ControlId WSK-001 -Approved
    Assert-Remote ($apply.ExitCode -eq 0) 'verified remote apply returns success'
    $script:hardeningFailed = $true
    $apply = Invoke-WskRemoteOperation @base -ComputerName one -Operation Apply -PlanPath $planPath -ControlId WSK-001 -Approved
    Assert-Remote ($apply.ExitCode -eq 1) 'failed remote verification is not reported as success'

    # Exercise the actual per-host orchestration with every remoting primitive mocked.
    $script:transport = [Collections.Generic.List[object]]::new()
    $script:remoteFailure = $false
    $script:workerTimeout = $false
    $script:downloadFailure = $false
    $script:transportId = [guid]::NewGuid()
    $script:remoteOperation = 'Assess'
    function New-PSSessionOption {
        param($OpenTimeout,$OperationTimeout,$CancelTimeout,$IdleTimeout)
        Assert-Remote ($OpenTimeout -eq 15000 -and $OperationTimeout -eq 60000 -and $CancelTimeout -eq 10000 -and $IdleTimeout -eq 180000) 'WinRM timeouts are bounded'
        return [pscustomobject]@{Mock=$true}
    }
    function New-PSSession {
        param($ComputerName,$ConfigurationName,$SessionOption,$Credential,[switch]$UseSSL,$ErrorAction)
        Assert-Remote ($ConfigurationName -ceq 'Microsoft.PowerShell') 'uses the native Windows PowerShell endpoint'
        $script:transport.Add([pscustomobject]@{Kind='Connect';Credential=$Credential;SSL=[bool]$UseSSL})
        return [pscustomobject]@{Name='mock-session'}
    }
    function Invoke-Command {
        param($Session,$ScriptBlock,[object[]]$ArgumentList,[switch]$AsJob,$ErrorAction)
        if ($ArgumentList.Count -eq 1) {
            $script:transport.Add([pscustomobject]@{Kind='Stage'})
            return (Join-Path ([IO.Path]::GetTempPath()) ('WintelSecurityKit-Remote-' + $ArgumentList[0]))
        }
        if ($ArgumentList.Count -eq 2) {
            $script:transport.Add([pscustomobject]@{Kind='Cleanup';Path=$ArgumentList[0]})
            return
        }
        Assert-Remote ($ArgumentList.Count -eq 8 -and $ArgumentList[3] -ceq $script:transportId.ToString('N')) 'worker receives primitive request arguments and full correlation'
        Assert-Remote ([bool]$AsJob) 'worker is a job so execution duration can be bounded'
        $script:transport.Add([pscustomobject]@{Kind='Worker'})
        if ($script:remoteFailure) { throw 'Synthetic connection closed after dispatch' }
        $doc = [pscustomobject]@{RunId=$script:transportId.ToString('N');Marker=$true}
        $backup = if ($script:remoteOperation -eq 'Apply') { 'C:\ProgramData\WintelSecurityKit\Backups\12345678-abcd-4567-89ab-123456789abc' } else { $null }
        $json = [pscustomobject]@{Operation=$script:remoteOperation;RunId=$script:transportId.ToString('N');Document=$doc;BackupDirectory=$backup} | ConvertTo-Json -Depth 8 -Compress
        $state = if ($script:workerTimeout) { 'Running' } else { 'Completed' }
        return [pscustomobject]@{State=$state;Payload=$json}
    }
    function Wait-Job {
        param($Job,$Timeout,$ErrorAction)
        Assert-Remote ($Timeout -eq 300) 'worker has a five-minute wall-clock execution limit'
        if (-not $script:workerTimeout) { return $Job }
    }
    function Receive-Job { param($Job,$ErrorAction); return $Job.Payload }
    function Stop-Job { param($Job,$ErrorAction); $Job.State='Stopped'; $script:transport.Add([pscustomobject]@{Kind='StopJob'}) }
    function Remove-Job { param($Job,[switch]$Force,$ErrorAction); $script:transport.Add([pscustomobject]@{Kind='RemoveJob'}) }
    function Copy-Item {
        param($LiteralPath,$Destination,$ToSession,$FromSession,[switch]$Recurse,$ErrorAction)
        $kind = if ($ToSession) { 'Upload' } else { 'Download' }
        if ($kind -eq 'Download' -and $script:downloadFailure) { throw 'Synthetic download failure' }
        $script:transport.Add([pscustomobject]@{Kind=$kind;Path=@($LiteralPath);Destination=$Destination;Recurse=[bool]$Recurse})
    }
    function Remove-PSSession {
        param($Session,$ErrorAction)
        $script:transport.Add([pscustomobject]@{Kind='Close'})
    }
    $perHost = @{ComputerName='mock-server';KitRoot=$root;BaselinePath=$base.BaselinePath;OutputDirectory=(Join-Path $output 'transport');ClientName='Fixture';Credential=$script:testCredential;UseSSL=$true;RunId=$script:transportId}
    $returned = & $realTarget @perHost
    Assert-Remote ($returned.Marker -is [bool]) 'native per-host worker returns parsed JSON data'
    $uploads = @($script:transport | Where-Object Kind -eq Upload)
    Assert-Remote ($uploads.Count -eq 2 -and $uploads[0].Path.Count -eq 3 -and @($uploads[0].Path | Where-Object { [IO.Path]::GetFileName($_) -notin @('Assessment.psm1','Collectors.psm1','Reporting.psm1') }).Count -eq 0) 'assessment transfers only the allowlisted modules and baseline'
    Assert-Remote (@($script:transport | Where-Object Kind -eq Download).Count -eq 3 -and @($script:transport | Where-Object Kind -eq Cleanup).Count -eq 1 -and $script:transport[$script:transport.Count-1].Kind -eq 'Close') 'assessment reports are copied and session/stage cleaned'
    Assert-Remote ([object]::ReferenceEquals($script:transport[0].Credential,$script:testCredential) -and $script:transport[0].SSL) 'credential object is passed directly to WinRM with selected transport'

    $script:transport.Clear(); $script:remoteOperation='Apply'
    $null = & $realTarget @perHost -Operation Apply -PlanPath 'synthetic-plan.json' -ControlId WSK-001 -Approved
    $downloads = @($script:transport | Where-Object Kind -eq Download)
    $backupCopy = @($downloads | Where-Object Recurse)
    Assert-Remote ($backupCopy.Count -eq 1 -and $backupCopy[0].Path[0] -like 'C:\ProgramData\WintelSecurityKit\Backups\*' -and $backupCopy[0].Destination -eq (Join-Path $perHost.OutputDirectory 'Backup')) 'apply copies durable target backups to the controller'
    $cleanups = @($script:transport | Where-Object Kind -eq Cleanup)
    Assert-Remote ($cleanups.Count -eq 1 -and $cleanups[0].Path -notlike '*ProgramData*') 'cleanup never targets the durable backup directory'

    $script:transport.Clear(); $script:remoteFailure=$true
    Assert-Rejected { & $realTarget @perHost -Operation Apply -PlanPath 'synthetic-plan.json' -ControlId WSK-001 -Approved } 'outcome UNKNOWN'
    Assert-Remote (@($script:transport | Where-Object Kind -eq Cleanup).Count -eq 0 -and $script:transport[$script:transport.Count-1].Kind -eq 'Close') 'unknown apply outcome preserves staging and closes the controller session'
    $script:transport.Clear(); $script:remoteOperation='Assess'
    Assert-Rejected { & $realTarget @perHost } 'connection closed'
    Assert-Remote (@($script:transport | Where-Object Kind -eq Cleanup).Count -eq 1 -and $script:transport[$script:transport.Count-1].Kind -eq 'Close') 'assessment errors still clean staging and session'
    $script:transport.Clear(); $script:remoteFailure=$false; $script:workerTimeout=$true
    Assert-Rejected { & $realTarget @perHost } 'execution limit'
    Assert-Remote (@($script:transport | Where-Object Kind -eq StopJob).Count -eq 1 -and @($script:transport | Where-Object Kind -eq Cleanup).Count -eq 1) 'timed-out assessment worker is stopped before owned staging cleanup'
    $script:transport.Clear(); $script:remoteOperation='Apply'
    Assert-Rejected { & $realTarget @perHost -Operation Apply -PlanPath 'synthetic-plan.json' -ControlId WSK-001 -Approved } 'outcome UNKNOWN'
    Assert-Remote (@($script:transport | Where-Object Kind -eq StopJob).Count -eq 1 -and @($script:transport | Where-Object Kind -eq Cleanup).Count -eq 0) 'timed-out apply remains uncertain and preserves its staging'
    $script:transport.Clear(); $script:workerTimeout=$false; $script:downloadFailure=$true
    Assert-Rejected { & $realTarget @perHost -Operation Apply -PlanPath 'synthetic-plan.json' -ControlId WSK-001 -Approved } 'apply completed.*returning its artifacts failed'
    Assert-Remote (@($script:transport | Where-Object Kind -eq Cleanup).Count -eq 0) 'known apply outcome with failed download preserves recovery artifacts'
    $script:downloadFailure=$false
    # Execute the fixed worker script itself with only data and provider mocks.
    # This checks the contract at the remote end, not just the controller arguments.
    function Import-Module { param($Name,[switch]$Force,$ErrorAction) }
    function Import-WskBaseline {
        param($Path)
        return [pscustomobject]@{Id='fixture';Version='1';Controls=@([pscustomobject]@{Id='WSK-001';Assessment='Automated';Roles=@('MemberServer');Releases=@('2022');Fact='Firewall.Domain.Enabled'})}
    }
    function Import-WskExceptions { param($Path); return [pscustomobject]@{ControlId='WSK-001';Marker='approved-fixture'} }
    function Get-FileHash { param($LiteralPath,$Algorithm); return [pscustomobject]@{Hash=('a' * 64)} }
    function Get-WskContext { return [pscustomobject]@{Supported=$true;OSCaption='Synthetic';BuildNumber='20348';Role='MemberServer';ServerRelease='2022';ComputerName='worker-server'} }
    function Get-WskFacts { param($FactNames); return @{'Firewall.Domain.Enabled'=[pscustomobject]@{State='Collected';Value=$false;Evidence='Synthetic';Reason=''}} }
    function Invoke-WskEvaluation {
        param($Baseline,$Context,$Facts,$Exceptions,$ClientName,$RunId)
        Assert-Remote (@($Exceptions).Count -eq 1 -and $Exceptions[0].Marker -ceq 'approved-fixture') 'assessment worker passes the staged exception ledger'
        return [pscustomobject]@{RunId=$RunId.ToString('N');Results=@();Summary=@{Pass=0;Fail=0;Review=0;Error=0;Excepted=1;Evaluated=1}}
    }
    function New-WskHardeningPlan {
        param($Baseline,$BaselineSha256,$Context,$Facts,$ClientName,$RunId,$Exceptions)
        Assert-Remote (@($Exceptions).Count -eq 1 -and $Exceptions[0].Marker -ceq 'approved-fixture') 'preview worker passes matching exceptions to hardening'
        return [pscustomobject]@{RunId=$RunId.ToString('N');Actions=@([pscustomobject]@{Status='Blocked'})}
    }
    function Invoke-WskHardeningPlan {
        param($Plan,$Baseline,$BaselineSha256,$ControlId,$BackupDirectory,[switch]$Approved,$RunId,$Exceptions)
        Assert-Remote (@($Exceptions).Count -eq 1 -and $Exceptions[0].Marker -ceq 'approved-fixture') 'apply worker rechecks the current exception ledger'
        Assert-Remote ($Approved -and $ControlId.Count -eq 1 -and $ControlId[0] -ceq 'WSK-001') 'worker forwards only explicit selected controls with acknowledgement'
        Assert-Remote ($BackupDirectory -ceq (Join-Path $env:ProgramData 'WintelSecurityKit\Backups')) 'worker requests persistent target backups outside staging'
        return [pscustomobject]@{RunId=$RunId.ToString('N');Results=@();BackupDirectoryPath=(Join-Path $BackupDirectory '12345678-abcd-4567-89ab-123456789abc')}
    }
    function Export-WskReport { param($Report,$OutputDirectory) }
    function Export-WskHardeningReport { param($Document,$OutputDirectory,$Kind) }
    $workerStage = Join-Path $output 'worker-fixture'
    $null = New-Item -Path $workerStage -ItemType Directory
    [pscustomobject]@{ClientName='Fixture'} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $workerStage 'plan.json') -Encoding UTF8
    foreach ($operation in @('Assess','Preview','Apply')) {
        $workerJson = & $script:RemoteWorker -StagePath $workerStage -Operation $operation -ClientName 'Fixture' -RunId $id.ToString('N') -ControlId @('WSK-001') -Approved $true -HasExceptions $true -RequestedComputerName 'worker-server'
        $workerPayload = ConvertFrom-WskRemotePayload -Json $workerJson -RunId $id -Operation $operation
        Assert-Remote ($workerPayload.Operation -ceq $operation) "Actual $operation worker serializes a correlated document."
    }
    # Transport routing uses only local mocks, including executable validation.
    $script:psExecCalls = [Collections.Generic.List[object]]::new()
    $script:psExecResolutions = 0
    function Resolve-WskPsExecExecutable { param($PsExecPath); $script:psExecResolutions++; return $PsExecPath }
    function Invoke-WskPsExecTarget {
        param($ComputerName,$KitRoot,$BaselinePath,$ExceptionsPath,$ClientName,$OutputDirectory,$Operation,$PlanPath,$ControlId,$Approved,$RunId,$PsExecPath,$AcceptPsExecEula)
        $script:psExecCalls.Add([pscustomobject]@{ComputerName=$ComputerName;Operation=$Operation;Path=$PsExecPath;Accepted=$AcceptPsExecEula;Approved=$Approved;Controls=@($ControlId)})
        if ($ComputerName -eq 'broken') { throw 'Synthetic PsExec connection failure' }
        $null = [IO.Directory]::CreateDirectory($OutputDirectory)
        if ($Operation -eq 'Preview') { return [pscustomobject]@{RunId=$RunId.ToString('N');Actions=@([pscustomobject]@{Status='Ready'})} }
        if ($Operation -eq 'Apply') { return [pscustomobject]@{RunId=$RunId.ToString('N');Results=@([pscustomobject]@{Status='Applied';Verified=$true})} }
        return [pscustomobject]@{RunId=$RunId.ToString('N');Summary=[pscustomobject]@{Pass=1;Fail=0;Review=0;Error=0;Excepted=0;Evaluated=1}}
    }
    function Invoke-WskRemoteTarget { throw 'PsExec must never fall back to WinRM.' }
    $psBase = @{KitRoot=$root;BaselinePath=$base.BaselinePath;OutputDirectory=$output;ClientName='Fixture';Transport='psexec';PsExecPath='C:\Approved tools\PsExec64.exe';AcceptPsExecEula=$true}
    $psBatch = Invoke-WskRemoteOperation @psBase -ComputerName @('one','broken','two')
    Assert-Remote ($script:psExecCalls.Count -eq 3 -and $script:psExecResolutions -eq 1) 'PsExec batch resolves executable once and dispatches each explicit target'
    Assert-Remote ($psBatch.Transport -ceq 'PsExec' -and $psBatch.Document.Transport -ceq 'PsExec' -and $psBatch.ExitCode -eq 1) 'PsExec transport is canonicalized and recorded with batch failure'
    Assert-Remote ($psBatch.Document.Targets[0].Status -eq 'Completed' -and $psBatch.Document.Targets[1].Status -eq 'Failed' -and $psBatch.Document.Targets[2].Status -eq 'Completed') 'PsExec failure does not discard or skip other targets'
    Assert-Remote (@($script:psExecCalls | Where-Object { $_.Path -cne $psBase.PsExecPath -or -not $_.Accepted }).Count -eq 0) 'executable path and license acceptance reach each PsExec target'
    Assert-Rejected { Invoke-WskRemoteOperation @psBase -ComputerName one -Credential $script:testCredential } 'current Windows account'
    Assert-Rejected { Invoke-WskRemoteOperation @psBase -ComputerName one -UseSSL } 'WinRM-only'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName one -Transport PsExec } 'AcceptPsExecEula'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName one -PsExecPath 'unused.exe' } 'require Transport PsExec'
    Assert-Rejected { Invoke-WskRemoteOperation @base -ComputerName one -AcceptPsExecEula } 'require Transport PsExec'
    Assert-Rejected { Invoke-WskRemoteOperation @psBase -ComputerName @('one','two') -Operation Preview } 'exactly one'
    Assert-Rejected { Invoke-WskRemoteOperation @psBase -ComputerName one -Operation Apply } 'reviewed PlanPath'
    Assert-Remote ($script:psExecCalls.Count -eq 3 -and $script:psExecResolutions -eq 1) 'invalid PsExec requests stop before executable resolution or remote dispatch'
    $psPreview = Invoke-WskRemoteOperation @psBase -ComputerName one -Operation Preview
    $psApply = Invoke-WskRemoteOperation @psBase -ComputerName one -Operation Apply -PlanPath (Join-Path $workerStage 'plan.json') -ControlId WSK-001 -Approved
    Assert-Remote ($psPreview.ExitCode -eq 0 -and $psApply.ExitCode -eq 0 -and $script:psExecCalls[3].Operation -ceq 'Preview' -and $script:psExecCalls[4].Operation -ceq 'Apply') 'single-server PsExec preview and apply use the selected transport'
    Assert-Remote ($script:psExecCalls[4].Approved -and $script:psExecCalls[4].Controls.Count -eq 1 -and $script:psExecCalls[4].Controls[0] -ceq 'WSK-001') 'PsExec receives only explicitly approved selected controls'
    Write-Host "PASS: $script:checks remote parsing, isolation, transport, correlation, credential, report, backup and cleanup assertions. No remote connections were made."
} $root $output
