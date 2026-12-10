#requires -Version 5.1
<# Offline hardening contracts. All inventory, native setting reads and mutations are mocked. #>
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$output=Join-Path $PSScriptRoot ('Output\hardening-' + [guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $output
Import-Module (Join-Path $root 'Modules\Assessment.psm1') -Force
$module=Import-Module (Join-Path $root 'Modules\Hardening.psm1') -Force -PassThru
& $module {
    param($TestRoot,$KitRoot)
    $script:passed=0; $script:failed=0; $script:testRoot=$TestRoot
    function Assert-Test { param([bool]$Condition,[string]$Message='Assertion failed.'); if (-not $Condition) { throw $Message } }
    function Assert-Rejected { param([scriptblock]$Action,[string]$Pattern=''); $message=''; try { & $Action | Out-Null } catch { $message=$_.Exception.Message }; Assert-Test ($message -ne '') 'Expected rejection.'; if ($Pattern) { Assert-Test ($message -match $Pattern) "Wrong rejection: $message" } }
    function Copy-TestValue { param($Value); return (ConvertTo-Json -InputObject $Value -Depth 40 | ConvertFrom-Json) }
    function Test-Case { param([string]$Name,[scriptblock]$Action); try { Reset-Fixture; & $Action; $script:passed++; Write-Host "PASS $Name" } catch { $script:failed++; Write-Host "FAIL $Name : $($_.Exception.Message)" -ForegroundColor Red } }
    function New-TestControl {
        param([string]$Id,[string]$Kind,[string]$Fact,$Desired,[string]$Operator='Equals',$Expected=$Desired)
        $h=[ordered]@{Kind=$Kind;Value=$Desired;RestartRequired=($Kind -eq 'Registry');Impact='Synthetic impact only'}
        if ($Kind -eq 'Registry') { $h.ValueKind='DWord' }
        return [pscustomobject]@{Id=$Id;Title="Synthetic $Id";Category='Testing';Severity='Medium';Assessment='Automated';Roles=@('MemberServer','StandaloneServer','DomainController');Releases=@('2019','2022','2025');Fact=$Fact;Operator=$Operator;Expected=$Expected;ExpectedDisplay='Synthetic expectation';Rationale='Test';Remediation='Test';SourceUrl='https://learn.microsoft.com/windows-server/';Hardening=[pscustomobject]$h}
    }
    function New-TestFact { param($Value,[string]$State='Collected'); return [pscustomobject]@{State=$State;Value=$Value;Evidence='Synthetic';Reason='Synthetic'} }
    function Reset-Fixture {
        $script:context=[pscustomobject]@{ComputerName='SYNTHETIC';MachineId='12345678-abcd-4567-89ab-123456789abc';Role='MemberServer';ServerRelease='2022';Supported=$true;IsAdministrator=$true;Is64Bit=$true;CollectedAtUtc=[datetime]::UtcNow.ToString('o');OSCaption='Synthetic Server';OSVersion='10.0';BuildNumber='20348'}
        $script:hash='a'*64
        $script:controls=@(
            (New-TestControl 'REG' 'Registry' 'Registry|SOFTWARE\WskOfflineFixture|Enabled' 1),
            (New-TestControl 'FIRE' 'Firewall' 'Firewall.Domain.Enabled' $true),
            (New-TestControl 'SERVER' 'SmbServer' 'SmbServer.RequireSecuritySignature' $true),
            (New-TestControl 'CLIENT' 'SmbClient' 'SmbClient.RequireSecuritySignature' $true),
            (New-TestControl 'PASSWORD' 'AccountPolicy' 'SecurityPolicy.MinimumPasswordLength' 14 'GreaterOrEqual' 14)
        )
        $script:baseline=[pscustomobject]@{SchemaVersion='1.0';Id='synthetic-hardening';Name='Synthetic';Version='1.0.0';Framework='Test';Description='Synthetic';SourceUrls=@('https://learn.microsoft.com/windows-server/');Controls=$script:controls}
        $script:account=[pscustomobject]@{MinimumPasswordLength=8;PasswordComplexity=0;PasswordHistorySize=0;LockoutBadCount=0;LockoutDuration=30;ResetLockoutCount=30;ClearTextPassword=0}
        $script:facts=@{}; $script:local=@{}
        foreach ($control in $script:controls) {
            $value=$false; if ($control.Hardening.Kind -eq 'Registry') { $value=0 }; if ($control.Hardening.Kind -eq 'AccountPolicy') { $value=8 }
            $script:facts[$control.Fact]=New-TestFact $value
            $localValue=$value; $kind='Boolean'; $related=$null
            if ($control.Hardening.Kind -eq 'Registry') { $kind='DWord' }
            if ($control.Hardening.Kind -eq 'Firewall') { $kind='FirewallEnum'; $localValue='NotConfigured' }
            if ($control.Hardening.Kind -eq 'AccountPolicy') { $kind='Integer'; $related=Copy-TestValue $script:account }
            $script:local[$control.Fact]=[pscustomobject]@{Exists=$true;ValueKind=$kind;Value=$localValue;Source='Synthetic native source';Related=$related}
        }
        $script:writes=New-Object 'System.Collections.Generic.List[string]'; $script:groupWrites=0; $script:lastBackup=''
        $script:denyBackup=$false; $script:failFact=''; $script:verificationFail=''; $script:malformedAfter=''; $script:snapshotFailure=''; $script:WskMutationApproved=$false
    }
    function New-TestPlan {
        # Apply consumes a saved JSON artifact, independent of the live inventory.
        $plan=New-WskHardeningPlan -Baseline $script:baseline -BaselineSha256 $script:hash -Context $script:context -Facts $script:facts -ClientName 'Customer A'
        return (Copy-TestValue $plan)
    }
    function Apply-TestPlan {
        param($Plan,[string[]]$Ids=@('REG'),[object[]]$Exceptions=@())
        return (Invoke-WskHardeningPlan -Plan $Plan -Baseline $script:baseline -BaselineSha256 $script:hash -ControlId $Ids -BackupDirectory $script:testRoot -Approved -Exceptions $Exceptions)
    }
    # Save the native implementations for targeted tests with provider commands mocked.
    $script:nativeSetter=${function:Set-WskHardeningValue}
    $script:nativeAccountSetter=${function:Set-WskHardeningAccountPolicy}
    $script:nativeAccountReader=${function:Read-WskLocalAccountPolicy}
    function Import-WskHardeningCollectors {}
    function Get-WskContext { return (Copy-TestValue $script:context) }
    function Get-WskHardeningEffectiveFacts {
        param([string[]]$FactNames)
        $selected=@{}; foreach ($name in $FactNames) { if ($script:facts.ContainsKey($name)) { $selected[$name]=Copy-TestValue $script:facts[$name] } }; return $selected
    }
    function Get-WskHardeningSnapshot {
        param($Target,[hashtable]$Cache=@{})
        if ($script:snapshotFailure -eq $Target.Fact) { throw 'Synthetic provider unavailable.' }
        if (-not $script:local.ContainsKey($Target.Fact)) { throw 'Unexpected test target.' }
        return (Copy-TestValue $script:local[$Target.Fact])
    }
    function New-WskProtectedBackupDirectory {
        param([string]$BackupDirectory)
        if ($script:denyBackup) { throw 'Synthetic backup access denied.' }
        $script:lastBackup=Join-Path $BackupDirectory ([guid]::NewGuid().ToString('N'))
        $null=New-Item -ItemType Directory -Path $script:lastBackup
        return $script:lastBackup
    }
    function Read-WskLocalAccountPolicy {
        param([string]$OutputDirectory)
        if ($OutputDirectory) { [IO.File]::WriteAllText((Join-Path $OutputDirectory 'local-policy.inf'),'Synthetic export; no host queried.') }
        return (Copy-TestValue $script:account)
    }
    function Set-TestValue {
        param($Target)
        Assert-Test $script:WskMutationApproved 'Mutation gate was not enabled by approved executor.'
        $backup=Join-Path $script:lastBackup 'HardeningBackup.json'
        Assert-Test ([IO.File]::Exists($backup)) 'Backup was missing before a mutation.'
        $saved=Get-Content -LiteralPath $backup -Raw | ConvertFrom-Json
        Assert-Test (@($saved.Settings | Where-Object { $_.Target.Fact -eq $Target.Fact }).Count -eq 1) 'Mutation target absent from durable backup.'
        $script:writes.Add($Target.Fact)
        $script:local[$Target.Fact].Value=$Target.Value
        $script:local[$Target.Fact].Exists=$true
        if ($Target.Kind -eq 'AccountPolicy') { $script:account.($Target.Property)=$Target.Value }
        if ($script:verificationFail -ne $Target.Fact) { $script:facts[$Target.Fact]=New-TestFact $Target.Value }
        if ($script:malformedAfter -eq $Target.Fact) { $script:facts[$Target.Fact]=[pscustomobject]@{Value=$Target.Value} }
        if ($script:failFact -eq $Target.Fact) { throw 'Synthetic setter failed after a possible partial change.' }
    }
    function Set-WskHardeningValue { param($Target,[switch]$Approved); Assert-Test $Approved; Set-TestValue $Target }
    function Set-WskHardeningAccountPolicy {
        param([object[]]$Targets,[string]$BackupDirectory,[switch]$Approved)
        Assert-Test $Approved; Assert-Test ([IO.File]::Exists((Join-Path $BackupDirectory 'local-policy.inf'))) 'Missing full local-policy backup.'
        $script:groupWrites++; foreach ($target in $Targets) { Set-TestValue $target }
    }

    Test-Case 'Bundled 28 action definitions validate without host inventory' {
        $bundled=Get-Content -LiteralPath (Join-Path $KitRoot 'Baselines\windows-server-foundation.v1.json') -Raw | ConvertFrom-Json
        $actions=@($bundled.Controls | Where-Object { $null -ne $_.PSObject.Properties['Hardening'] })
        Assert-Test ($actions.Count -eq 28)
        foreach ($control in $actions) { $null=Assert-WskHardeningControl $control }
    }
    Test-Case 'Preview records native and effective evidence without changing settings' {
        $plan=New-TestPlan
        Assert-Test ($plan.Actions.Count -eq 5 -and @($plan.Actions | Where-Object Status -eq Ready).Count -eq 5)
        Assert-Test ($plan.Actions[1].Current.Local.Value -eq 'NotConfigured' -and $plan.Actions[1].Current.Effective.Value -eq $false)
        Assert-Test ($script:writes.Count -eq 0 -and $script:lastBackup -eq '')
    }
    Test-Case 'Approved all-family apply backs up first and verifies each value' {
        $plan=New-TestPlan; $operation=[guid]::NewGuid()
        $r=Invoke-WskHardeningPlan -Plan $plan -Baseline $script:baseline -BaselineSha256 $script:hash -ControlId $script:controls.Id -BackupDirectory $script:testRoot -Approved -RunId $operation
        Assert-Test ($r.Results.Count -eq 5 -and @($r.Results | Where-Object { $_.Status -eq 'Applied' -and $_.Verified }).Count -eq 5)
        Assert-Test ($script:writes.Count -eq 5 -and $script:groupWrites -eq 1 -and $r.RequiresRestart)
        Assert-Test ($r.RunId -ceq $operation.ToString('N') -and $r.PlanId -ceq $plan.PlanId)
        $backup=Get-Content -LiteralPath $r.BackupPath -Raw | ConvertFrom-Json
        Assert-Test ($backup.Settings.Count -eq 5 -and $backup.Settings[0].Before.Local.Value -eq 0 -and $backup.Settings[1].Before.Local.Value -eq 'NotConfigured')
        Assert-Test ([IO.File]::Exists((Join-Path $r.BackupDirectoryPath 'HardeningResult.json')) -and -not $script:WskMutationApproved)
    }
    Test-Case 'Selection changes only explicitly selected Ready controls' {
        $r=Apply-TestPlan (New-TestPlan) @('SERVER')
        Assert-Test ($r.Results.Count -eq 1 -and $script:writes.Count -eq 1 -and $script:writes[0] -eq $script:controls[2].Fact)
    }
    Test-Case 'Missing approval and direct native setter calls are rejected' {
        $plan=New-TestPlan
        Assert-Rejected { Invoke-WskHardeningPlan -Plan $plan -Baseline $script:baseline -BaselineSha256 $script:hash -ControlId REG -BackupDirectory $script:testRoot } 'Approved'
        Assert-Rejected { & $script:nativeSetter -Target $plan.Actions[0].Target -Approved } 'backup preflight'
        Assert-Rejected { & $script:nativeAccountSetter -Targets @($plan.Actions[4].Target) -BackupDirectory $script:testRoot -Approved } 'backup'
        Assert-Test ($script:writes.Count -eq 0)
    }
    Test-Case 'Missing, duplicate, unknown or unready selections cannot write' {
        $plan=New-TestPlan
        foreach ($ids in @(@('REG','REG'),@('missing'),@(''))) { Assert-Rejected { Apply-TestPlan $plan $ids } }
        $plan.Actions[0].Status='AlreadyCompliant'; Assert-Rejected { Apply-TestPlan $plan } 'Ready'
        Assert-Test ($script:writes.Count -eq 0 -and $script:lastBackup -eq '')
    }
    Test-Case 'Runtime elevation and supported host requirements are rechecked' {
        $plan=New-TestPlan
        foreach ($name in @('IsAdministrator','Supported','Is64Bit')) { $script:context.$name=$false; Assert-Rejected { Apply-TestPlan $plan } 'elevated'; $script:context.$name=$true }
        $script:context.MachineId='00000000-0000-0000-0000-000000000000'; Assert-Rejected { Apply-TestPlan $plan } 'UUID'
        Assert-Test ($script:writes.Count -eq 0)
    }
    Test-Case 'Plan expiry, future creation and invalid plan identity are rejected' {
        foreach ($created in @([datetime]::UtcNow.AddHours(-25).ToString('o'),[datetime]::UtcNow.AddHours(1).ToString('o'),'invalid')) { $p=New-TestPlan; $p.CreatedAtUtc=$created; Assert-Rejected { Apply-TestPlan $p } 'expired|invalid creation' }
        $p=New-TestPlan; $p.PlanId='invalid'; Assert-Rejected { Apply-TestPlan $p } 'identity'
    }
    Test-Case 'Plan machine, role, release and baseline identity bind Apply' {
        foreach ($property in @('MachineId','ComputerName','Role','ServerRelease')) {
            $p=New-TestPlan; switch ($property) { 'MachineId' {$p.Context.MachineId='22345678-abcd-4567-89ab-123456789abc'} 'ComputerName' {$p.Context.ComputerName='OTHER'} 'Role' {$p.Context.Role='StandaloneServer'} 'ServerRelease' {$p.Context.ServerRelease='2019'} }
            Assert-Rejected { Apply-TestPlan $p } 'different machine'; Reset-Fixture
        }
        foreach ($property in @('Id','Version','Sha256')) { $p=New-TestPlan; $p.Baseline.$property='changed'; Assert-Rejected { Apply-TestPlan $p } 'baseline identity' }
    }
    Test-Case 'Tampered proposed value or native target is never executed' {
        $p=New-TestPlan; $p.Actions[0].Proposed=99; Assert-Rejected { Apply-TestPlan $p } 'differs'
        $p=New-TestPlan; $p.Actions[0].Target.Path='SOFTWARE\AnotherSetting'; Assert-Rejected { Apply-TestPlan $p } 'differs'
        Assert-Test ($script:writes.Count -eq 0)
    }
    Test-Case 'Native or effective drift rejects the complete selected set before writes' {
        $p=New-TestPlan; $script:local[$script:controls[0].Fact].Value=2
        Assert-Rejected { Apply-TestPlan $p @('FIRE','REG') } 'drifted'; Assert-Test ($script:writes.Count -eq 0 -and $script:lastBackup -eq '')
        Reset-Fixture; $p=New-TestPlan; $script:facts[$script:controls[0].Fact].Value=2
        Assert-Rejected { Apply-TestPlan $p } 'drifted'
    }
    Test-Case 'Already-compliant thresholds are not weakened to an action target' {
        $script:facts[$script:controls[4].Fact].Value=20
        $p=New-TestPlan; Assert-Test ($p.Actions[4].Status -eq 'AlreadyCompliant')
        Assert-Rejected { Apply-TestPlan $p @('PASSWORD') } 'Ready'
    }
    Test-Case 'Missing registry values can be planned; other missing or errored evidence cannot' {
        $fact=$script:controls[0].Fact; $script:facts[$fact]=New-TestFact $null 'Unavailable'; $script:local[$fact].Exists=$false; $script:local[$fact].Value=$null; $script:local[$fact].ValueKind=''
        $p=New-TestPlan; Assert-Test ($p.Actions[0].Status -eq 'Ready')
        $r=Apply-TestPlan $p; Assert-Test ($r.Results[0].Status -eq 'Applied')
        Reset-Fixture; $script:facts[$script:controls[0].Fact]=New-TestFact $null 'Unavailable'; Assert-Test ((New-TestPlan).Actions[0].Status -eq 'Blocked')
        $script:facts[$script:controls[1].Fact]=New-TestFact $null 'Unavailable'; Assert-Test ((New-TestPlan).Actions[1].Status -eq 'Blocked')
        $script:facts[$script:controls[2].Fact]=New-TestFact $null 'Error'; Assert-Test ((New-TestPlan).Actions[2].Status -eq 'Blocked')
    }
    Test-Case 'Manual, unmapped, provider failure and role mismatch stay ineligible' {
        $script:controls[0].PSObject.Properties.Remove('Hardening'); $script:controls[1].Assessment='Manual'
        $script:controls[2].Roles=@('DomainController'); $script:snapshotFailure=$script:controls[3].Fact
        $p=New-TestPlan
        Assert-Test ($p.Actions[0].Status -eq 'Unsupported' -and $p.Actions[1].Status -eq 'Blocked' -and $p.Actions[2].Status -eq 'NotApplicable' -and $p.Actions[3].Status -eq 'Blocked')
    }
    Test-Case 'Domain controllers cannot receive local account-policy actions' {
        $script:context.Role='DomainController'; $p=New-TestPlan
        Assert-Test ($p.Actions[4].Status -eq 'Blocked' -and $p.Actions[4].Reason -like '*domain controllers*')
        $p.Actions[4].Status='Ready'; Assert-Rejected { Apply-TestPlan $p @('PASSWORD') } 'prohibited'
    }
    Test-Case 'Duplicate setting targets block both preview and Apply' {
        $duplicate=Copy-TestValue $script:controls[0]; $duplicate.Id='REG-DUP'; $script:baseline.Controls+=@($duplicate)
        $p=New-TestPlan; Assert-Test ($p.Actions[0].Status -eq 'Blocked' -and $p.Actions[5].Status -eq 'Blocked')
        Assert-Rejected { Apply-TestPlan $p @('FIRE') } 'Multiple applicable'
    }
    Test-Case 'Matching current exceptions prevent preview and Apply' {
        $e=[pscustomobject]@{ControlId='REG';ComputerName='SYNTHETIC';ClientName='Customer A';MachineId=$script:context.MachineId;BaselineId=$script:baseline.Id;BaselineVersion=$script:baseline.Version;Reason='Synthetic';Owner='Test';Ticket='TEST-1';ExpiresOn='2099-12-31';WskExceptionSchemaVersion='1.1'}
        $p=New-WskHardeningPlan -Baseline $script:baseline -BaselineSha256 $script:hash -Context $script:context -Facts $script:facts -ClientName 'Customer A' -Exceptions @($e)
        Assert-Test ($p.Actions[0].Status -eq 'Blocked' -and $p.Actions[0].Reason -match 'exception')
        Assert-Rejected { Apply-TestPlan (New-TestPlan) @('REG') @($e) } 'exception'
    }
    Test-Case 'Backup failure prevents every mutation' {
        $script:denyBackup=$true; Assert-Rejected { Apply-TestPlan (New-TestPlan) @('REG','FIRE') } 'backup access'
        Assert-Test ($script:writes.Count -eq 0 -and -not $script:WskMutationApproved)
    }
    Test-Case 'Partial setter failure is durable and stops remaining actions' {
        $script:failFact=$script:controls[0].Fact; $r=Apply-TestPlan (New-TestPlan) @('REG','FIRE')
        Assert-Test ($r.Results[0].Status -eq 'Failed' -and $r.Results[1].Status -eq 'Skipped' -and $script:writes.Count -eq 1)
        Assert-Test ([IO.File]::Exists((Join-Path $r.BackupDirectoryPath 'HardeningResult.json')) -and -not $script:WskMutationApproved)
    }
    Test-Case 'Effective policy override is not reported as success' {
        $script:verificationFail=$script:controls[1].Fact; $r=Apply-TestPlan (New-TestPlan) @('FIRE','SERVER')
        Assert-Test ($r.Results[0].Status -eq 'Failed' -and -not $r.Results[0].Verified -and $r.Results[1].Status -eq 'Skipped')
    }
    Test-Case 'Malformed verification evidence after a write preserves the failure result' {
        $script:malformedAfter=$script:controls[0].Fact; $r=Apply-TestPlan (New-TestPlan) @('REG','FIRE')
        Assert-Test ($r.Results[0].Status -eq 'Failed' -and $r.Results[0].Reason -match 'could not be evaluated' -and $r.Results[1].Status -eq 'Skipped')
        Assert-Test ([IO.File]::Exists((Join-Path $r.BackupDirectoryPath 'HardeningResult.json')))
    }
    Test-Case 'Lockout selections must be coherent and are applied together' {
        $script:baseline.Controls=@((New-TestControl 'RESET' 'AccountPolicy' 'SecurityPolicy.ResetLockoutCount' 60),(New-TestControl 'DURATION' 'AccountPolicy' 'SecurityPolicy.LockoutDuration' 60))
        $script:account.LockoutBadCount=10
        foreach ($c in $script:baseline.Controls) { $script:facts[$c.Fact]=New-TestFact 30; $script:local[$c.Fact]=[pscustomobject]@{Exists=$true;ValueKind='Integer';Value=30;Source='Synthetic native source';Related=(Copy-TestValue $script:account)} }
        $p=New-TestPlan; Assert-Rejected { Apply-TestPlan $p @('RESET') } 'invalid lockout'; Assert-Test ($script:writes.Count -eq 0)
        $r=Apply-TestPlan $p @('RESET','DURATION'); Assert-Test ($script:groupWrites -eq 1 -and @($r.Results | Where-Object Status -eq Applied).Count -eq 2)
    }
    Test-Case 'Metadata rejects executable fields, mismatched kinds and invalid typed values' {
        $c=Copy-TestValue $script:controls[0]; $c.Hardening | Add-Member -NotePropertyName Command -NotePropertyValue 'whoami'; Assert-Rejected { Assert-WskHardeningControl $c } 'Unsupported hardening field'
        $c=Copy-TestValue $script:controls[0]; $c.Hardening.Kind='Firewall'; Assert-Rejected { Assert-WskHardeningControl $c }
        foreach ($bad in @(-1,4294967296,0.5,'1',$true)) { $c=Copy-TestValue $script:controls[0]; $c.Hardening.Value=$bad; Assert-Rejected { Assert-WskHardeningControl $c } }
        $c=Copy-TestValue $script:controls[0]; $c.Hardening.Value=0; Assert-Rejected { Assert-WskHardeningControl $c } 'does not satisfy'
        foreach ($fact in @('Registry|SOFTWARE\\Bad|Value','Registry|HKCU\Bad|Value','Registry|SOFTWARE\..\Bad|Value','Registry|SOFTWARE\Bad|*')) { $c=Copy-TestValue $script:controls[0]; $c.Fact=$fact; Assert-Rejected { Assert-WskHardeningControl $c } }
    }
    Test-Case 'Supported registry native types and policy values retain correct types' {
        $c=Copy-TestValue $script:controls[0]; $c.Expected=4294967295; $c.Hardening.Value=4294967295
        Assert-Test ((Assert-WskHardeningControl $c).Value -eq 4294967295)
        $c.Hardening.ValueKind='String'; $c.Hardening.Value='enabled'; $c.Expected='enabled'; Assert-Test ((Assert-WskHardeningControl $c).Value -is [string])
        $c=New-TestControl 'INBOUND' 'Firewall' 'Firewall.Private.DefaultInboundAction' 'Block'; Assert-Test ((Assert-WskHardeningControl $c).Property -ceq 'DefaultInboundAction')
        $c=New-TestControl 'HISTORY' 'AccountPolicy' 'SecurityPolicy.PasswordHistorySize' 25; Assert-Rejected { Assert-WskHardeningControl $c } 'range'
    }
    Test-Case 'Native firewall and SMB setters use scoped cmdlet arguments' {
        $script:nativeCalls=New-Object 'System.Collections.Generic.List[object]'
        function Set-NetFirewallProfile { param($Name,$PolicyStore,$Enabled,$DefaultInboundAction,$ErrorAction); $script:nativeCalls.Add([pscustomobject]@{Name=$Name;Store=$PolicyStore;Enabled=$Enabled}) }
        function Set-SmbServerConfiguration { param($RequireSecuritySignature,$Confirm,$ErrorAction); $script:nativeCalls.Add([pscustomobject]@{Value=$RequireSecuritySignature;Confirm=$Confirm}) }
        function Set-SmbClientConfiguration { param($RequireSecuritySignature,$Confirm,$ErrorAction); $script:nativeCalls.Add([pscustomobject]@{Value=$RequireSecuritySignature;Confirm=$Confirm}) }
        $script:WskMutationApproved=$true
        try { foreach ($i in @(1,2,3)) { & $script:nativeSetter -Target (Assert-WskHardeningControl $script:controls[$i]) -Approved } } finally { $script:WskMutationApproved=$false }
        Assert-Test ($script:nativeCalls.Count -eq 3 -and $script:nativeCalls[0].Store -ceq 'PersistentStore' -and $script:nativeCalls[0].Name -ceq 'Domain')
        Assert-Test ($script:nativeCalls[1].Value -is [bool] -and $script:nativeCalls[1].Confirm -eq $false -and $script:nativeCalls[2].Confirm -eq $false)
    }
    Test-Case 'Native account adapter limits export and configure to scoped System Access data' {
        $script:seceditCalls=New-Object 'System.Collections.Generic.List[object]'
        function Invoke-WskHardeningSecedit {
            param([string[]]$Arguments)
            $script:seceditCalls.Add($Arguments)
            if ($Arguments -contains '/export') {
                $index=[array]::IndexOf($Arguments,'/cfg')
                [IO.File]::WriteAllText($Arguments[$index+1],"[System Access]`r`nMinimumPasswordLength = 8`r`nLockoutBadCount = 0`r`nLockoutDuration = 30`r`nResetLockoutCount = 30`r`n[Event Audit]`r`nAuditSystemEvents = 3",[Text.Encoding]::Unicode)
            }
            return 0
        }
        $directory=Join-Path $script:testRoot ('native-' + [guid]::NewGuid().ToString('N')); $null=New-Item -ItemType Directory -Path $directory
        $read=& $script:nativeAccountReader -OutputDirectory $directory
        Assert-Test ($read.MinimumPasswordLength -eq 8 -and $null -eq $read.PSObject.Properties['AuditSystemEvents'])
        $script:WskMutationApproved=$true
        try { & $script:nativeAccountSetter -Targets @((Assert-WskHardeningControl $script:controls[4])) -BackupDirectory $directory -Approved } finally { $script:WskMutationApproved=$false }
        $inf=Get-Content -LiteralPath (Join-Path $directory 'apply-policy.inf') -Raw
        Assert-Test ($inf -match '\[System Access\]' -and $inf -match 'MinimumPasswordLength = 14' -and $inf -notmatch 'AuditSystemEvents|Privilege Rights|Registry Values')
        Assert-Test ($script:seceditCalls[0] -contains 'SECURITYPOLICY' -and $script:seceditCalls[0] -notcontains '/mergedpolicy')
        Assert-Test ($script:seceditCalls[1] -contains '/overwrite' -and $script:seceditCalls[1] -contains 'SECURITYPOLICY')
    }
    Test-Case 'Report export escapes untrusted text and preserves typed evidence' {
        $plan=New-TestPlan; $plan.Context.ComputerName='<script>alert(1)</script>'; $plan.Actions[0].Reason='<img src=x>'
        $paths=Export-WskHardeningReport -Document $plan -OutputDirectory (Join-Path $script:testRoot 'reports') -Kind Plan
        $html=Get-Content -LiteralPath $paths.HtmlPath -Raw
        Assert-Test (-not $html.Contains('<script>alert(1)</script>') -and -not $html.Contains('<img src=x>'))
        $json=Get-Content -LiteralPath $paths.JsonPath -Raw | ConvertFrom-Json
        Assert-Test ($json.Actions[0].Proposed -is [int] -and $json.Actions[1].Proposed -is [bool])
        Assert-Rejected { Export-WskHardeningReport -Document $plan -OutputDirectory (Join-Path $script:testRoot 'reports') -Kind Plan }
    }
    Test-Case 'Result HTML exposes backup and restart information' {
        $result=Apply-TestPlan (New-TestPlan)
        $result.BackupPath='C:\Synthetic\<backup>\HardeningBackup.json'
        $paths=Export-WskHardeningReport -Document $result -OutputDirectory (Join-Path $script:testRoot 'result-report') -Kind Result
        $html=Get-Content -LiteralPath $paths.HtmlPath -Raw
        Assert-Test ($html.Contains('C:\Synthetic\&lt;backup&gt;\HardeningBackup.json') -and -not $html.Contains('<backup>'))
        Assert-Test ($html.Contains('Restart flagged by selected actions: <strong>True</strong>') -and $html.Contains('href="HardeningResult.json"'))
    }
    Write-Host "Hardening tests: $script:passed passed; $script:failed failed. No live inventory or security changes."
    if ($script:failed -gt 0) { throw "$script:failed hardening test(s) failed." }
} $output $root
