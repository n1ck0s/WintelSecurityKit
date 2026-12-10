#requires -Version 5.1
Set-StrictMode -Version Latest
$script:WskMutationApproved = $false

function Test-WskHardeningNumber {
    param($Value)
    return ($Value -is [byte] -or $Value -is [int16] -or $Value -is [int32] -or $Value -is [int64] -or $Value -is [uint32] -or $Value -is [uint64] -or $Value -is [decimal] -or $Value -is [double] -or $Value -is [single])
}

function Test-WskHardeningComparison {
    param($Value,[string]$Operator,$Expected)
    function Equal($a,$b) {
        if (Test-WskHardeningNumber $b) { return ((Test-WskHardeningNumber $a) -and [decimal]$a -eq [decimal]$b) }
        if ($b -is [bool]) { return ($a -is [bool] -and $a -eq $b) }
        return ($a -is [string] -and $b -is [string] -and [string]::Equals($a,$b,[StringComparison]::OrdinalIgnoreCase))
    }
    switch -CaseSensitive ($Operator) {
        'Equals' { return (Equal $Value $Expected) }
        'NotEquals' {
            $compatible = ((Test-WskHardeningNumber $Value) -and (Test-WskHardeningNumber $Expected)) -or ($Value -is [bool] -and $Expected -is [bool]) -or ($Value -is [string] -and $Expected -is [string])
            return ($compatible -and -not (Equal $Value $Expected))
        }
        'GreaterOrEqual' { return ((Test-WskHardeningNumber $Value) -and (Test-WskHardeningNumber $Expected) -and [decimal]$Value -ge [decimal]$Expected) }
        'LessOrEqual' { return ((Test-WskHardeningNumber $Value) -and (Test-WskHardeningNumber $Expected) -and [decimal]$Value -le [decimal]$Expected) }
        'Between' { return ((Test-WskHardeningNumber $Value) -and $Expected -is [array] -and $Expected.Count -eq 2 -and [decimal]$Value -ge [decimal]$Expected[0] -and [decimal]$Value -le [decimal]$Expected[1]) }
        'In' { foreach ($candidate in $Expected) { if (Equal $Value $candidate) { return $true } }; return $false }
        default { return $false }
    }
}

function Assert-WskHardeningControl {
    <# Pure metadata validation. Returns a normalized target; performs no inventory or writes. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Control)
    if ($null -eq $Control.PSObject.Properties['Hardening'] -or $null -eq $Control.Hardening) { throw 'No reviewed hardening action is defined.' }
    $h = $Control.Hardening
    foreach ($field in @('Kind','Value','RestartRequired','Impact')) {
        if ($null -eq $h.PSObject.Properties[$field]) { throw "Hardening requires '$field'." }
    }
    foreach ($property in $h.PSObject.Properties) { if ($property.Name -cnotin @('Kind','Value','ValueKind','RestartRequired','Impact')) { throw "Unsupported hardening field '$($property.Name)'." } }
    if ($Control.Assessment -cne 'Automated') { throw 'Hardening requires an automated control.' }
    if ($h.Kind -cnotin @('Registry','Firewall','SmbServer','SmbClient','AccountPolicy')) { throw 'Unsupported hardening kind.' }
    if ($h.RestartRequired -isnot [bool] -or $h.Impact -isnot [string] -or [string]::IsNullOrWhiteSpace($h.Impact)) { throw 'Hardening requires a boolean RestartRequired and a nonempty Impact.' }
    if ($Control.Fact -isnot [string] -or [string]::IsNullOrWhiteSpace($Control.Fact)) { throw 'Hardening requires an allowlisted fact.' }
    $target = [ordered]@{Kind=$h.Kind;Fact=$Control.Fact;Key='';Path='';Name='';Profile='';Property='';Value=$h.Value;ValueKind='';RestartRequired=$h.RestartRequired;Impact=$h.Impact}
    if ($h.Kind -eq 'Registry') {
        if ($null -eq $h.PSObject.Properties['ValueKind'] -or $h.ValueKind -cnotin @('DWord','String')) { throw 'Registry hardening supports explicit DWord or String values only.' }
        $parts = $Control.Fact.Split('|')
        if ($parts.Count -ne 3 -or $parts[0] -ine 'Registry' -or $parts[1] -notmatch '^(SOFTWARE|SYSTEM)\\' -or
            $parts[1] -match '[\x00-\x1f/|*?]' -or $parts[2] -match '[\x00-\x1f\\/|*?]' -or [string]::IsNullOrWhiteSpace($parts[2])) { throw 'Registry hardening requires a native HKLM SOFTWARE or SYSTEM subkey and one explicit value name.' }
        foreach ($segment in $parts[1].Split('\')) { if ([string]::IsNullOrWhiteSpace($segment) -or $segment -in @('.','..') -or $segment -ne $segment.Trim()) { throw 'Registry paths must use normalized, nonempty segments.' } }
        if ($parts[2] -ne $parts[2].Trim()) { throw 'Registry value names must not have surrounding whitespace.' }
        if ($h.ValueKind -eq 'DWord') {
            if (-not (Test-WskHardeningNumber $h.Value) -or [decimal]$h.Value -lt 0 -or [decimal]$h.Value -gt [uint32]::MaxValue -or [decimal]::Truncate([decimal]$h.Value) -ne [decimal]$h.Value) { throw 'DWord hardening requires an integer from 0 through 4294967295.' }
            $target.Value = [long]$h.Value
        } elseif ($h.Value -isnot [string] -or $h.Value.Contains([char]0)) { throw 'String hardening requires a string without NUL characters.' }
        $target.Path=$parts[1]; $target.Name=$parts[2]; $target.ValueKind=$h.ValueKind
        $target.Key=('Registry|' + $parts[1] + '|' + $parts[2]).ToUpperInvariant()
    } else {
        if ($null -ne $h.PSObject.Properties['ValueKind']) { throw 'ValueKind is supported only for registry hardening.' }
        switch ($h.Kind) {
            'Firewall' {
                if ($Control.Fact -notmatch '^Firewall\.(Domain|Private|Public)\.(Enabled|DefaultInboundAction)$') { throw 'Unsupported firewall target.' }
                $target.Profile=@('Domain','Private','Public') | Where-Object { $_ -ieq $Matches[1] }
                $target.Property=@('Enabled','DefaultInboundAction') | Where-Object { $_ -ieq $Matches[2] }
                if ($target.Property -eq 'Enabled') { if ($h.Value -isnot [bool]) { throw 'Firewall Enabled requires a boolean.' } }
                elseif ($h.Value -isnot [string] -or $h.Value -cnotin @('Block','Allow')) { throw 'Firewall DefaultInboundAction requires Block or Allow.' }
            }
            'SmbServer' {
                if ($Control.Fact -notmatch '^SmbServer\.(EnableSMB1Protocol|RequireSecuritySignature)$' -or $h.Value -isnot [bool]) { throw 'Unsupported SMB server target or nonboolean value.' }
                $target.Property=$Matches[1]
            }
            'SmbClient' {
                if ($Control.Fact -notmatch '^SmbClient\.(RequireSecuritySignature|EnableInsecureGuestLogons)$' -or $h.Value -isnot [bool]) { throw 'Unsupported SMB client target or nonboolean value.' }
                $target.Property=$Matches[1]
            }
            'AccountPolicy' {
                if ($Control.Fact -notmatch '^SecurityPolicy\.(MinimumPasswordLength|PasswordComplexity|PasswordHistorySize|LockoutBadCount|LockoutDuration|ResetLockoutCount|ClearTextPassword)$') { throw 'Unsupported local account-policy target.' }
                $property=$Matches[1]; $target.Property=$property
                if (-not (Test-WskHardeningNumber $h.Value) -or [decimal]::Truncate([decimal]$h.Value) -ne [decimal]$h.Value) { throw 'Account policy requires an integer.' }
                $value=[long]$h.Value; $valid=$false
                switch ($property) {
                    'MinimumPasswordLength' { $valid=$value -ge 0 -and $value -le 14 }
                    'PasswordHistorySize' { $valid=$value -ge 0 -and $value -le 24 }
                    'PasswordComplexity' { $valid=$value -in @(0,1) }
                    'ClearTextPassword' { $valid=$value -in @(0,1) }
                    'LockoutBadCount' { $valid=$value -ge 0 -and $value -le 999 }
                    'LockoutDuration' { $valid=$value -eq -1 -or ($value -ge 1 -and $value -le 99999) }
                    'ResetLockoutCount' { $valid=$value -ge 1 -and $value -le 99999 }
                }
                if (-not $valid) { throw "Value is outside the supported range for $property (minimum password lengths above 14 require a separately reviewed platform prerequisite)." }
                $target.Value=$value
            }
        }
        $target.Key=$Control.Fact.ToUpperInvariant()
    }
    if (-not (Test-WskHardeningComparison $target.Value $Control.Operator $Control.Expected)) { throw 'The hardening value does not satisfy the original baseline comparison.' }
    return [pscustomobject]$target
}

function Import-WskHardeningCollectors {
    if (-not (Get-Command Get-WskContext -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'Collectors.psm1') -ErrorAction Stop }
}

function Assert-WskHardeningRuntime {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess -or $ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'Hardening requires 64-bit Windows PowerShell 5.1 in FullLanguage mode.' }
    Import-WskHardeningCollectors
    $context=Get-WskContext
    if (-not $context.Supported -or -not $context.IsAdministrator -or -not $context.Is64Bit -or $context.Role -cnotin @('MemberServer','StandaloneServer','DomainController') -or $context.ServerRelease -cnotin @('2019','2022','2025')) { throw 'Hardening requires an elevated session on a supported Windows Server.' }
    $null=Get-WskHardeningMachineId $context
    return $context
}

function Get-WskHardeningMachineId {
    param($Context)
    $uuid=[guid]::Empty
    if ($null -eq $Context.PSObject.Properties['MachineId'] -or $Context.MachineId -isnot [string] -or -not [guid]::TryParse($Context.MachineId,[ref]$uuid) -or $uuid -eq [guid]::Empty -or $uuid -eq [guid]'ffffffff-ffff-ffff-ffff-ffffffffffff') { throw 'Hardening requires a usable machine UUID.' }
    return $uuid.ToString('D')
}

function Get-WskHardeningEffectiveFacts {
    param([string[]]$FactNames)
    Import-WskHardeningCollectors
    return (Get-WskFacts -FactNames $FactNames)
}

function Invoke-WskHardeningSecedit {
    param([string[]]$Arguments)
    $secedit=Join-Path $env:SystemRoot 'System32\secedit.exe'
    $null=& $secedit @Arguments 2>&1
    return $LASTEXITCODE
}

function Read-WskLocalAccountPolicy {
    param([string]$OutputDirectory)
    $temporary=[string]::IsNullOrWhiteSpace($OutputDirectory)
    if ($temporary) { $OutputDirectory=Join-Path ([IO.Path]::GetTempPath()) ('WskHardeningRead-' + [guid]::NewGuid().ToString('N')); $null=New-Item -ItemType Directory -Path $OutputDirectory -ErrorAction Stop }
    $path=Join-Path $OutputDirectory 'local-policy.inf'; $log=Join-Path $OutputDirectory 'local-policy-export.log'
    try {
        $exitCode=Invoke-WskHardeningSecedit -Arguments @('/export','/cfg',$path,'/areas','SECURITYPOLICY','/log',$log,'/quiet')
        if ($exitCode -ne 0 -or -not [IO.File]::Exists($path)) { throw "Local policy export failed (exit $exitCode)." }
        $values=[ordered]@{}; $section=''
        foreach ($line in Get-Content -LiteralPath $path -ErrorAction Stop) {
            if ($line -match '^\s*\[([^\]]+)\]\s*$') { $section=$Matches[1]; continue }
            if ($section -eq 'System Access' -and $line -match '^\s*(MinimumPasswordLength|PasswordComplexity|PasswordHistorySize|LockoutBadCount|LockoutDuration|ResetLockoutCount|ClearTextPassword)\s*=\s*(-?\d+)\s*$') { $values[$Matches[1]]=[long]$Matches[2] }
        }
        return [pscustomobject]$values
    } finally {
        if ($temporary) {
            foreach ($ownedFile in @($path,$log)) { if ([IO.File]::Exists($ownedFile)) { [IO.File]::Delete($ownedFile) } }
            if ([IO.Directory]::Exists($OutputDirectory)) { [IO.Directory]::Delete($OutputDirectory,$false) }
        }
    }
}

function Get-WskHardeningSnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Target,[hashtable]$Cache=@{})
    $snapshot=[ordered]@{Exists=$true;ValueKind='';Value=$null;Source='';Related=$null}
    switch ($Target.Kind) {
        'Registry' {
            $base=$null; $key=$null
            try {
                $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
                $key=$base.OpenSubKey($Target.Path,$false)
                $snapshot.Source='HKLM Registry64'; $snapshot.Exists=($null -ne $key -and @($key.GetValueNames()) -contains $Target.Name)
                if ($snapshot.Exists) {
                    $snapshot.ValueKind=$key.GetValueKind($Target.Name).ToString()
                    $snapshot.Value=$key.GetValue($Target.Name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($snapshot.ValueKind -eq 'DWord') { $snapshot.Value=[long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$snapshot.Value),0) }
                }
            } finally { if ($null -ne $key) { $key.Dispose() }; if ($null -ne $base) { $base.Dispose() } }
        }
        'Firewall' {
            $profiles=@(Get-NetFirewallProfile -Name $Target.Profile -PolicyStore PersistentStore -ErrorAction Stop)
            if ($profiles.Count -ne 1) { throw 'Expected one local firewall profile.' }
            $snapshot.Value=[string]$profiles[0].($Target.Property); $snapshot.ValueKind='FirewallEnum'; $snapshot.Source='Get-NetFirewallProfile -PolicyStore PersistentStore'
            if ([string]::IsNullOrWhiteSpace($snapshot.Value)) { throw 'Local firewall property is unavailable.' }
        }
        'SmbServer' { $snapshot.Value=(Get-SmbServerConfiguration -ErrorAction Stop).($Target.Property); $snapshot.ValueKind='Boolean'; $snapshot.Source='Get-SmbServerConfiguration' }
        'SmbClient' { $snapshot.Value=(Get-SmbClientConfiguration -ErrorAction Stop).($Target.Property); $snapshot.ValueKind='Boolean'; $snapshot.Source='Get-SmbClientConfiguration' }
        'AccountPolicy' {
            if (-not $Cache.ContainsKey('AccountPolicy')) { $Cache.AccountPolicy=Read-WskLocalAccountPolicy }
            $settings=$Cache.AccountPolicy; $entry=$settings.PSObject.Properties[$Target.Property]
            if ($null -eq $entry) { throw "Local account-policy export omitted $($Target.Property)." }
            $snapshot.Value=$entry.Value; $snapshot.ValueKind='Integer'; $snapshot.Source='secedit /export local SECURITYPOLICY (without /mergedpolicy)'; $snapshot.Related=$settings
        }
        default { throw 'Unsupported hardening target.' }
    }
    if ($Target.Kind -in @('SmbServer','SmbClient') -and $snapshot.Value -isnot [bool]) { throw 'SMB provider did not return a boolean.' }
    return [pscustomobject]$snapshot
}

function ConvertTo-WskHardeningSignature {
    param($Value)
    # Canonicalize object property order after a JSON round trip; arrays retain order and scalar types.
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string] -or $Value -is [ValueType]) { return (ConvertTo-Json -InputObject $Value -Compress) }
    if ($Value -is [array]) { return '[' + ((@($Value | ForEach-Object { ConvertTo-WskHardeningSignature $_ })) -join ',') + ']' }
    $pairs=@(); foreach ($p in @($Value.PSObject.Properties | Sort-Object Name)) { $pairs += (ConvertTo-Json -InputObject $p.Name -Compress) + ':' + (ConvertTo-WskHardeningSignature $p.Value) }
    return '{' + ($pairs -join ',') + '}'
}

function New-WskHardeningPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Baseline,[Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$BaselineSha256,
        [Parameter(Mandatory)]$Context,[Parameter(Mandatory)][System.Collections.IDictionary]$Facts,[string]$ClientName='', [guid]$RunId=[guid]::NewGuid(),[object[]]$Exceptions=@())
    $actions=New-Object 'System.Collections.Generic.List[object]'; $cache=@{}; $targets=@{}
    $excepted=Get-WskHardeningExceptedControls -Baseline $Baseline -Context $Context -Facts $Facts -ClientName $ClientName -Exceptions $Exceptions
    foreach ($control in $Baseline.Controls) {
        $action=[pscustomobject][ordered]@{ControlId=$control.Id;Fact=$control.Fact;Title=$control.Title;Current=$null;Proposed=$null;Status='Unsupported';Reason='No reviewed hardening action is defined.';RestartRequired=$false;Impact='';Target=$null}
        $actions.Add($action)
        if ($Context.Role -cnotin $control.Roles -or $Context.ServerRelease -cnotin $control.Releases) { $action.Status='NotApplicable'; $action.Reason='Outside the baseline role or release scope.'; continue }
        if ($null -eq $control.PSObject.Properties['Hardening'] -or $null -eq $control.Hardening) { continue }
        try {
            $target=Assert-WskHardeningControl $control; $action.Target=$target; $action.Proposed=$target.Value; $action.RestartRequired=$target.RestartRequired; $action.Impact=$target.Impact
            if ($excepted -icontains $control.Id) { throw 'A matching approved exception applies to this failure; it is excluded from hardening.' }
            if (-not $Context.Supported -or -not $Context.Is64Bit -or -not $Context.IsAdministrator) { throw 'Preview needs an elevated supported server session before actions can be eligible.' }
            $null=Get-WskHardeningMachineId $Context
            if ($target.Kind -eq 'AccountPolicy' -and $Context.Role -eq 'DomainController') { throw 'Local account-policy hardening is not supported on domain controllers.' }
            if (-not $Facts.Contains($control.Fact)) { throw 'No assessment fact was supplied.' }
            $fact=$Facts[$control.Fact]
            if ($fact.State -cne 'Collected' -and -not ($target.Kind -eq 'Registry' -and $fact.State -ceq 'Unavailable')) { throw 'Effective evidence is unavailable or errored; review it before planning a change.' }
            $local=Get-WskHardeningSnapshot -Target $target -Cache $cache
            if ($fact.State -ceq 'Unavailable' -and $local.Exists) { throw 'Registry evidence is unavailable although the value exists. Resolve the evidence discrepancy before planning a change.' }
            $action.Current=[pscustomobject][ordered]@{Local=$local;Effective=[pscustomobject][ordered]@{State=$fact.State;Value=$fact.Value}}
            if ($fact.State -ceq 'Collected' -and (Test-WskHardeningComparison $fact.Value $control.Operator $control.Expected)) { $action.Status='AlreadyCompliant'; $action.Reason='Effective evidence already satisfies the baseline; no change is proposed.' }
            else { $action.Status='Ready'; $action.Reason='Reviewed action is eligible for explicit selection and approval.' }
            if (-not $targets.ContainsKey($target.Key)) { $targets[$target.Key]=New-Object 'System.Collections.Generic.List[object]' }
            $targets[$target.Key].Add($action)
        } catch { $action.Status='Blocked'; $action.Reason=$_.Exception.Message }
    }
    foreach ($key in $targets.Keys) {
        if ($targets[$key].Count -gt 1) { foreach ($action in $targets[$key]) { $action.Status='Blocked'; $action.Reason='Multiple controls target the same setting. Resolve the duplicate mapping before applying.' } }
    }
    return [pscustomobject][ordered]@{SchemaVersion='1.0';KitVersion='0.3.0';PlanId=[guid]::NewGuid().ToString('N');RunId=$RunId.ToString('N');CreatedAtUtc=[datetime]::UtcNow.ToString('o');ClientName=$ClientName;Context=$Context;Baseline=[pscustomobject]@{Id=$Baseline.Id;Version=$Baseline.Version;Sha256=$BaselineSha256.ToLowerInvariant()};Actions=$actions.ToArray()}
}

function New-WskProtectedBackupDirectory {
    param([string]$BackupDirectory)
    $root=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupDirectory)
    if ($root.StartsWith('\\')) { throw 'Hardening backup must use a durable local filesystem directory.' }
    $cursor=$root
    while ($cursor) {
        if (Test-Path -LiteralPath $cursor) { $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop; if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Backup ancestors must be ordinary directories, not links or files.' } }
        $parent=[IO.Path]::GetDirectoryName($cursor); if ($parent -eq $cursor) { break }; $cursor=$parent
    }
    $null=[IO.Directory]::CreateDirectory($root)
    $path=Join-Path $root ([guid]::NewGuid().ToString('N'))
    $null=New-Item -ItemType Directory -Path $path -ErrorAction Stop
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        foreach ($sid in @($identity.User,(New-Object Security.Principal.SecurityIdentifier('S-1-5-18')),(New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))) {
            $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
    } finally { $identity.Dispose() }
    return $path
}

function Write-WskHardeningJson {
    param($Document,[string]$Path)
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes((ConvertTo-Json -InputObject $Document -Depth 50))
    $stream=New-Object IO.FileStream($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}

function Assert-WskAccountPolicyCoherence {
    param([object[]]$Items)
    $account=@($Items | Where-Object { $_.Target.Kind -eq 'AccountPolicy' })
    $lockout=@($account | Where-Object { $_.Target.Property -in @('LockoutBadCount','LockoutDuration','ResetLockoutCount') })
    if ($lockout.Count -eq 0) { return }
    $settings=@{}
    foreach ($name in @('LockoutBadCount','LockoutDuration','ResetLockoutCount')) {
        $property=$lockout[0].Current.Local.Related.PSObject.Properties[$name]
        if ($null -eq $property -or -not (Test-WskHardeningNumber $property.Value)) { throw "Local account-policy coherence cannot be checked without $name." }
        $settings[$name]=[long]$property.Value
    }
    foreach ($item in $lockout) { $settings[$item.Target.Property]=[long]$item.Target.Value }
    if ($settings.LockoutBadCount -gt 0 -and ($settings.ResetLockoutCount -lt 1 -or ($settings.LockoutDuration -ne -1 -and ($settings.LockoutDuration -lt 1 -or $settings.ResetLockoutCount -gt $settings.LockoutDuration)))) { throw 'Selected account-policy changes would leave an invalid lockout reset/duration combination. Select a coherent reviewed set or correct the mapping.' }
}

function Set-WskHardeningValue {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Target,[switch]$Approved)
    if (-not $Approved -or -not $script:WskMutationApproved) { throw 'Native changes require the approved plan execution and completed backup preflight.' }
    switch ($Target.Kind) {
        'Registry' {
            $base=$null; $key=$null
            try {
                $base=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
                $key=$base.CreateSubKey($Target.Path)
                if ($Target.ValueKind -eq 'DWord') { $native=[BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$Target.Value),0); $key.SetValue($Target.Name,$native,[Microsoft.Win32.RegistryValueKind]::DWord) }
                else { $key.SetValue($Target.Name,[string]$Target.Value,[Microsoft.Win32.RegistryValueKind]::String) }
                $key.Flush()
            } finally { if ($null -ne $key) { $key.Dispose() }; if ($null -ne $base) { $base.Dispose() } }
        }
        'Firewall' { $args=@{Name=$Target.Profile;PolicyStore='PersistentStore';ErrorAction='Stop'}; $args[$Target.Property]=$Target.Value; Set-NetFirewallProfile @args }
        'SmbServer' { $args=@{Confirm=$false;ErrorAction='Stop'}; $args[$Target.Property]=$Target.Value; Set-SmbServerConfiguration @args }
        'SmbClient' { $args=@{Confirm=$false;ErrorAction='Stop'}; $args[$Target.Property]=$Target.Value; Set-SmbClientConfiguration @args }
        default { throw 'This target requires a grouped account-policy operation.' }
    }
}

function Set-WskHardeningAccountPolicy {
    param([object[]]$Targets,[string]$BackupDirectory,[switch]$Approved)
    if (-not $Approved -or -not $script:WskMutationApproved) { throw 'Account-policy changes require approved plan execution and backup.' }
    $lines=@('[Unicode]','Unicode=yes','[Version]','signature="$CHICAGO$"','Revision=1','[System Access]')
    foreach ($target in $Targets) { $lines += '{0} = {1}' -f $target.Property,([long]$target.Value).ToString([cultureinfo]::InvariantCulture) }
    $inf=Join-Path $BackupDirectory 'apply-policy.inf'; $db=Join-Path $BackupDirectory 'apply-policy.sdb'; $log=Join-Path $BackupDirectory 'apply-policy.log'
    [IO.File]::WriteAllLines($inf,[string[]]$lines,[Text.Encoding]::Unicode)
    $exitCode=Invoke-WskHardeningSecedit -Arguments @('/configure','/db',$db,'/cfg',$inf,'/overwrite','/areas','SECURITYPOLICY','/log',$log,'/quiet')
    if ($exitCode -ne 0) { throw "Account-policy configuration failed (exit $exitCode). Review $log; partial changes may exist." }
}

function Invoke-WskHardeningPlan {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Plan,[Parameter(Mandatory)]$Baseline,[Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$BaselineSha256,
        [Parameter(Mandatory)][string[]]$ControlId,[Parameter(Mandatory)][string]$BackupDirectory,[switch]$Approved,[guid]$RunId=[guid]::NewGuid(),[object[]]$Exceptions=@())
    if (-not $Approved) { throw 'Apply requires explicit -Approved after reviewing the saved plan and selected controls.' }
    if ($ControlId.Count -eq 0) { throw 'Select at least one Ready control explicitly.' }
    $started=[datetime]::UtcNow.ToString('o'); $context=Assert-WskHardeningRuntime
    if ($Plan.SchemaVersion -cne '1.0' -or $Plan.Actions -isnot [array]) { throw 'Unsupported hardening plan schema.' }
    $id=[guid]::Empty
    if (-not [guid]::TryParseExact([string]$Plan.PlanId,'N',[ref]$id) -or $id -eq [guid]::Empty) { throw 'Invalid plan identity.' }
    $created=[datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse([string]$Plan.CreatedAtUtc,[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$created) -or $created -lt [datetimeoffset]::UtcNow.AddHours(-24) -or $created -gt [datetimeoffset]::UtcNow.AddMinutes(5)) { throw 'The plan is expired or has an invalid creation time. Generate a new preview.' }
    if ((Get-WskHardeningMachineId $Plan.Context) -cne (Get-WskHardeningMachineId $context) -or $Plan.Context.ComputerName -ine $context.ComputerName -or $Plan.Context.Role -cne $context.Role -or $Plan.Context.ServerRelease -cne $context.ServerRelease) { throw 'The plan is bound to a different machine, role or server release.' }
    if ($Plan.Baseline.Id -cne $Baseline.Id -or $Plan.Baseline.Version -cne $Baseline.Version -or $Plan.Baseline.Sha256 -ine $BaselineSha256) { throw 'The baseline identity or SHA-256 changed after preview.' }
    $definitions=@{}; $targetKeys=@{}
    foreach ($control in $Baseline.Controls) {
        if ($definitions.ContainsKey($control.Id)) { throw 'Duplicate baseline control ID.' }
        $definitions[$control.Id]=$control
        if ($null -ne $control.PSObject.Properties['Hardening'] -and $null -ne $control.Hardening -and $context.Role -cin $control.Roles -and $context.ServerRelease -cin $control.Releases) {
            $target=Assert-WskHardeningControl $control
            if ($targetKeys.ContainsKey($target.Key)) { throw 'Multiple applicable baseline controls target the same setting; resolve duplicate mappings before applying.' }
            $targetKeys[$target.Key]=$true
        }
    }
    $seen=@{}; $selected=New-Object 'System.Collections.Generic.List[object]'; $cache=@{}
    $effective=Get-WskHardeningEffectiveFacts -FactNames @($ControlId | ForEach-Object { if (-not $definitions.ContainsKey($_)) { throw "Unknown control '$_'." }; $definitions[$_].Fact })
    $excepted=Get-WskHardeningExceptedControls -Baseline $Baseline -Context $context -Facts $effective -ClientName $Plan.ClientName -Exceptions $Exceptions
    foreach ($requested in $ControlId) {
        if ([string]::IsNullOrWhiteSpace($requested) -or $seen.ContainsKey($requested)) { throw 'Selected control IDs must be nonempty and unique.' }; $seen[$requested]=$true
        $actions=@($Plan.Actions | Where-Object { $_.ControlId -ieq $requested }); if ($actions.Count -ne 1 -or $actions[0].Status -cne 'Ready') { throw "Selected control '$requested' must identify one Ready action in the preview." }
        $action=$actions[0]; $control=$definitions[$requested]
        if ($excepted -icontains $control.Id) { throw 'A current approved exception excludes a selected control from hardening.' }
        if ($context.Role -cnotin $control.Roles -or $context.ServerRelease -cnotin $control.Releases) { throw 'Selected control is not applicable to this server.' }
        $target=Assert-WskHardeningControl $control
        if ($target.Kind -eq 'AccountPolicy' -and $context.Role -eq 'DomainController') { throw 'Local account-policy changes are prohibited on domain controllers.' }
        if ($action.Fact -cne $control.Fact -or (ConvertTo-WskHardeningSignature $action.Target) -cne (ConvertTo-WskHardeningSignature $target) -or (ConvertTo-WskHardeningSignature $action.Proposed) -cne (ConvertTo-WskHardeningSignature $target.Value)) { throw 'Plan action differs from its reviewed baseline metadata.' }
        if (-not $effective.Contains($control.Fact)) { throw 'Current effective evidence is missing.' }
        $fact=$effective[$control.Fact]; $local=Get-WskHardeningSnapshot -Target $target -Cache $cache
        if ($fact.State -cne 'Collected' -and -not ($target.Kind -eq 'Registry' -and $fact.State -ceq 'Unavailable')) { throw 'Effective evidence is unavailable or errored; no change can be applied.' }
        if ($fact.State -ceq 'Unavailable' -and $local.Exists) { throw 'Registry evidence is unavailable although the value exists; no change can be applied.' }
        if ($fact.State -ceq 'Collected' -and (Test-WskHardeningComparison $fact.Value $control.Operator $control.Expected)) { throw 'A selected control already satisfies the baseline; generate a new preview instead of changing it.' }
        $current=[pscustomobject][ordered]@{Local=$local;Effective=[pscustomobject][ordered]@{State=$fact.State;Value=$fact.Value}}
        if ((ConvertTo-WskHardeningSignature $current) -cne (ConvertTo-WskHardeningSignature $action.Current)) { throw "Setting '$($control.Fact)' drifted after preview. Generate a new plan." }
        $selected.Add([pscustomobject]@{Control=$control;Target=$target;Current=$current})
    }
    Assert-WskAccountPolicyCoherence -Items $selected.ToArray()
    $backupDir=New-WskProtectedBackupDirectory $BackupDirectory
    if (@($selected | Where-Object { $_.Target.Kind -eq 'AccountPolicy' }).Count -gt 0) {
        $savedPolicy=Read-WskLocalAccountPolicy -OutputDirectory $backupDir
        foreach ($item in @($selected | Where-Object { $_.Target.Kind -eq 'AccountPolicy' })) { if ((ConvertTo-WskHardeningSignature $savedPolicy) -cne (ConvertTo-WskHardeningSignature $item.Current.Local.Related)) { throw 'Local account policy drifted while backing up; no changes were made.' } }
    }
    $backupPath=Join-Path $backupDir 'HardeningBackup.json'
    $backup=[pscustomobject]@{SchemaVersion='1.0';KitVersion='0.3.0';PlanId=$Plan.PlanId;RunId=$RunId.ToString('N');CreatedAtUtc=[datetime]::UtcNow.ToString('o');ClientName=$Plan.ClientName;Context=$context;Baseline=$Plan.Baseline;SelectedControls=@($ControlId);Settings=@($selected | ForEach-Object { [pscustomobject]@{ControlId=$_.Control.Id;Target=$_.Target;Before=$_.Current} });RestoreNotice='Evidence for reviewed manual recovery; no automatic rollback is provided.'}
    Write-WskHardeningJson $backup $backupPath
    $results=New-Object 'System.Collections.Generic.List[object]'; $stopped=$false; $requiresRestart=$false; $accountDone=$false
    try {
        $script:WskMutationApproved=$true
        foreach ($item in $selected) {
            if ($item.Target.Kind -eq 'AccountPolicy' -and $accountDone) { continue }
            $group=@($item)
            if ($item.Target.Kind -eq 'AccountPolicy') { $group=@($selected | Where-Object { $_.Target.Kind -eq 'AccountPolicy' }); $accountDone=$true }
            if ($stopped) { foreach ($entry in $group) { $results.Add([pscustomobject]@{ControlId=$entry.Control.Id;Status='Skipped';Verified=$false;Reason='An earlier action failed; remaining changes were stopped.';Before=$entry.Current;After=$null}) }; continue }
            $failure=''; $afterFacts=$null
            try {
                $fresh=@{}
                foreach ($entry in $group) {
                    $local=Get-WskHardeningSnapshot -Target $entry.Target -Cache $fresh
                    if ((ConvertTo-WskHardeningSignature $local) -cne (ConvertTo-WskHardeningSignature $entry.Current.Local)) { throw 'Local settings changed after preflight; action was not applied.' }
                }
                if ($item.Target.Kind -eq 'AccountPolicy') { Set-WskHardeningAccountPolicy -Targets @($group | ForEach-Object { $_.Target }) -BackupDirectory $backupDir -Approved }
                else { Set-WskHardeningValue -Target $item.Target -Approved }
                $afterFacts=Get-WskHardeningEffectiveFacts -FactNames @($group | ForEach-Object { $_.Control.Fact })
            } catch { $failure=$_.Exception.Message; $stopped=$true }
            foreach ($entry in $group) {
                $after=$null; $verified=$false; $reason=$failure
                if (-not $failure) {
                    try {
                        if ($afterFacts.Contains($entry.Control.Fact)) { $after=$afterFacts[$entry.Control.Fact] }
                        $verified=($null -ne $after -and $after.State -ceq 'Collected' -and (Test-WskHardeningComparison $after.Value $entry.Control.Operator $entry.Control.Expected) -and (Test-WskHardeningComparison $after.Value 'Equals' $entry.Target.Value))
                        if (-not $verified) { $reason='Effective verification failed. A policy override or provider issue may prevent the local change taking effect; review the backup and result.'; $stopped=$true }
                    } catch {
                        $verified=$false; $stopped=$true
                        $reason='Effective verification could not be evaluated after the write: ' + $_.Exception.Message + ' Review the backup and current target settings.'
                    }
                }
                if ($entry.Target.RestartRequired) { $requiresRestart=$true }
                $status='Failed'; if ($verified) { $status='Applied'; $reason='The requested value was confirmed by the effective collector.' }
                $results.Add([pscustomobject]@{ControlId=$entry.Control.Id;Status=$status;Verified=$verified;Reason=$reason;Before=$entry.Current;After=$after})
            }
        }
    } finally { $script:WskMutationApproved=$false }
    $result=[pscustomobject][ordered]@{SchemaVersion='1.0';KitVersion='0.3.0';RunId=$RunId.ToString('N');PlanId=$Plan.PlanId;StartedAtUtc=$started;CompletedAtUtc=[datetime]::UtcNow.ToString('o');ClientName=$Plan.ClientName;Context=$context;Baseline=$Plan.Baseline;BackupPath=$backupPath;BackupDirectoryPath=$backupDir;Results=$results.ToArray();RequiresRestart=$requiresRestart}
    Write-WskHardeningJson $result (Join-Path $backupDir 'HardeningResult.json')
    return $result
}

function Get-WskHardeningExceptedControls {
    param($Baseline,$Context,[System.Collections.IDictionary]$Facts,[string]$ClientName,[object[]]$Exceptions)
    if ($Exceptions.Count -eq 0) { return @() }
    if (-not (Get-Command Invoke-WskEvaluation -ErrorAction SilentlyContinue)) { Import-Module (Join-Path $PSScriptRoot 'Assessment.psm1') -ErrorAction Stop }
    $evaluation=Invoke-WskEvaluation -Baseline $Baseline -Context $Context -Facts $Facts -ClientName $ClientName -Exceptions $Exceptions
    return @($evaluation.Results | Where-Object Status -eq 'Excepted' | ForEach-Object { $_.Id })
}

function Export-WskHardeningReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Document,[Parameter(Mandatory)][string]$OutputDirectory,[ValidateSet('Plan','Result')][string]$Kind)
    if (-not $Kind) { if ($null -ne $Document.PSObject.Properties['Actions']) { $Kind='Plan' } else { $Kind='Result' } }
    $path=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    $null=[IO.Directory]::CreateDirectory($path)
    $jsonPath=Join-Path $path "Hardening$Kind.json"; $htmlPath=Join-Path $path "Hardening$Kind.html"
    Write-WskHardeningJson $Document $jsonPath
    function Html($value) { [Net.WebUtility]::HtmlEncode([string]$value) }
    $rows=New-Object Text.StringBuilder
    if ($Kind -eq 'Plan') { $items=$Document.Actions } else { $items=$Document.Results }
    foreach ($item in $items) {
        $details=ConvertTo-Json -InputObject $item -Depth 20
        [void]$rows.Append('<tr><td>'+(Html $item.ControlId)+'</td><td>'+(Html $item.Status)+'</td><td>'+(Html $item.Reason)+'</td><td><details><summary>Evidence and proposed change</summary><pre>'+(Html $details)+'</pre></details></td></tr>')
    }
    $html='<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src ''none''; style-src ''unsafe-inline''"><title>Hardening '+(Html $Kind)+'</title><style>body{font:15px Segoe UI,sans-serif;max-width:1250px;margin:30px auto;padding:20px;color:#19354b}table{width:100%;border-collapse:collapse}td,th{border:1px solid #cad7e0;padding:10px;text-align:left;vertical-align:top}pre{white-space:pre-wrap;overflow-wrap:anywhere}aside{padding:16px;background:#fff1cf}h1{color:#102b46}</style></head><body><h1>Hardening '+(Html $Kind)+'</h1><p>Host: '+(Html $Document.Context.ComputerName)+' | Client: '+(Html $Document.ClientName)+' | Baseline: '+(Html $Document.Baseline.Id)+' '+(Html $Document.Baseline.Version)+'</p><aside>Review each selected action and its impact. Local changes can affect connectivity and applications. No automatic restart or rollback is performed. Baseline coverage is limited to the reviewed mappings.</aside><table><thead><tr><th>Control</th><th>Status</th><th>Reason</th><th>Details</th></tr></thead><tbody>'+$rows.ToString()+'</tbody></table><p>Run: '+(Html $Document.RunId)+' | Plan: '+(Html $Document.PlanId)+'</p></body></html>'
    if ($Kind -eq 'Result') {
        $summary='<section><h2>Recovery and next steps</h2><p>Backup on the assessed server: <code>'+(Html $Document.BackupPath)+'</code></p><p>Restart flagged by selected actions: <strong>'+(Html $Document.RequiresRestart)+'</strong>. No restart was performed.</p><p>Completed (UTC): '+(Html $Document.CompletedAtUtc)+'</p><p><a href="HardeningResult.json">Open complete JSON result</a></p></section>'
        $html=$html.Replace('</aside><table>',('</aside>'+$summary+'<table>'))
    }
    $bytes=(New-Object Text.UTF8Encoding($false)).GetBytes($html); $stream=New-Object IO.FileStream($htmlPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    return [pscustomobject]@{JsonPath=$jsonPath;HtmlPath=$htmlPath}
}

Export-ModuleMember -Function Assert-WskHardeningControl,New-WskHardeningPlan,Invoke-WskHardeningPlan,Get-WskHardeningSnapshot,Set-WskHardeningValue,Export-WskHardeningReport
