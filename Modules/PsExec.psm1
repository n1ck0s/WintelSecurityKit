#requires -Version 5.1
Set-StrictMode -Version Latest

function Assert-WskPsExecIdentity {
    param($Signature,[string]$ProductName)
    if ($Signature.Status -ne 'Valid' -or -not $Signature.SignerCertificate -or
        $Signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)CN=Microsoft Corporation(?:,|$)' -or
        $ProductName -notmatch '\bPsExec\b') {
        throw 'PsExec must have a valid Microsoft Corporation Authenticode signature and Sysinternals PsExec product identity. Obtain it from Microsoft Sysinternals.'
    }
}

function Resolve-WskPsExecExecutable {
    [CmdletBinding()]
    param([string]$PsExecPath)
    if (-not $PsExecPath) {
        foreach ($name in @('PsExec64.exe','PsExec.exe')) {
            $command = Get-Command -Name $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($command) { $PsExecPath = $command.Source; break }
        }
    }
    if (-not $PsExecPath) { throw 'Select Microsoft Sysinternals PsExec.exe or PsExec64.exe, or put it on PATH. PsExec is not bundled with the kit.' }
    $file = Get-Item -LiteralPath $PsExecPath -Force -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.FullName -notmatch '^[A-Za-z]:\\' -or
        $file.Name -notin @('PsExec.exe','PsExec64.exe') -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'PsExecPath must be a local, regular PsExec.exe or PsExec64.exe file.'
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName -ErrorAction Stop
    Assert-WskPsExecIdentity -Signature $signature -ProductName $file.VersionInfo.ProductName
    return $file.FullName
}

function Assert-WskPsExecComputerName {
    param([Parameter(Mandatory)][string]$ComputerName)
    if ($ComputerName.Length -gt 253 -or $ComputerName -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$') { throw 'PsExec requires one explicit hostname, FQDN or IPv4 address.' }
    foreach ($label in $ComputerName.Split('.')) {
        if ($label.Length -gt 63 -or $label -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$') { throw 'Invalid PsExec computer name.' }
    }
    if ($ComputerName -match '^[0-9.]+$') {
        $address = $null
        if ($ComputerName.Split('.').Count -ne 4 -or -not [Net.IPAddress]::TryParse($ComputerName,[ref]$address) -or
            $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $address.ToString() -cne $ComputerName) { throw 'Invalid PsExec IPv4 address.' }
    }
}

function ConvertTo-WskNativeArgument {
    param([AllowEmptyString()][string]$Value)
    # Windows CommandLineToArgvW escaping; no shell is used to start PsExec.
    return '"' + [regex]::Replace([regex]::Replace($Value,'(\\*)"','$1$1\"'),'(\\+)$','$1$1') + '"'
}

function Invoke-WskPsExecProcess {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$PsExecPath, [Parameter(Mandatory)][string[]]$Arguments,
        [ValidateRange(1,300)][int]$TimeoutSeconds=300)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $PsExecPath
    $start.Arguments = (@($Arguments | ForEach-Object { ConvertTo-WskNativeArgument $_ }) -join ' ')
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true; $start.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    $started = $false
    try {
        $started = $process.Start()
        if (-not $started) { throw 'PsExec could not be started.' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        $finished = $process.WaitForExit($TimeoutSeconds * 1000)
        if (-not $finished) {
            # Stopping the controller executable does NOT establish that the
            # remote process stopped. The caller must retain its staging.
            try { $process.Kill(); $null = $process.WaitForExit(5000) } catch { }
            return [pscustomobject]@{TimedOut=$true;ExitCode=$null;StdOut='';StdErr=''}
        }
        if (-not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) { throw 'PsExec output streams did not close after process exit.' }
        return [pscustomobject]@{TimedOut=$false;ExitCode=$process.ExitCode;StdOut=$stdout.Result;StdErr=$stderr.Result}
    } catch {
        $_.Exception.Data['WskProcessStarted'] = $started
        throw
    } finally { $process.Dispose() }
}

function Assert-WskPsExecNoReparsePoint {
    param([Parameter(Mandatory)][string]$Path, [switch]$Recurse)
    $pending = [Collections.Generic.Stack[string]]::new(); $pending.Push($Path)
    while ($pending.Count) {
        $item = Get-Item -LiteralPath $pending.Pop() -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing a PsExec path containing a reparse point: $($item.FullName)" }
        if ($Recurse -and $item -is [IO.DirectoryInfo]) {
            foreach ($child in Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop) { $pending.Push($child.FullName) }
        }
    }
}

function New-WskPsExecStage {
    param([Parameter(Mandatory)][string]$StagePath)
    $parent = [IO.Path]::GetDirectoryName($StagePath)
    Assert-WskPsExecNoReparsePoint -Path $parent
    # New-Item must reserve a new GUID directory; never reuse an existing one.
    $null = New-Item -Path $StagePath -ItemType Directory -ErrorAction Stop
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($sid),
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    # No request, customer data or executable content is written before this ACL.
    Set-Acl -LiteralPath $StagePath -AclObject $security -ErrorAction Stop
    Assert-WskPsExecNoReparsePoint -Path $StagePath
    $null = New-Item -Path (Join-Path $StagePath 'Modules') -ItemType Directory -ErrorAction Stop
    $null = New-Item -Path (Join-Path $StagePath 'Output') -ItemType Directory -ErrorAction Stop
}

function Write-WskPsExecStageInputs {
    param([string]$StagePath,[string]$KitRoot,[string]$BaselinePath,[string]$ExceptionsPath,[string]$PlanPath,$Request)
    $names = @('Assessment.psm1','Collectors.psm1','Reporting.psm1','Remote.psm1')
    if ($Request.Operation -ne 'Assess') { $names += 'Hardening.psm1' }
    foreach ($name in $names) { Copy-Item -LiteralPath (Join-Path $KitRoot ('Modules\' + $name)) -Destination (Join-Path $StagePath ('Modules\' + $name)) -ErrorAction Stop }
    Copy-Item -LiteralPath (Join-Path $KitRoot 'Tools\Invoke-WskPsExecWorker.ps1') -Destination (Join-Path $StagePath 'worker.ps1') -ErrorAction Stop
    Copy-Item -LiteralPath $BaselinePath -Destination (Join-Path $StagePath 'baseline.json') -ErrorAction Stop
    if ($ExceptionsPath) { Copy-Item -LiteralPath $ExceptionsPath -Destination (Join-Path $StagePath 'exceptions.json') -ErrorAction Stop }
    if ($Request.Operation -eq 'Apply') { Copy-Item -LiteralPath $PlanPath -Destination (Join-Path $StagePath 'plan.json') -ErrorAction Stop }
    [IO.File]::WriteAllText((Join-Path $StagePath 'request.json'),($Request | ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
}

function Read-WskPsExecCompletion {
    param([string]$StagePath,[guid]$RunId,[string]$Operation)
    $path = Join-Path $StagePath 'completion.json'
    Assert-WskPsExecNoReparsePoint -Path $path
    $file = Get-Item -LiteralPath $path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 50MB) { throw 'PsExec completion must be a JSON file up to 50 MB.' }
    $completion = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($completion -isnot [pscustomobject] -or $completion.RunId -cne $RunId.ToString('N') -or
        $completion.Operation -cne $Operation -or $completion.Success -isnot [bool]) { throw 'PsExec completion did not match this operation and full run ID.' }
    return $completion
}

function ConvertTo-WskPsExecBackupShare {
    param([string]$ComputerName,[string]$BackupDirectory)
    Assert-WskPsExecComputerName $ComputerName
    if ($BackupDirectory -notmatch '^[A-Za-z]:\\[^:]*\\WintelSecurityKit\\Backups\\[a-fA-F0-9-]{32,36}$' -or
        [IO.Path]::GetFullPath($BackupDirectory) -cne $BackupDirectory) { throw 'PsExec returned an unexpected target backup location.' }
    $id = [guid]::Empty
    if (-not [guid]::TryParse([IO.Path]::GetFileName($BackupDirectory),[ref]$id) -or $id -eq [guid]::Empty) { throw 'PsExec returned an invalid backup directory ID.' }
    return ('\\{0}\{1}$\{2}' -f $ComputerName,$BackupDirectory.Substring(0,1),$BackupDirectory.Substring(3))
}

function Copy-WskPsExecArtifacts {
    param([string]$ComputerName,[string]$StagePath,[string]$OutputDirectory,[string]$Operation,$Payload)
    $filenames = switch ($Operation) {
        'Assess' { @('SecurityAssessment.json','SecurityAssessment.html','SecurityAssessment.csv') }
        'Preview' { @('HardeningPlan.json','HardeningPlan.html') }
        'Apply' { @('HardeningResult.json','HardeningResult.html') }
    }
    Assert-WskPsExecNoReparsePoint -Path $StagePath -Recurse
    $null = [IO.Directory]::CreateDirectory($OutputDirectory)
    foreach ($filename in $filenames) {
        Copy-Item -LiteralPath (Join-Path $StagePath ('Output\' + $filename)) -Destination (Join-Path $OutputDirectory $filename) -ErrorAction Stop
    }
    if ($Operation -eq 'Apply' -and $Payload.BackupDirectory) {
        $share = ConvertTo-WskPsExecBackupShare -ComputerName $ComputerName -BackupDirectory $Payload.BackupDirectory
        # Check every path component, not just the final backup directory.
        $parts = $share.TrimStart('\').Split('\'); $current = '\\' + $parts[0] + '\' + $parts[1]
        for ($i=2; $i -lt $parts.Count; $i++) { $current = Join-Path $current $parts[$i]; Assert-WskPsExecNoReparsePoint -Path $current }
        Assert-WskPsExecNoReparsePoint -Path $share -Recurse
        Copy-Item -LiteralPath $share -Destination (Join-Path $OutputDirectory 'Backup') -Recurse -ErrorAction Stop
    }
}

function Remove-WskPsExecStage {
    param([string]$ComputerName,[string]$StagePath,[string]$StageId)
    Assert-WskPsExecComputerName $ComputerName
    $id = [guid]::ParseExact($StageId,'N').ToString('N')
    $expected = '\\' + $ComputerName + '\ADMIN$\Temp\WintelSecurityKit-PsExec-' + $id
    if (-not [string]::Equals([IO.Path]::GetFullPath($StagePath),$expected,[StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing cleanup outside this PsExec staging directory.' }
    Assert-WskPsExecNoReparsePoint -Path ([IO.Path]::GetDirectoryName($StagePath))
    Assert-WskPsExecNoReparsePoint -Path $StagePath -Recurse
    Remove-Item -LiteralPath $StagePath -Recurse -Force -ErrorAction Stop
}

function Invoke-WskPsExecTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ComputerName,[Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$BaselinePath,[string]$ExceptionsPath,[string]$ClientName,
        [Parameter(Mandatory)][string]$OutputDirectory,[pscredential]$Credential,[switch]$UseSSL,
        [ValidateSet('Assess','Preview','Apply')][string]$Operation='Assess',[string]$PlanPath,
        [string[]]$ControlId=@(),[switch]$Approved,[guid]$RunId=[guid]::NewGuid(),
        [Parameter(Mandatory)][string]$PsExecPath,[switch]$AcceptPsExecEula)
    Assert-WskPsExecComputerName $ComputerName
    if ($Credential -or $UseSSL) { throw 'PsExec uses the signed-in Windows account. Credential and UseSSL are WinRM-only options.' }
    if (-not $AcceptPsExecEula) { throw 'Review the Microsoft Sysinternals PsExec license and explicitly select AcceptPsExecEula before using this transport.' }
    if ($RunId -eq [guid]::Empty) { throw 'RunId must not be empty.' }
    $Operation = switch ($Operation) { 'Assess' {'Assess'} 'Preview' {'Preview'} 'Apply' {'Apply'} }
    if ($Operation -eq 'Apply' -and (-not $Approved -or -not $PlanPath -or $ControlId.Count -eq 0)) { throw 'Apply requires a reviewed PlanPath, selected controls and explicit Approved.' }
    if ($Operation -ne 'Apply' -and ($Approved -or $PlanPath -or $ControlId.Count)) { throw 'PlanPath, selected controls and Approved require Operation Apply.' }
    foreach ($id in $ControlId) { if ($id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$') { throw 'Invalid selected control ID.' } }
    $PsExecPath = Resolve-WskPsExecExecutable -PsExecPath $PsExecPath
    $stageId = [guid]::NewGuid().ToString('N')
    $stagePath = '\\' + $ComputerName + '\ADMIN$\Temp\WintelSecurityKit-PsExec-' + $stageId
    $serviceName = 'WSK_' + $stageId
    $created = $false; $dispatched = $false; $completed = $false; $stopped = $false; $preserve = $false; $payload = $null
    try {
        New-WskPsExecStage -StagePath $stagePath
        $created = $true
        $request = [pscustomobject]@{Operation=$Operation;ClientName=$ClientName;RunId=$RunId.ToString('N');ControlId=@($ControlId);Approved=[bool]$Approved;HasExceptions=[bool]$ExceptionsPath;RequestedComputerName=$ComputerName}
        Write-WskPsExecStageInputs -StagePath $stagePath -KitRoot $KitRoot -BaselinePath $BaselinePath -ExceptionsPath $ExceptionsPath -PlanPath $PlanPath -Request $request
        # Only a generated GUID appears in code. Every user value is JSON data.
        # The static worker file is signable and runs under normal target policy.
        $bootstrap = '$ErrorActionPreference = ''Stop''; $stage = Join-Path $env:windir ''Temp\WintelSecurityKit-PsExec-' + $stageId + '''; & (Join-Path $stage ''worker.ps1'') -StagePath $stage; if (-not $?) { exit 1 }'
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($bootstrap))
        $arguments = @(('\\' + $ComputerName),'-accepteula','-nobanner','-n','15','-h','-r',$serviceName,'powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',$encoded)
        $dispatched = $true
        try { $process = Invoke-WskPsExecProcess -PsExecPath $PsExecPath -Arguments $arguments -TimeoutSeconds 300 }
        catch { if ($_.Exception.Data.Contains('WskProcessStarted') -and -not $_.Exception.Data['WskProcessStarted']) { $dispatched=$false }; throw }
        if ($process.TimedOut) { $preserve=$true; throw 'PsExec worker exceeded the five-minute execution limit; the remote process may still be running.' }
        try {
            $completion = Read-WskPsExecCompletion -StagePath $stagePath -RunId $RunId -Operation $Operation
        } catch {
            if ($process.ExitCode -eq 0) { throw }
            $diagnostic = ([string]$process.StdErr -replace '[\x00-\x20]+',' ').Trim()
            if ($diagnostic.Length -gt 500) { $diagnostic = '...' + $diagnostic.Substring($diagnostic.Length - 500) }
            throw "PsExec exited with code $($process.ExitCode) without a valid completion record. $diagnostic $($_.Exception.Message)"
        }
        $stopped = $true
        if (-not $completion.Success) { throw ('PsExec target worker failed: ' + [string]$completion.Error) }
        $payload = $completion.PayloadJson | ConvertFrom-Json -ErrorAction Stop
        if ($payload -isnot [pscustomobject] -or $payload.RunId -cne $RunId.ToString('N') -or $payload.Operation -cne $Operation -or
            $payload.Document.RunId -cne $RunId.ToString('N')) { throw 'PsExec output did not match this operation and full run ID.' }
        $completed = $true
        if ($process.ExitCode -ne 0) { throw "PsExec exited with code $($process.ExitCode) after the target worker completed." }
        Copy-WskPsExecArtifacts -ComputerName $ComputerName -StagePath $stagePath -OutputDirectory $OutputDirectory -Operation $Operation -Payload $payload
        return $payload.Document
    } catch {
        if ($dispatched -and -not $stopped) { $preserve=$true }
        if ($Operation -eq 'Apply' -and $dispatched) {
            $preserve=$true
            if ($completed) { throw "Remote apply completed on $ComputerName, but returning its artifacts failed. Review target backup '$($payload.BackupDirectory)' and retained PsExec staging '$stagePath' before retrying. $($_.Exception.Message)" }
            throw "Remote apply outcome UNKNOWN on $ComputerName. Verify the server before retrying; changes may have occurred. Target backups remain under ProgramData\WintelSecurityKit\Backups. PsExec staging '$stagePath' and service '$serviceName' may require administrator cleanup. $($_.Exception.Message)"
        }
        if ($preserve) { throw "PsExec operation failed on $ComputerName. Staging '$stagePath' is retained because remote completion could not be confirmed; service '$serviceName' may require administrator cleanup. $($_.Exception.Message)" }
        throw
    } finally {
        if ($created -and -not $preserve) {
            try { Remove-WskPsExecStage -ComputerName $ComputerName -StagePath $stagePath -StageId $stageId }
            catch { Write-Warning "PsExec staging cleanup failed on ${ComputerName}; retained '$stagePath': $($_.Exception.Message)" }
        }
    }
}

Export-ModuleMember -Function Resolve-WskPsExecExecutable,Invoke-WskPsExecTarget
