#requires -Version 5.1
Set-StrictMode -Version Latest

function Assert-WskRemoteRuntime {
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess) {
        throw 'Remote operations require 64-bit Windows PowerShell 5.1 on the controller and target.'
    }
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'Remote operations require an approved FullLanguage session.' }
}

function Read-WskRemoteList {
    param([Parameter(Mandatory)][string]$Path)
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 1MB) { throw 'Select a text list file up to 1 MB.' }
    Get-Content -LiteralPath $file.FullName -Encoding UTF8 -ErrorAction Stop
}

function Resolve-WskRemoteTargets {
    [CmdletBinding()]
    param([string[]]$ComputerName=@(), [string]$ComputerListPath)
    if (@($ComputerName).Count -gt 0 -and $ComputerListPath) { throw 'Supply ComputerName or ComputerListPath, not both.' }
    $inputNames = if ($ComputerListPath) { @(Read-WskRemoteList $ComputerListPath) } else { @($ComputerName) }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $targets = [Collections.Generic.List[string]]::new()
    foreach ($name in $inputNames) {
        $value = ([string]$name).Trim()
        if (-not $value) { continue }
        if ($value.Length -gt 253 -or $value -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$') {
            throw "Invalid remote computer name '$value'. Use a hostname, FQDN or IPv4 address without a URI, port or wildcard."
        }
        foreach ($label in $value.Split('.')) {
            if ($label.Length -lt 1 -or $label.Length -gt 63 -or $label -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$') { throw "Invalid remote computer name '$value'." }
        }
        if ($value -match '^[0-9.]+$') {
            $ip = $null
            if ($value.Split('.').Count -ne 4 -or -not [Net.IPAddress]::TryParse($value, [ref]$ip) -or
                $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -cne $value) { throw "Invalid IPv4 address '$value'." }
        }
        if ($seen.Add($value)) { $targets.Add($value) }
    }
    if ($targets.Count -eq 0) { throw 'At least one explicit remote computer name is required.' }
    if ($targets.Count -gt 500) { throw 'A remote batch supports up to 500 distinct computers.' }
    return $targets.ToArray()
}

function Resolve-WskRemoteControlIds {
    [CmdletBinding()]
    param([string[]]$ControlId=@(), [string]$ControlListPath)
    if (@($ControlId).Count -gt 0 -and $ControlListPath) { throw 'Supply ControlId or ControlListPath, not both.' }
    $values = if ($ControlListPath) { @(Read-WskRemoteList $ControlListPath) } else { @($ControlId) }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($value in $values) {
        $id = ([string]$value).Trim()
        if (-not $id) { continue }
        if ($id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$') { throw "Invalid control ID '$id'." }
        if ($seen.Add($id)) { $id }
    }
}

# These are native, fixed script blocks. Only data crosses the session boundary.
$script:RemoteInitialize = {
    param([string]$StageId)
    $ErrorActionPreference = 'Stop'
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1 -or -not [Environment]::Is64BitProcess -or
        $ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { throw 'Target requires approved FullLanguage, 64-bit Windows PowerShell 5.1.' }
    $id = [guid]::ParseExact($StageId, 'N').ToString('N')
    $directory = [IO.Path]::Combine([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), ('WintelSecurityKit-Remote-' + $id))
    $null = New-Item -Path $directory -ItemType Directory -ErrorAction Stop
    try {
        $null = New-Item -Path (Join-Path $directory 'Modules') -ItemType Directory -ErrorAction Stop
        $null = New-Item -Path (Join-Path $directory 'Output') -ItemType Directory -ErrorAction Stop
    } catch {
        # This exact directory was reserved by this invocation above.
        Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue
        throw
    }
    return $directory
}

function Get-WskRemoteCleanupScript {
    return {
        param([string]$StagePath, [string]$StageId)
        $ErrorActionPreference = 'Stop'
        $id = [guid]::ParseExact($StageId, 'N').ToString('N')
        $expected = [IO.Path]::Combine([IO.Path]::GetFullPath([IO.Path]::GetTempPath()), ('WintelSecurityKit-Remote-' + $id))
        $actual = [IO.Path]::GetFullPath($StagePath).TrimEnd('\')
        if (-not [string]::Equals($actual, $expected.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing cleanup outside this operation staging directory.' }
        if (-not [IO.Directory]::Exists($actual)) { return }
        $items = @(Get-Item -LiteralPath $actual -Force) + @(Get-ChildItem -LiteralPath $actual -Force -Recurse)
        foreach ($item in $items) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Refusing staging cleanup through a reparse point.' }
        }
        Remove-Item -LiteralPath $actual -Recurse -Force -ErrorAction Stop
    }
}

$script:RemoteWorker = {
    param([string]$StagePath, [string]$Operation, [string]$ClientName, [string]$RunId,
        [string[]]$ControlId, [bool]$Approved, [bool]$HasExceptions, [string]$RequestedComputerName)
    $ErrorActionPreference = 'Stop'
    Set-StrictMode -Version Latest
    foreach ($name in @('Assessment','Collectors','Reporting')) { Import-Module (Join-Path $StagePath "Modules\$name.psm1") -Force -ErrorAction Stop }
    $baselinePath = Join-Path $StagePath 'baseline.json'
    $baseline = Import-WskBaseline -Path $baselinePath
    $exceptions = if ($HasExceptions) { @(Import-WskExceptions -Path (Join-Path $StagePath 'exceptions.json')) } else { @() }
    $digest = (Get-FileHash -LiteralPath $baselinePath -Algorithm SHA256).Hash.ToLowerInvariant()
    $context = Get-WskContext
    if (-not $context.Supported) { throw "Unsupported target: $($context.OSCaption), build $($context.BuildNumber), role $($context.Role)." }
    $output = Join-Path $StagePath 'Output'
    $backupDirectory = $null
    if ($Operation -eq 'Apply') {
        Import-Module (Join-Path $StagePath 'Modules\Hardening.psm1') -Force -ErrorAction Stop
        $plan = Get-Content -LiteralPath (Join-Path $StagePath 'plan.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($plan.ClientName -cne $ClientName) { throw 'The reviewed plan belongs to a different client.' }
        if (-not $env:ProgramData -or -not [IO.Path]::IsPathRooted($env:ProgramData)) { throw 'Target ProgramData backup location is unavailable.' }
        $backupRoot = Join-Path $env:ProgramData 'WintelSecurityKit\Backups'
        $document = Invoke-WskHardeningPlan -Plan $plan -Baseline $baseline -BaselineSha256 $digest -ControlId $ControlId -BackupDirectory $backupRoot -Approved:$Approved -RunId ([guid]$RunId) -Exceptions $exceptions
        $backupDirectory = $document.BackupDirectoryPath
        if ($backupDirectory) {
            $parent = [IO.Path]::GetFullPath([IO.Path]::GetDirectoryName($backupDirectory)).TrimEnd('\')
            $leafId = [guid]::Empty
            if (-not [string]::Equals($parent,[IO.Path]::GetFullPath($backupRoot).TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) -or
                -not [guid]::TryParse([IO.Path]::GetFileName($backupDirectory),[ref]$leafId)) { throw 'Hardening returned an unexpected backup directory.' }
        }
        $document | Add-Member -NotePropertyName RemoteComputerName -NotePropertyValue $RequestedComputerName -Force
        $null = Export-WskHardeningReport -Document $document -OutputDirectory $output -Kind Result
    } else {
        $factNames = @($baseline.Controls | Where-Object { $_.Assessment -eq 'Automated' -and $context.Role -cin $_.Roles -and $context.ServerRelease -cin $_.Releases } | Select-Object -ExpandProperty Fact -Unique)
        $facts = Get-WskFacts -FactNames $factNames
        if ($Operation -eq 'Preview') {
            Import-Module (Join-Path $StagePath 'Modules\Hardening.psm1') -Force -ErrorAction Stop
            $document = New-WskHardeningPlan -Baseline $baseline -BaselineSha256 $digest -Context $context -Facts $facts -ClientName $ClientName -RunId ([guid]$RunId) -Exceptions $exceptions
            $document | Add-Member -NotePropertyName RemoteComputerName -NotePropertyValue $RequestedComputerName -Force
            $null = Export-WskHardeningReport -Document $document -OutputDirectory $output -Kind Plan
        } else {
            $document = Invoke-WskEvaluation -Baseline $baseline -Context $context -Facts $facts -Exceptions $exceptions -ClientName $ClientName -RunId ([guid]$RunId)
            $null = Export-WskReport -Report $document -OutputDirectory $output
        }
    }
    # A string is intentional: CLIXML deserialization changes provider and enum types.
    [pscustomobject]@{ Operation=$Operation; RunId=$RunId; Document=$document; BackupDirectory=$backupDirectory } | ConvertTo-Json -Depth 60 -Compress
}

function Invoke-WskRemoteWorker {
    param([string]$StagePath, [string]$Operation, [string]$ClientName, [string]$RunId,
        [string[]]$ControlId, [bool]$Approved, [bool]$HasExceptions, [string]$RequestedComputerName)
    & $script:RemoteWorker @PSBoundParameters
}

function ConvertFrom-WskRemotePayload {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Json, [Parameter(Mandatory)][guid]$RunId,
        [Parameter(Mandatory)][ValidateSet('Assess','Preview','Apply')][string]$Operation)
    $payload = $Json | ConvertFrom-Json -ErrorAction Stop
    if ($payload -isnot [pscustomobject] -or $payload.RunId -cne $RunId.ToString('N') -or
        $payload.Operation -cne $Operation -or $payload.Document.RunId -cne $RunId.ToString('N')) { throw 'Remote output did not match this operation and full run ID.' }
    return $payload
}

function Invoke-WskRemoteTarget {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$BaselinePath, [string]$ExceptionsPath, [string]$ClientName,
        [Parameter(Mandatory)][string]$OutputDirectory, [pscredential]$Credential, [switch]$UseSSL,
        [ValidateSet('Assess','Preview','Apply')][string]$Operation='Assess', [string]$PlanPath,
        [string[]]$ControlId=@(), [switch]$Approved, [guid]$RunId=[guid]::NewGuid())
    $session = $null; $stagePath = $null; $stageId = [guid]::NewGuid().ToString('N'); $workerJob = $null
    $applyDispatched = $false; $workerCompleted = $false; $preserveStage = $false
    try {
        $sessionOptions = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 60000 -CancelTimeout 10000 -IdleTimeout 180000
        $connection = @{ ComputerName=$ComputerName; ConfigurationName='Microsoft.PowerShell'; SessionOption=$sessionOptions; ErrorAction='Stop' }
        if ($Credential) { $connection.Credential=$Credential }
        if ($UseSSL) { $connection.UseSSL=$true }
        $session = New-PSSession @connection
        $stagePath = Invoke-Command -Session $session -ScriptBlock $script:RemoteInitialize -ArgumentList $stageId -ErrorAction Stop
        if ($stagePath -isnot [string] -or -not [IO.Path]::IsPathRooted($stagePath) -or [IO.Path]::GetFileName($stagePath) -cne ('WintelSecurityKit-Remote-' + $stageId)) { throw 'Target returned an invalid staging location.' }
        $names = @('Assessment.psm1','Collectors.psm1','Reporting.psm1')
        if ($Operation -ne 'Assess') { $names += 'Hardening.psm1' }
        $modules = @($names | ForEach-Object { Join-Path $KitRoot ('Modules\' + $_) })
        Copy-Item -LiteralPath $modules -Destination (Join-Path $stagePath 'Modules') -ToSession $session -ErrorAction Stop
        Copy-Item -LiteralPath $BaselinePath -Destination (Join-Path $stagePath 'baseline.json') -ToSession $session -ErrorAction Stop
        if ($ExceptionsPath) { Copy-Item -LiteralPath $ExceptionsPath -Destination (Join-Path $stagePath 'exceptions.json') -ToSession $session -ErrorAction Stop }
        if ($Operation -eq 'Apply') { Copy-Item -LiteralPath $PlanPath -Destination (Join-Path $stagePath 'plan.json') -ToSession $session -ErrorAction Stop }
        $applyDispatched = $Operation -eq 'Apply'
        # WSMan OperationTimeout is a connection-health timeout, not a command
        # execution limit. Bound the worker separately so a hung server does not
        # indefinitely prevent later servers in a batch from being assessed.
        $workerJob = Invoke-Command -Session $session -ScriptBlock $script:RemoteWorker -ArgumentList @($stagePath,$Operation,$ClientName,$RunId.ToString('N'),$ControlId,[bool]$Approved,[bool]$ExceptionsPath,$ComputerName) -AsJob -ErrorAction Stop
        if ($null -eq (Wait-Job -Job $workerJob -Timeout 300 -ErrorAction Stop)) { throw 'Remote worker exceeded the five-minute execution limit.' }
        $json = Receive-Job -Job $workerJob -ErrorAction Stop
        if ($workerJob.State -ne 'Completed') { throw "Remote worker ended in state '$($workerJob.State)'." }
        $payload = ConvertFrom-WskRemotePayload -Json $json -RunId $RunId -Operation $Operation
        $workerCompleted = $true
        $filenames = switch ($Operation) {
            'Assess' { @('SecurityAssessment.json','SecurityAssessment.html','SecurityAssessment.csv') }
            'Preview' { @('HardeningPlan.json','HardeningPlan.html') }
            'Apply' { @('HardeningResult.json','HardeningResult.html') }
        }
        $null = [IO.Directory]::CreateDirectory($OutputDirectory)
        foreach ($filename in $filenames) { Copy-Item -LiteralPath (Join-Path $stagePath ('Output\' + $filename)) -Destination (Join-Path $OutputDirectory $filename) -FromSession $session -ErrorAction Stop }
        if ($Operation -eq 'Apply' -and $payload.BackupDirectory) {
            $backupDestination = Join-Path $OutputDirectory 'Backup'
            Copy-Item -LiteralPath $payload.BackupDirectory -Destination $backupDestination -Recurse -FromSession $session -ErrorAction Stop
        }
        return $payload.Document
    } catch {
        if ($applyDispatched -and -not $workerCompleted) {
            $preserveStage = $true
            throw "Remote apply outcome UNKNOWN on $ComputerName. Verify the server before retrying; changes may have occurred. Target backups remain under ProgramData\WintelSecurityKit\Backups and staging is retained at '$stagePath'. $($_.Exception.Message)"
        }
        if ($applyDispatched -and $workerCompleted) {
            $preserveStage = $true
            throw "Remote apply completed on $ComputerName, but returning its artifacts failed. Review target backup '$($payload.BackupDirectory)' and retained staging '$stagePath' before retrying. $($_.Exception.Message)"
        }
        throw
    } finally {
        if ($workerJob) {
            try {
                if ($workerJob.State -notin @('Completed','Failed','Stopped')) { Stop-Job -Job $workerJob -ErrorAction Stop }
                Remove-Job -Job $workerJob -Force -ErrorAction Stop
            } catch {
                $preserveStage=$true
                Write-Warning "Remote worker cleanup failed on ${ComputerName}; staging retained: $($_.Exception.Message)"
            }
        }
        if ($session) {
            if ($stagePath -and -not $preserveStage) {
                try { Invoke-Command -Session $session -ScriptBlock (Get-WskRemoteCleanupScript) -ArgumentList @($stagePath,$stageId) -ErrorAction Stop | Out-Null }
                catch { Write-Warning "Temporary staging cleanup failed on ${ComputerName}: $($_.Exception.Message)" }
            }
            try { Remove-PSSession -Session $session -ErrorAction Stop }
            catch { Write-Warning "Session cleanup failed on ${ComputerName}: $($_.Exception.Message)" }
        }
    }
}

function Export-WskRemoteBatch {
    param([Parameter(Mandatory)]$Batch, [Parameter(Mandatory)][string]$OutputDirectory)
    $rows = [Text.StringBuilder]::new()
    foreach ($target in $Batch.Targets) {
        $hostText = [Net.WebUtility]::HtmlEncode([string]$target.ComputerName)
        $status = [Net.WebUtility]::HtmlEncode([string]$target.Status)
        $errorText = [Net.WebUtility]::HtmlEncode([string]$target.Error)
        $link = ''
        if ($target.ReportPath) {
            if ($target.ReportPath -cnotmatch '^[0-9]{3}-[A-Za-z0-9.-]+/SecurityAssessment\.html$') { throw 'Invalid relative report link in batch output.' }
            $link = '<a href="' + [Net.WebUtility]::HtmlEncode($target.ReportPath) + '">Open assessment</a>'
        }
        $counts = if ($target.Summary) { 'Pass: {0}; Fail: {1}; Review: {2}; Error: {3}; Excepted: {4}' -f $target.Summary.Pass,$target.Summary.Fail,$target.Summary.Review,$target.Summary.Error,$target.Summary.Excepted } else { '' }
        [void]$rows.Append('<tr><td>' + $hostText + '</td><td>' + $status + '</td><td>' + [Net.WebUtility]::HtmlEncode($counts) + '</td><td>' + $link + '</td><td>' + $errorText + '</td></tr>')
    }
    $html = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Remote assessments</title><style>body{font:16px Segoe UI,sans-serif;margin:2rem;color:#172338}table{border-collapse:collapse;width:100%}th,td{padding:.7rem;border-bottom:1px solid #ccd5df;text-align:left;vertical-align:top}th{background:#edf3f8}</style><h1>Remote assessments</h1><p>Client: ' + [Net.WebUtility]::HtmlEncode([string]$Batch.ClientName) + '</p><p>Run: ' + $Batch.RunId + '</p><table><thead><tr><th>Computer</th><th>Status</th><th>Findings</th><th>Report</th><th>Error</th></tr></thead><tbody>' + $rows.ToString() + '</tbody></table></html>'
    [IO.File]::WriteAllText((Join-Path $OutputDirectory 'BatchAssessment.json'),($Batch | ConvertTo-Json -Depth 40),[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $OutputDirectory 'BatchAssessment.html'),$html,[Text.UTF8Encoding]::new($false))
}

function Invoke-WskRemoteOperation {
    [CmdletBinding()]
    param([string[]]$ComputerName=@(), [string]$ComputerListPath, [Parameter(Mandatory)][string]$KitRoot,
        [Parameter(Mandatory)][string]$BaselinePath, [string]$ExceptionsPath, [string]$ClientName='',
        [Parameter(Mandatory)][string]$OutputDirectory, [pscredential]$Credential, [switch]$UseSSL,
        [ValidateSet('WinRM','PsExec')][string]$Transport='WinRM', [string]$PsExecPath, [switch]$AcceptPsExecEula,
        [ValidateSet('Assess','Preview','Apply')][string]$Operation='Assess', [string]$PlanPath,
        [string[]]$ControlId=@(), [string]$ControlListPath, [switch]$Approved, [guid]$RunId=[guid]::NewGuid())
    Assert-WskRemoteRuntime
    $Operation = switch ($Operation) { 'Assess' {'Assess'} 'Preview' {'Preview'} 'Apply' {'Apply'} }
    $Transport = switch ($Transport) { 'WinRM' {'WinRM'} 'PsExec' {'PsExec'} }
    if ($Transport -eq 'PsExec') {
        if ($Credential -or $UseSSL) { throw 'PsExec uses the current Windows account. Credential and UseSSL are WinRM-only options.' }
        if (-not $AcceptPsExecEula) { throw 'Review the Microsoft PsExec license and supply AcceptPsExecEula to use PsExec.' }
    } elseif ($PsExecPath -or $AcceptPsExecEula) { throw 'PsExecPath and AcceptPsExecEula require Transport PsExec.' }
    $targets = @(Resolve-WskRemoteTargets -ComputerName $ComputerName -ComputerListPath $ComputerListPath)
    $controls = @(Resolve-WskRemoteControlIds -ControlId $ControlId -ControlListPath $ControlListPath)
    if ($Operation -ne 'Assess' -and $targets.Count -ne 1) { throw 'Hardening preview and apply require exactly one remote computer.' }
    if ($Operation -ne 'Apply' -and ($Approved -or $PlanPath -or $ControlListPath -or $controls.Count -gt 0)) { throw 'PlanPath, selected controls and Approved require Operation Apply.' }
    if ($Operation -eq 'Apply' -and (-not $Approved -or -not $PlanPath -or $controls.Count -eq 0)) { throw 'Apply requires a reviewed PlanPath, explicit ControlId selection and Approved.' }
    if ($RunId -eq [guid]::Empty) { throw 'RunId must not be empty.' }
    Import-Module (Join-Path $KitRoot 'Modules\Assessment.psm1') -Force -ErrorAction Stop
    $baselineFile = Get-Item -LiteralPath $BaselinePath -ErrorAction Stop
    $null = Import-WskBaseline -Path $baselineFile.FullName
    $BaselinePath = $baselineFile.FullName
    if ($ExceptionsPath) {
        $exceptionFile = Get-Item -LiteralPath $ExceptionsPath -ErrorAction Stop
        $null = Import-WskExceptions -Path $exceptionFile.FullName
        $ExceptionsPath = $exceptionFile.FullName
    }
    if ($Operation -eq 'Apply') {
        $planFile = Get-Item -LiteralPath $PlanPath -ErrorAction Stop
        if ($planFile -isnot [IO.FileInfo] -or $planFile.Length -gt 5MB) { throw 'PlanPath must be a JSON file up to 5 MB.' }
        $plan = Get-Content -LiteralPath $planFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
        if ($plan.ClientName -cne $ClientName) { throw 'The reviewed plan belongs to a different client.' }
        $PlanPath = $planFile.FullName
    }
    if ($Transport -eq 'PsExec') {
        Import-Module (Join-Path $KitRoot 'Modules\PsExec.psm1') -Force -ErrorAction Stop
        $PsExecPath = Resolve-WskPsExecExecutable -PsExecPath $PsExecPath
    }
    $started = [datetime]::UtcNow.ToString('o')
    $outputRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
    $folder = '{0}-remote-{1}-{2}' -f ([datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')),$Operation.ToLowerInvariant(),$RunId.ToString('N').Substring(0,8)
    $runDirectory = Join-Path $outputRoot $folder
    $null = [IO.Directory]::CreateDirectory($outputRoot)
    $null = New-Item -Path $runDirectory -ItemType Directory -ErrorAction Stop
    $results = [Collections.Generic.List[object]]::new()
    $exitCode = 0; $document = $null; $index = 0
    foreach ($computer in $targets) {
        $index++
        $child = '{0:D3}-{1}' -f $index,$computer
        $destination = if ($Operation -eq 'Assess') { Join-Path $runDirectory $child } else { $runDirectory }
        Write-Host "$Operation on $computer via $Transport ($index of $($targets.Count))..."
        try {
            $arguments = @{ComputerName=$computer;KitRoot=$KitRoot;BaselinePath=$BaselinePath;ExceptionsPath=$ExceptionsPath;ClientName=$ClientName;OutputDirectory=$destination;UseSSL=$UseSSL;Operation=$Operation;PlanPath=$PlanPath;ControlId=$controls;Approved=$Approved;RunId=$RunId}
            if ($Credential) { $arguments.Credential=$Credential }
            if ($Transport -eq 'PsExec') {
                $arguments.Remove('UseSSL')
                $document = Invoke-WskPsExecTarget @arguments -PsExecPath $PsExecPath -AcceptPsExecEula:$AcceptPsExecEula
            } else { $document = Invoke-WskRemoteTarget @arguments }
            if ($Operation -eq 'Assess') {
                $summary = $document.Summary
                $results.Add([pscustomobject]@{ComputerName=$computer;Status='Completed';Error='';ReportPath=($child + '/SecurityAssessment.html');Summary=$summary})
                if ($summary.Fail -gt 0) { $exitCode=1 }
                elseif ($exitCode -eq 0 -and ($summary.Review -gt 0 -or $summary.Error -gt 0 -or $summary.Excepted -gt 0 -or $summary.Evaluated -eq 0)) { $exitCode=3 }
            } elseif ($Operation -eq 'Preview') {
                if (@($document.Actions | Where-Object Status -eq 'Ready').Count -eq 0) { $exitCode=3 }
            } else {
                if (@($document.Results).Count -eq 0) { $exitCode=3 }
                elseif (@($document.Results | Where-Object { $_.Status -cne 'Applied' -or $_.Verified -ne $true }).Count -gt 0) { $exitCode=1 }
            }
        } catch {
            $results.Add([pscustomobject]@{ComputerName=$computer;Status='Failed';Error=$_.Exception.Message;ReportPath='';Summary=$null})
            $exitCode = if ($Operation -eq 'Assess') { 1 } else { 2 }
            if ($Operation -ne 'Assess') {
                $failure = [pscustomobject]@{RunId=$RunId.ToString('N');Operation=$Operation;Transport=$Transport;ComputerName=$computer;Error=$_.Exception.Message;CompletedAtUtc=[datetime]::UtcNow.ToString('o')}
                [IO.File]::WriteAllText((Join-Path $runDirectory 'RemoteFailure.json'),($failure | ConvertTo-Json),[Text.UTF8Encoding]::new($false))
                Write-Warning "Remote $Operation failed on ${computer}: $($_.Exception.Message). Any target hardening backups are retained under ProgramData\WintelSecurityKit\Backups."
            }
        }
    }
    if ($Operation -eq 'Assess') {
        $document = [pscustomobject]@{SchemaVersion='1.1';RunId=$RunId.ToString('N');Transport=$Transport;ClientName=$ClientName;StartedAtUtc=$started;CompletedAtUtc=[datetime]::UtcNow.ToString('o');Targets=$results.ToArray()}
        Export-WskRemoteBatch -Batch $document -OutputDirectory $runDirectory
    }
    return [pscustomobject]@{RunId=$RunId.ToString('N');Operation=$Operation;Transport=$Transport;OutputDirectory=$runDirectory;ExitCode=$exitCode;Document=$document}
}

Export-ModuleMember -Function Assert-WskRemoteRuntime,Resolve-WskRemoteTargets,Resolve-WskRemoteControlIds,ConvertFrom-WskRemotePayload,Get-WskRemoteCleanupScript,Invoke-WskRemoteTarget,Invoke-WskRemoteOperation,Invoke-WskRemoteWorker,Export-WskRemoteBatch
