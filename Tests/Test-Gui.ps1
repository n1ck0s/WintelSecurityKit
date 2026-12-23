#requires -Version 5.1
<# Exercise the launcher's real synthetic child process and completion handler without showing a window. #>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$testDirectory = $PSScriptRoot
$launcher = Join-Path (Split-Path $testDirectory -Parent) 'Start-WintelSecurityGui.ps1'
. $launcher
try {
    if ($form.Visible -or $openButton.Enabled -or $aiReviewButton.Enabled) { throw 'Unexpected initial launcher state.' }
    if ($transportMode.SelectedItem -cne 'WinRM' -or $transportMode.Enabled -or $psExecEulaCheck.Checked -or $psExecField.Enabled) { throw 'Initial connection must default to WinRM with no implicit PsExec license acceptance.' }
    if ($footnote.Text -notlike '*Coded by Nick Pylarinos*') { throw 'GUI author credit was lost.' }
    Show-WskBundledSample
    if ($script:scanProcess -or -not $openButton.Enabled -or -not $aiReviewButton.Enabled -or $statusLabel.Text -notlike 'Bundled synthetic sample loaded*') {
        throw 'Packaged sample preview must be available without starting an assessment process.'
    }
    if ($script:lastHtmlPath -ne (Join-Path $script:kitRoot 'Samples\Demo\SecurityAssessment.html') -or $logBox.Text -notmatch 'Fail: \d+') {
        throw 'Sample preview did not display the bundled report and labelled counts.'
    }
    Import-Module (Join-Path $script:kitRoot 'Modules\AiReview.psm1')
    $script:sampleReview = New-WskAiReviewRequest -Path $script:aiAssessment.Path -RunId $script:aiAssessment.RunId
    $script:reviewCalls = 0
    function Start-WskAiReviewRequest {
        param($Body,$ApiKey)
        if ($Body -cne $script:sampleReview.Body) { throw 'The approved body changed before send.' }
        $script:reviewCalls++
        @{Pending=@{IsCompleted=$true}}
    }
    function Complete-WskAiReviewRequest { param($Request); 'F001 Verify the setting. <script>plain text</script>' }
    function Close-WskAiReviewRequest { param($Request) }
    $script:driveReview = New-Object Windows.Forms.Timer
    $script:driveReview.Interval = 70
    $script:driveReview.Add_Tick({
        $reviewForm = [Windows.Forms.Application]::OpenForms | Where-Object Text -ceq 'Review findings with AI' | Select-Object -First 1
        if (-not $reviewForm) { return }
        try {
            $layout = $reviewForm.Controls[0]
            $tabs = $layout.GetControlFromPosition(0,2)
            $actions = $layout.GetControlFromPosition(0,4)
            if ($script:reviewMode -eq 'Cancel') {
                $script:reviewPreviewSeen = $tabs.TabPages[1].Controls[0].Text -ceq ($script:sampleReview.Body -replace '(?<!\r)\n',[Environment]::NewLine)
                $reviewForm.Close()
            } elseif (-not $script:reviewClicked) {
                $keyControl = $layout.GetControlFromPosition(0,1).Controls | Where-Object { $_ -is [Windows.Forms.TextBox] } | Select-Object -First 1
                $keyControl.Text = 'synthetic-test-key'
                $script:reviewClicked = $true
                ($actions.Controls | Where-Object Text -ceq 'Send to OpenAI').PerformClick()
            } elseif ($tabs.SelectedIndex -eq 2) {
                $script:reviewResultSeen = $tabs.TabPages[2].Controls[0].Text -like '*<script>plain text</script>*'
                $reviewForm.Close()
            } elseif ([datetime]::UtcNow -gt $script:reviewDeadline) {
                $script:reviewFailure = $layout.GetControlFromPosition(0,3).Text
                $reviewForm.Close()
            }
        } catch { $script:reviewFailure=$_.Exception.Message; $reviewForm.Close() }
    })
    try {
        $script:reviewMode = 'Cancel'
        $script:reviewPreviewSeen = $false
        $script:reviewResultSeen = $false
        $script:reviewClicked = $false
        $script:reviewFailure = ''
        $script:driveReview.Start()
        Show-WskAiReviewDialog -Review $script:sampleReview
        if (-not $script:reviewPreviewSeen -or $script:reviewCalls -ne 0) { throw "Opening or cancelling the preview must not send data. $script:reviewFailure" }
        $script:reviewMode = 'Send'
        $script:reviewDeadline = [datetime]::UtcNow.AddSeconds(5)
        Show-WskAiReviewDialog -Review $script:sampleReview
        if (-not $script:reviewResultSeen -or $script:reviewCalls -ne 1 -or $applyButton.Enabled -or $script:hardeningPlan) { throw "AI review must be a single approved send with advisory text only. $script:reviewFailure" }
    } finally { $script:driveReview.Stop(); $script:driveReview.Dispose() }
    $script:runId = [guid]::NewGuid()
    $script:activeOutput = Join-Path $testDirectory 'Output'
    Complete-WskAssessment -ExitCode 1
    if ($openButton.Enabled -or $aiReviewButton.Enabled -or $script:lastHtmlPath -or $statusLabel.Text -notlike 'Assessment could not complete*' -or
        $logBox.Text -notlike '*Invoke-WintelSecurityAssessment.ps1*' -or $logBox.Text -notlike '*Docs\STARTUP.md*') {
        throw 'A blocked PowerShell console must display CLI reproduction and startup diagnostics.'
    }
    # Inspect the actual launcher's native interactive configuration without
    # spawning a live collection or presenting a console during this test.
    function Start-WskConsoleProcess {
        param([Diagnostics.ProcessStartInfo]$StartInfo)
        if (-not $StartInfo.UseShellExecute -or $StartInfo.WindowStyle -ne 'Normal' -or $StartInfo.CreateNoWindow -or
            $StartInfo.RedirectStandardInput -or $StartInfo.RedirectStandardOutput -or $StartInfo.RedirectStandardError -or
            $StartInfo.Arguments -match '-NonInteractive|-ExecutionPolicy|-EncodedCommand|-Command' -or
            $StartInfo.Arguments -notmatch '"-File"' -or $StartInfo.Arguments -notmatch '"-RunId"') {
            throw 'Native interactive console contract was violated.'
        }
        $StartInfo.UseShellExecute = $false
        $StartInfo.CreateNoWindow = $true
        $StartInfo.Arguments += ' "-Demo"'
        return [Diagnostics.Process]::Start($StartInfo)
    }
    $clientValue = 'Example "client" ' + [char]0x03A9 + '\'
    $clientField.Text = $clientValue
    $outputField.Text = Join-Path $testDirectory ('Output\GUI smoke ' + [guid]::NewGuid().ToString('N').Substring(0,8))
    Start-WskAssessment
    if ($null -eq $script:scanProcess -or $runButton.Enabled) { throw ('Unable to start demo: ' + $logBox.Text) }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    while ($null -ne $script:scanProcess -and [DateTime]::UtcNow -lt $deadline) {
        [Windows.Forms.Application]::DoEvents()
        [Threading.Thread]::Sleep(40)
    }
    if ($null -ne $script:scanProcess) { throw 'Timed out waiting for the sample assessment.' }
    if (-not $openButton.Enabled -or -not $runButton.Enabled -or -not $aiReviewButton.Enabled -or -not $script:lastHtmlPath) {
        throw ('Launcher did not expose the completed report: ' + $statusLabel.Text + ' / ' + $logBox.Text)
    }
    if (-not [IO.File]::Exists($script:lastHtmlPath)) { throw 'Missing HTML report.' }
    $resultFile = [IO.Path]::ChangeExtension($script:lastHtmlPath, '.json')
    $result = Get-Content -LiteralPath $resultFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($result.Mode -ne 'Demo' -or $result.ClientName -cne $clientValue -or $result.Summary.Total -ne 40) {
        throw 'Synthetic report content or quoted Unicode client argument did not round-trip.'
    }
    if ($result.Summary.Fail -lt 1 -or $statusLabel.Text -notlike 'Assessment complete. Failed controls*') { throw 'A completed sample with failures was classified incorrectly.' }
    if ($result.RunId -cne $script:runId.ToString('N')) { throw 'The full caller-generated run ID did not round-trip.' }
    $script:startedAt = [DateTime]::UtcNow
    Complete-WskAssessment -ExitCode 1
    if ($openButton.Enabled -or $script:lastHtmlPath -or $logBox.Text -notlike '*predates this assessment*') { throw 'An old run was accepted as the current report.' }
    $collision = $script:runId.ToString('N').Substring(0,8) + [guid]::NewGuid().ToString('N').Substring(8)
    $script:runId = [guid]::ParseExact($collision, 'N')
    $logBox.Clear()
    Complete-WskAssessment -ExitCode 1
    if ($openButton.Enabled -or $script:lastHtmlPath -or $logBox.Text -notlike '*No unique completed report*') { throw 'Report with a matching prefix but different full run ID was accepted.' }
    # New operation routes are captured here; no remote provider or hardening
    # entry point is executed by these workflow tests.
    $script:mockLaunchCount = 0
    $script:capturedArguments = ''
    function Start-WskConsoleProcess {
        param([Diagnostics.ProcessStartInfo]$StartInfo)
        if (-not $StartInfo.UseShellExecute -or $StartInfo.WindowStyle -ne 'Normal' -or $StartInfo.Arguments -match '-ExecutionPolicy|-EncodedCommand|-Command') {
            throw 'Remote and hardening operations must retain the visible native console contract.'
        }
        $script:capturedArguments = $StartInfo.Arguments
        $script:mockLaunchCount++
        $process = [pscustomobject]@{HasExited=$true;ExitCode=0}
        $process | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }
        return $process
    }
    function Get-TestGuiArgument {
        param([string]$Name)
        $pattern = '"-' + [regex]::Escape($Name) + '"\s+"([^"]+)"'
        if ($script:capturedArguments -notmatch $pattern) { throw "Missing launcher argument: $Name" }
        return $Matches[1]
    }
    function New-TestGuiPlan {
        [pscustomobject]@{
            SchemaVersion='1.0';PlanId=[guid]::NewGuid().ToString('N');RunId=$script:runId.ToString('N');CreatedAtUtc=[datetime]::UtcNow.ToString('o');KitVersion='0.5.0'
            Context=[pscustomobject]@{ComputerName='SYNTHETIC-SERVER';MachineId='12345678-abcd-5678-9abc-123456789abc';Supported=$true}
            ClientName=$clientField.Text;Baseline=[pscustomobject]@{Id='test';Version='1';Sha256=('a'*64)}
            Actions=@(
                [pscustomobject]@{ControlId='TEST-READY';Fact='Registry.Test';Title='Synthetic registry setting';Current=[pscustomobject]@{Value=0};Proposed=1;Status='Ready';Reason='Synthetic change';RestartRequired=$true;Impact='Synthetic compatibility impact'},
                [pscustomobject]@{ControlId='TEST-BLOCKED';Fact='Registry.Blocked';Title='Synthetic blocked setting';Current=$null;Proposed=1;Status='Blocked';Reason='Missing evidence';RestartRequired=$false;Impact='Do not apply'}
            )
        }
    }
    function Complete-TestGuiOperation {
        param($Report, [string]$Stem, [int]$ExitCode=0)
        $suffix = if (-not $script:isRemoteOperation -and $script:operation -ne 'Assess') { $script:runId.ToString('N') } else { $script:runId.ToString('N').Substring(0,8) }
        $directory = Join-Path $script:activeOutput ('synthetic-' + $suffix)
        $null = New-Item -ItemType Directory -Path $directory -Force
        $Report | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $directory ($Stem + '.json')) -Encoding UTF8
        '<!doctype html><title>Synthetic GUI fixture</title>' | Set-Content -LiteralPath (Join-Path $directory ($Stem + '.html')) -Encoding UTF8
        $timer.Stop()
        if ($null -ne $script:scanProcess) { $script:scanProcess.Dispose(); $script:scanProcess=$null }
        Complete-WskAssessment -ExitCode $ExitCode
        return $directory
    }
    $outputField.Text = Join-Path $testDirectory ('Output\GUI workflows ' + [guid]::NewGuid().ToString('N').Substring(0,8))
    $targetMode.SelectedIndex = 1
    if (-not $targetsField.Enabled -or -not $transportMode.Enabled -or -not $credentialCheck.Enabled -or -not $sslCheck.Enabled) { throw 'Remote target options were not enabled.' }
    $targetsField.Text = "SERVER-A, SERVER-B`r`nSERVER-C;SERVER-D"
    $credentialCheck.Checked = $true; $sslCheck.Checked = $true
    $exceptionFixture = Join-Path $script:kitRoot 'Samples\exceptions.example.json'
    $exceptionField.Text = $exceptionFixture
    Start-WskAssessment
    if ($null -eq $script:scanProcess -or $script:capturedArguments -notlike '*Invoke-WintelSecurityRemote.ps1*' -or
        $script:capturedArguments -notmatch '"-PromptForCredential"' -or $script:capturedArguments -notmatch '"-UseSSL"' -or
        (Get-TestGuiArgument 'Operation') -cne 'Assess' -or (Get-TestGuiArgument 'Transport') -cne 'WinRM' -or
        $script:capturedArguments -match '"-PsExecPath"|"-AcceptPsExecEula"') { throw 'Remote scan did not pass the expected entry point, mode and connection switches.' }
    $targetFile = Get-TestGuiArgument 'ComputerListPath'
    $targetLines = @(Get-Content -LiteralPath $targetFile)
    if (($targetLines -join ',') -cne 'SERVER-A,SERVER-B,SERVER-C,SERVER-D' -or $script:capturedArguments -match '(?i)password') { throw 'Target list was malformed or credentials were serialized.' }
    $batch = [pscustomobject]@{RunId=$script:runId.ToString('N');StartedAtUtc=[datetime]::UtcNow.ToString('o');Targets=@(
        [pscustomobject]@{ComputerName='SERVER-A';Status='Completed';Error='';ReportPath='SERVER-A/SecurityAssessment.html';Summary=@{}},
        [pscustomobject]@{ComputerName='SERVER-B';Status='Failed';Error='Synthetic connection failure';ReportPath='';Summary=$null})}
    $null = Complete-TestGuiOperation $batch 'BatchAssessment' 2
    if (-not $openButton.Enabled -or -not $aiReviewButton.Enabled -or $script:lastHtmlPath -notlike '*BatchAssessment.html' -or $statusLabel.Text -notlike '*1 server(s) completed; 1 failed*' -or $logBox.Text -notlike '*Synthetic connection failure*') {
        throw 'Batch result did not retain completed and failed target outcomes.'
    }
    # PsExec remains a current-account route. Retained WinRM credential and HTTPS
    # preferences must never reach that transport, even when both are checked.
    $transportMode.SelectedIndex = 1
    if ($credentialCheck.Enabled -or $sslCheck.Enabled -or -not $credentialCheck.Checked -or -not $sslCheck.Checked -or
        -not $psExecField.Enabled -or -not $psExecButton.Enabled -or -not $psExecOptions.Enabled -or $body.RowStyles[4].Height -le 0) { throw 'PsExec option state did not isolate its connection settings.' }
    $before = $script:mockLaunchCount
    Start-WskAssessment
    if ($script:mockLaunchCount -ne $before -or $logBox.Text -notlike '*license terms*') { throw 'PsExec launched without explicit license acceptance.' }
    $psExecEulaCheck.Checked = $true
    $psExecField.Text = Join-Path $testDirectory 'Output\missing-PsExec.exe'
    Start-WskAssessment
    if ($script:mockLaunchCount -ne $before -or $logBox.Text -notlike '*File not found*') { throw 'PsExec launched with a missing explicitly selected executable.' }
    $psExecFixture = Join-Path $script:activeOutput 'PsExec fixture with spaces.exe'
    [IO.File]::WriteAllText($psExecFixture, 'Synthetic path-only fixture; never executed.')
    $psExecField.Text = $psExecFixture
    Start-WskAssessment
    if ($script:mockLaunchCount -ne ($before + 1) -or (Get-TestGuiArgument 'Transport') -cne 'PsExec' -or
        (Get-TestGuiArgument 'PsExecPath') -cne $psExecFixture -or $script:capturedArguments -notmatch '"-AcceptPsExecEula"' -or
        $script:capturedArguments -match '"-PromptForCredential"|"-UseSSL"' -or $transportMode.Enabled -or $psExecField.Enabled -or $psExecOptions.Enabled) { throw 'PsExec scan arguments or running-state controls were incorrect.' }
    if ((@(Get-Content -LiteralPath (Get-TestGuiArgument 'ComputerListPath')) -join ',') -cne 'SERVER-A,SERVER-B,SERVER-C,SERVER-D') { throw 'PsExec lost the multi-server target list.' }
    $batch.RunId = $script:runId.ToString('N'); $batch.StartedAtUtc = [datetime]::UtcNow.ToString('o')
    $null = Complete-TestGuiOperation $batch 'BatchAssessment' 2
    $transportMode.SelectedIndex = 0
    if (-not $credentialCheck.Enabled -or -not $sslCheck.Enabled -or -not $credentialCheck.Checked -or -not $sslCheck.Checked -or
        $psExecField.Enabled -or $body.RowStyles[4].Height -ne 0) { throw 'Switching back to WinRM did not restore its connection preferences.' }
    $transportMode.SelectedIndex = 1
    $psExecField.Text = ''
    $before = $script:mockLaunchCount
    Start-WskHardeningPreview
    if ($script:mockLaunchCount -ne $before -or $logBox.Text -notlike '*exactly one remote server*') { throw 'Multiple-target hardening preview was allowed.' }
    $targetsField.Text = 'SERVER-A'
    Start-WskHardeningPreview
    if ((Get-TestGuiArgument 'Operation') -cne 'Preview' -or (Get-TestGuiArgument 'Transport') -cne 'PsExec' -or
        $script:capturedArguments -notmatch '"-AcceptPsExecEula"' -or $script:capturedArguments -match '"-Approved"|"-Apply"|"-PsExecPath"|"-PromptForCredential"|"-UseSSL"') { throw 'PsExec preview failed to use PATH discovery or launched incompatible options.' }
    if ((Get-TestGuiArgument 'ExceptionsPath') -cne $exceptionFixture) { throw 'Hardening preview silently discarded the exception ledger.' }
    $plan = New-TestGuiPlan
    $null = Complete-TestGuiOperation $plan 'HardeningPlan'
    if ($null -eq $script:hardeningPlan -or $applyButton.Enabled -or @(Get-WskSelectedControlIds).Count -ne 0 -or -not $planGrid.Rows[1].Cells['Selected'].ReadOnly) {
        throw 'Preview must display an unselected plan and block ineligible controls.'
    }
    $planPath = $script:hardeningPlanPath
    $before = $script:mockLaunchCount
    Start-WskHardeningApply
    if ($script:mockLaunchCount -ne $before) { throw 'Apply launched without a selected change.' }
    $planGrid.Rows[0].Cells['Selected'].Value = $true
    $planGrid.Rows[1].Cells['Selected'].Value = $true
    Update-WskApplyState
    if (-not $applyButton.Enabled -or (@(Get-WskSelectedControlIds) -join ',') -cne 'TEST-READY') { throw 'Only selected Ready controls may be applied.' }
    $script:allowTestApply = $false
    function Confirm-WskHardeningApply {
        param($Plan, [string[]]$ControlIds)
        if ($Plan.Context.ComputerName -cne 'SYNTHETIC-SERVER' -or ($ControlIds -join ',') -cne 'TEST-READY') { throw 'Confirmation did not receive the actual server and selected changes.' }
        return $script:allowTestApply
    }
    $originalPlanBytes = [IO.File]::ReadAllBytes($planPath)
    [IO.File]::AppendAllText($planPath, ' ')
    Start-WskHardeningApply
    if ($script:mockLaunchCount -ne $before -or $null -ne $script:hardeningPlan -or $logBox.Text -notlike '*plan file changed after preview*') { throw 'Changed plan file was accepted after review.' }
    [IO.File]::WriteAllBytes($planPath, $originalPlanBytes)
    Show-WskHardeningPlan -Plan $plan -Path $planPath
    $planGrid.Rows[0].Cells['Selected'].Value = $true
    Start-WskHardeningApply
    if ($script:mockLaunchCount -ne $before -or $null -eq $script:hardeningPlan) { throw 'Cancelled confirmation started an operation or discarded the preview.' }
    $script:allowTestApply = $true
    Start-WskHardeningApply
    if ($script:mockLaunchCount -ne ($before+1) -or (Get-TestGuiArgument 'Operation') -cne 'Apply' -or
        (Get-TestGuiArgument 'PlanPath') -cne $planPath -or (Get-TestGuiArgument 'Transport') -cne 'PsExec' -or
        $script:capturedArguments -notmatch '"-Approved"' -or $script:capturedArguments -notmatch '"-AcceptPsExecEula"' -or
        $script:capturedArguments -match '"-PromptForCredential"|"-UseSSL"' -or $applyButton.Enabled) { throw 'Confirmed remote Apply did not use the reviewed plan and PsExec connection.' }
    if ((@(Get-Content -LiteralPath (Get-TestGuiArgument 'ControlListPath')) -join ',') -cne 'TEST-READY') { throw 'Apply sent a control that was not selected and Ready.' }
    if ((Get-TestGuiArgument 'ExceptionsPath') -cne $exceptionFixture) { throw 'Hardening apply silently discarded the exception ledger.' }
    $applyResult = [pscustomobject]@{RunId=$script:runId.ToString('N');PlanId=$plan.PlanId;StartedAtUtc=[datetime]::UtcNow.ToString('o')}
    $null = Complete-TestGuiOperation $applyResult 'HardeningResult'
    if (-not $openButton.Enabled -or $script:lastHtmlPath -notlike '*HardeningResult.html' -or $applyButton.Enabled -or $null -ne $script:hardeningPlan) { throw 'Apply result was not exposed or the consumed preview was reusable.' }
    # Every input that changes the reviewed operation invalidates its plan.
    foreach ($change in @(
        { $clientField.Text += 'x' }, { $baselineField.Text += 'x' }, { $exceptionField.Text += 'x' },
        { $outputField.Text += 'x' }, { $targetsField.Text += 'x' },
        { $credentialCheck.Checked = -not $credentialCheck.Checked }, { $sslCheck.Checked = -not $sslCheck.Checked },
        { $transportMode.SelectedIndex = 1 - $transportMode.SelectedIndex }, { $psExecField.Text += 'x' },
        { $psExecEulaCheck.Checked = -not $psExecEulaCheck.Checked },
        { $targetMode.SelectedIndex = 1 - $targetMode.SelectedIndex }
    )) {
        Show-WskHardeningPlan -Plan $plan -Path $planPath
        $planGrid.Rows[0].Cells['Selected'].Value = $true
        & $change
        if ($null -ne $script:hardeningPlan -or $applyButton.Enabled) { throw 'Changed inputs did not invalidate the hardening preview.' }
    }
    $baselineField.Text = ''; $exceptionField.Text = $exceptionFixture; $targetMode.SelectedIndex = 0
    if ($targetsField.Enabled -or $transportMode.Enabled -or $credentialCheck.Enabled -or $sslCheck.Enabled -or $psExecField.Enabled -or $psExecOptions.Enabled) { throw 'Remote options remained active for local operation.' }
    Start-WskHardeningPreview
    if ($script:capturedArguments -notlike '*Invoke-WintelSecurityHardening.ps1*' -or $script:capturedArguments -match '"-ComputerListPath"|"-PromptForCredential"|"-UseSSL"|"-Apply"|"-Approved"|"-Transport"|"-PsExecPath"|"-AcceptPsExecEula"') { throw 'Local preview did not use the local, read-only entry point.' }
    if ((Get-TestGuiArgument 'ExceptionsPath') -cne $exceptionFixture) { throw 'Local hardening preview silently discarded the exception ledger.' }
    $localPlan = New-TestGuiPlan
    $localDirectory = Complete-TestGuiOperation $localPlan 'HardeningPlan'
    if ($null -eq $script:hardeningPlan -or -not $localDirectory.EndsWith($script:runId.ToString('N'))) { throw 'Local hardening report with a full run-ID folder suffix was not discovered.' }
    $localPlan.CreatedAtUtc = $script:startedAt.AddSeconds(-1).ToString('o')
    $localPlan | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $localDirectory 'HardeningPlan.json') -Encoding UTF8
    Invalidate-WskHardeningPlan
    Complete-WskAssessment -ExitCode 0
    if ($openButton.Enabled -or $null -ne $script:hardeningPlan -or $logBox.Text -notlike '*predates this operation*') { throw 'A stale hardening preview was accepted.' }
    $localPlan.CreatedAtUtc = [datetime]::UtcNow.ToString('o')
    $localPlan.RunId = $script:runId.ToString('N').Substring(0,8) + [guid]::NewGuid().ToString('N').Substring(8)
    $localPlan | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $localDirectory 'HardeningPlan.json') -Encoding UTF8
    Complete-WskAssessment -ExitCode 0
    if ($openButton.Enabled -or $null -ne $script:hardeningPlan -or $logBox.Text -notlike '*No unique completed HardeningPlan*') { throw 'A different full run ID was accepted as the current preview.' }
    Show-WskHardeningPlan -Plan $plan -Path $planPath
    Show-WskBundledSample
    if ($null -ne $script:hardeningPlan -or $applyButton.Enabled) { throw 'Loading a synthetic sample must discard any apply eligibility.' }
    Write-Host 'PASS: AI preview cancellation, exact approved send and advisory output; local demo, WinRM/PsExec routing, hardening approval and report validation.'
} finally {
    $timer.Stop()
    $timer.Dispose()
    if ($null -ne $script:scanProcess) {
        if (-not $script:scanProcess.HasExited) { $script:scanProcess.Kill() }
        $script:scanProcess.Dispose()
    }
    Remove-WskRequestFiles
    $form.Dispose()
}
