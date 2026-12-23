#requires -Version 5.1
<#
.SYNOPSIS
Portable assessment and hardening launcher. Use the CLI entry points on Server Core.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw 'WinForms requires FullLanguage mode. Use a session and kit copy approved by your application control policy.'
}
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop' -or -not [Environment]::Is64BitProcess) {
    throw 'Open Launch-GUI.cmd with 64-bit Windows PowerShell 5.1. Use Invoke-WintelSecurityAssessment.ps1 on Server Core.'
}
if ([Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    throw 'The graphical launcher needs an STA session. Open Launch-GUI.cmd or run powershell.exe -STA -File .\Start-WintelSecurityGui.ps1.'
}
try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
} catch {
    throw "Windows Forms could not start. Use Invoke-WintelSecurityAssessment.ps1 on Server Core. $($_.Exception.Message)"
}

function ConvertTo-WskProcessArgument {
    param([AllowEmptyString()][string]$Value)
    if ($Value.IndexOf([char]0) -ge 0) { throw 'Arguments cannot contain a null character.' }
    # Windows CommandLineToArgvW escaping, with no intervening command shell.
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

$script:kitRoot = $PSScriptRoot
$script:scanProcess = $null
$script:runId = [guid]::Empty
$script:retryCommand = '.\Invoke-WintelSecurityAssessment.ps1'
$script:lastHtmlPath = $null
$script:aiAssessment = $null
$script:activeOutput = $null
$script:startedAt = $null
$script:operation = 'Assess'
$script:isRemoteOperation = $false
$script:hardeningPlan = $null
$script:hardeningPlanPath = $null
$script:planInputs = $null
$script:planFileHash = $null
$script:requestFiles = @()

$form = New-Object Windows.Forms.Form
$form.Text = 'Wintel Security Kit'
$workingArea = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$form.Size = New-Object Drawing.Size([Math]::Min(1100, $workingArea.Width), [Math]::Min(960, $workingArea.Height))
$form.MinimumSize = New-Object Drawing.Size([Math]::Min(900, $workingArea.Width), [Math]::Min(680, $workingArea.Height))
$form.StartPosition = 'CenterScreen'
$form.Font = New-Object Drawing.Font('Segoe UI', 10)
$form.BackColor = [Drawing.Color]::FromArgb(242, 246, 249)

$header = New-Object Windows.Forms.Panel
$header.Dock = 'Top'; $header.Height = 112; $header.BackColor = [Drawing.Color]::FromArgb(16, 43, 70)
$title = New-Object Windows.Forms.Label
$title.Text = 'Wintel Security Kit'; $title.Location = New-Object Drawing.Point(24, 18); $title.Size = New-Object Drawing.Size(800, 35)
$title.Font = New-Object Drawing.Font('Segoe UI', 22, [Drawing.FontStyle]::Bold); $title.ForeColor = [Drawing.Color]::White
$subtitle = New-Object Windows.Forms.Label
$subtitle.Text = 'Portable Windows Server posture assessment  |  2019 / 2022 / 2025'
$subtitle.Location = New-Object Drawing.Point(26, 65); $subtitle.Size = New-Object Drawing.Size(900, 26); $subtitle.ForeColor = [Drawing.Color]::FromArgb(188, 216, 233)
$header.Controls.AddRange(@($title, $subtitle)); $form.Controls.Add($header)

$body = New-Object Windows.Forms.TableLayoutPanel
$body.Dock = 'Fill'; $body.Padding = New-Object Windows.Forms.Padding(24, 12, 24, 12); $body.ColumnCount = 3; $body.RowCount = 15
$body.AutoScroll = $true
$body.AutoScrollMinSize = New-Object Drawing.Size(0, 786)
[void]$body.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Absolute, 140)))
[void]$body.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Percent, 100)))
[void]$body.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle([Windows.Forms.SizeType]::Absolute, 100)))
foreach ($height in @(48, 38, 58, 38, 0, 0, 38, 38, 38, 38, 90, 38, 0)) { [void]$body.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute, $height))) }
[void]$body.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Percent, 100)))
[void]$body.RowStyles.Add((New-Object Windows.Forms.RowStyle([Windows.Forms.SizeType]::Absolute, 46)))
$form.Controls.Add($body); $body.BringToFront()

$scope = New-Object Windows.Forms.Label
$scope.Text = 'Assess this server or a list of remote servers. Preview hardening for one server, then select the changes to apply.' + [Environment]::NewLine + 'Scans and previews read configuration. Apply changes writes only the reviewed, selected settings.'
$scope.Dock = 'Fill'; $scope.ForeColor = [Drawing.Color]::FromArgb(60, 83, 100)
$body.Controls.Add($scope, 0, 0); $body.SetColumnSpan($scope, 3)

function Add-WskField {
    param([string]$Label, [int]$Row, [string]$Text)
    $labelControl = New-Object Windows.Forms.Label
    $labelControl.Text = $Label; $labelControl.Dock = 'Fill'; $labelControl.TextAlign = 'MiddleLeft'
    $textControl = New-Object Windows.Forms.TextBox
    $textControl.Text = $Text; $textControl.Dock = 'Fill'; $textControl.Margin = New-Object Windows.Forms.Padding(3, 8, 10, 5)
    $body.Controls.Add($labelControl, 0, $Row); $body.Controls.Add($textControl, 1, $Row)
    return $textControl
}
$targetLabel = New-Object Windows.Forms.Label
$targetLabel.Text = 'Target'; $targetLabel.Dock = 'Fill'; $targetLabel.TextAlign = 'MiddleLeft'
$body.Controls.Add($targetLabel, 0, 1)
$targetOptions = New-Object Windows.Forms.FlowLayoutPanel
$targetOptions.Dock = 'Fill'; $targetOptions.WrapContents = $false
$targetMode = New-Object Windows.Forms.ComboBox
$targetMode.DropDownStyle = 'DropDownList'; $targetMode.Width = 190
[void]$targetMode.Items.AddRange([object[]]@('This server', 'Remote servers')); $targetMode.SelectedIndex = 0
$credentialCheck = New-Object Windows.Forms.CheckBox
$credentialCheck.Text = 'Prompt for credentials'; $credentialCheck.AutoSize = $true; $credentialCheck.Margin = New-Object Windows.Forms.Padding(12, 6, 3, 3)
$sslCheck = New-Object Windows.Forms.CheckBox
$sslCheck.Text = 'WinRM HTTPS'; $sslCheck.AutoSize = $true; $sslCheck.Margin = New-Object Windows.Forms.Padding(12, 6, 3, 3)
$targetOptions.Controls.Add($targetMode)
$body.Controls.Add($targetOptions, 1, 1); $body.SetColumnSpan($targetOptions, 2)
$targetsField = Add-WskField -Label 'Remote servers' -Row 2 -Text ''
$targetsField.Multiline = $true; $targetsField.ScrollBars = 'Vertical'; $targetsField.Height = 48
$targetsField.AccessibleDescription = 'Enter one server per line, or separate names with commas or semicolons. Hardening requires one server.'
$connectionLabel = New-Object Windows.Forms.Label
$connectionLabel.Text = 'Connection'; $connectionLabel.Dock = 'Fill'; $connectionLabel.TextAlign = 'MiddleLeft'
$body.Controls.Add($connectionLabel, 0, 3)
$connectionOptions = New-Object Windows.Forms.FlowLayoutPanel
$connectionOptions.Dock = 'Fill'; $connectionOptions.WrapContents = $false
$transportMode = New-Object Windows.Forms.ComboBox
$transportMode.DropDownStyle = 'DropDownList'; $transportMode.Width = 190
[void]$transportMode.Items.AddRange([object[]]@('WinRM', 'PsExec')); $transportMode.SelectedIndex = 0
$transportMode.AccessibleDescription = 'Choose WinRM or Microsoft Sysinternals PsExec for remote connections.'
$connectionOptions.Controls.AddRange(@($transportMode, $credentialCheck, $sslCheck))
$body.Controls.Add($connectionOptions, 1, 3); $body.SetColumnSpan($connectionOptions, 2)
$psExecField = Add-WskField -Label 'PsExec executable' -Row 4 -Text ''
$psExecField.AccessibleDescription = 'Select Microsoft-signed PsExec.exe or PsExec64.exe, or leave blank to find it on PATH.'
$psExecLabel = $body.GetControlFromPosition(0, 4)
$psExecButton = New-Object Windows.Forms.Button
$psExecButton.Text = 'Browse...'; $psExecButton.Dock = 'Fill'; $psExecButton.Margin = New-Object Windows.Forms.Padding(3, 5, 0, 5)
$psExecButton.Add_Click({
    $dialog = New-Object Windows.Forms.OpenFileDialog
    try { $dialog.Filter = 'PsExec executable (PsExec*.exe)|PsExec*.exe'; if ($dialog.ShowDialog($form) -eq 'OK') { $psExecField.Text = $dialog.FileName } } finally { $dialog.Dispose() }
})
$body.Controls.Add($psExecButton, 2, 4)
$psExecOptions = New-Object Windows.Forms.Panel
$psExecOptions.Dock = 'Fill'
$psExecEulaCheck = New-Object Windows.Forms.CheckBox
$psExecEulaCheck.Text = 'I accept the PsExec license terms'; $psExecEulaCheck.AutoSize = $true; $psExecEulaCheck.Location = New-Object Drawing.Point(3, 2)
$psExecLicenseLink = New-Object Windows.Forms.LinkLabel
$psExecLicenseLink.Text = 'Read license terms'; $psExecLicenseLink.AutoSize = $true; $psExecLicenseLink.Location = New-Object Drawing.Point(295, 5)
$psExecLicenseLink.Add_LinkClicked({
    try {
        $licenseInfo = New-Object Diagnostics.ProcessStartInfo
        $licenseInfo.FileName = 'https://learn.microsoft.com/en-us/sysinternals/license-terms'; $licenseInfo.UseShellExecute = $true
        [void][Diagnostics.Process]::Start($licenseInfo)
    } catch { [void][Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Could not open license terms', 'OK', 'Error') }
})
$psExecHint = New-Object Windows.Forms.Label
$psExecHint.Text = 'Uses the current elevated Windows account and ADMIN$ access. Leave the executable blank to search PATH.'
$psExecHint.Dock = 'Bottom'; $psExecHint.Height = 40
$psExecHint.ForeColor = [Drawing.Color]::FromArgb(60, 83, 100)
$psExecOptions.Controls.AddRange(@($psExecEulaCheck, $psExecLicenseLink, $psExecHint))
$body.Controls.Add($psExecOptions, 1, 5); $body.SetColumnSpan($psExecOptions, 2)
$clientField = Add-WskField -Label 'Client / site' -Row 6 -Text ''
$baselineField = Add-WskField -Label 'Baseline JSON' -Row 7 -Text ''
$baselineField.AccessibleDescription = 'Leave blank to use the bundled baseline.'
$exceptionField = Add-WskField -Label 'Exceptions JSON' -Row 8 -Text ''
$outputField = Add-WskField -Label 'Reports folder' -Row 9 -Text (Join-Path $script:kitRoot 'Reports')

$baselineButton = New-Object Windows.Forms.Button
$baselineButton.Text = 'Browse...'; $baselineButton.Dock = 'Fill'; $baselineButton.Margin = New-Object Windows.Forms.Padding(3, 5, 0, 5)
$baselineButton.Add_Click({
    $dialog = New-Object Windows.Forms.OpenFileDialog
    try { $dialog.Filter = 'JSON baseline (*.json)|*.json'; $dialog.InitialDirectory = Join-Path $script:kitRoot 'Baselines'; if ($dialog.ShowDialog($form) -eq 'OK') { $baselineField.Text = $dialog.FileName } } finally { $dialog.Dispose() }
})
$body.Controls.Add($baselineButton, 2, 7)
$exceptionButton = New-Object Windows.Forms.Button
$exceptionButton.Text = 'Browse...'; $exceptionButton.Dock = 'Fill'; $exceptionButton.Margin = New-Object Windows.Forms.Padding(3, 5, 0, 5)
$exceptionButton.Add_Click({
    $dialog = New-Object Windows.Forms.OpenFileDialog
    try { $dialog.Filter = 'JSON exceptions (*.json)|*.json'; $dialog.InitialDirectory = Join-Path $script:kitRoot 'Samples'; if ($dialog.ShowDialog($form) -eq 'OK') { $exceptionField.Text = $dialog.FileName } } finally { $dialog.Dispose() }
})
$body.Controls.Add($exceptionButton, 2, 8)
$outputButton = New-Object Windows.Forms.Button
$outputButton.Text = 'Browse...'; $outputButton.Dock = 'Fill'; $outputButton.Margin = New-Object Windows.Forms.Padding(3, 5, 0, 5)
$outputButton.Add_Click({
    $dialog = New-Object Windows.Forms.FolderBrowserDialog
    try { $dialog.Description = 'Choose the parent folder for assessment reports'; if (Test-Path -LiteralPath $outputField.Text -PathType Container) { $dialog.SelectedPath = $outputField.Text }; if ($dialog.ShowDialog($form) -eq 'OK') { $outputField.Text = $dialog.SelectedPath } } finally { $dialog.Dispose() }
})
$body.Controls.Add($outputButton, 2, 9)

$buttons = New-Object Windows.Forms.FlowLayoutPanel
$buttons.Dock = 'Fill'; $buttons.WrapContents = $true
$runButton = New-Object Windows.Forms.Button
$runButton.Text = 'Run assessment'; $runButton.Size = New-Object Drawing.Size(160, 36)
$runButton.BackColor = [Drawing.Color]::FromArgb(8, 127, 131); $runButton.ForeColor = [Drawing.Color]::White; $runButton.FlatStyle = 'Flat'
$sampleButton = New-Object Windows.Forms.Button
$sampleButton.Text = 'Load sample'; $sampleButton.Size = New-Object Drawing.Size(130, 36)
$openButton = New-Object Windows.Forms.Button
$openButton.Text = 'Open HTML report'; $openButton.Size = New-Object Drawing.Size(160, 36); $openButton.Enabled = $false
$aiReviewButton = New-Object Windows.Forms.Button
$aiReviewButton.Text = 'Review findings with AI'; $aiReviewButton.Size = New-Object Drawing.Size(190, 36); $aiReviewButton.Enabled = $false
$previewButton = New-Object Windows.Forms.Button
$previewButton.Text = 'Preview hardening'; $previewButton.Size = New-Object Drawing.Size(165, 36)
$applyButton = New-Object Windows.Forms.Button
$applyButton.Text = 'Apply selected changes'; $applyButton.Size = New-Object Drawing.Size(190, 36); $applyButton.Enabled = $false
$buttons.Controls.AddRange(@($runButton, $sampleButton, $openButton, $aiReviewButton, $previewButton, $applyButton)); $body.Controls.Add($buttons, 0, 10); $body.SetColumnSpan($buttons, 3)
$statusLabel = New-Object Windows.Forms.Label
$statusLabel.Text = 'Ready. Leave the baseline field blank to use the bundled settings.'; $statusLabel.Dock = 'Fill'; $statusLabel.TextAlign = 'MiddleLeft'; $statusLabel.ForeColor = [Drawing.Color]::FromArgb(16, 43, 70)
$body.Controls.Add($statusLabel, 0, 11); $body.SetColumnSpan($statusLabel, 3)
$planGrid = New-Object Windows.Forms.DataGridView
$planGrid.Dock = 'Fill'; $planGrid.Visible = $false; $planGrid.AllowUserToAddRows = $false; $planGrid.AllowUserToDeleteRows = $false
$planGrid.RowHeadersVisible = $false; $planGrid.AutoSizeColumnsMode = 'Fill'; $planGrid.SelectionMode = 'FullRowSelect'; $planGrid.MultiSelect = $false
$planGrid.BackgroundColor = [Drawing.Color]::White; $planGrid.AutoGenerateColumns = $false
$selectionColumn = New-Object Windows.Forms.DataGridViewCheckBoxColumn
$selectionColumn.Name = 'Selected'; $selectionColumn.HeaderText = 'Apply'; $selectionColumn.FillWeight = 35
[void]$planGrid.Columns.Add($selectionColumn)
foreach ($columnSpec in @(@('ControlId','Control',95),@('Title','Setting',160),@('Status','Status',75),@('Current','Current',100),@('Proposed','Proposed',100))) {
    $column = New-Object Windows.Forms.DataGridViewTextBoxColumn
    $column.Name = $columnSpec[0]; $column.HeaderText = $columnSpec[1]; $column.FillWeight = $columnSpec[2]; $column.ReadOnly = $true
    [void]$planGrid.Columns.Add($column)
}
$body.Controls.Add($planGrid, 0, 12); $body.SetColumnSpan($planGrid, 3)
$logBox = New-Object Windows.Forms.TextBox
$logBox.Multiline = $true; $logBox.ReadOnly = $true; $logBox.ScrollBars = 'Both'; $logBox.WordWrap = $false; $logBox.Dock = 'Fill'; $logBox.BackColor = [Drawing.Color]::White; $logBox.Font = New-Object Drawing.Font('Consolas', 9)
$logBox.Text = 'The command-line entry point supports Server Core and scripted execution.' + [Environment]::NewLine + 'Invoke-WintelSecurityAssessment.ps1 -Demo -OutputDirectory .\Reports' + [Environment]::NewLine + [Environment]::NewLine + 'This launcher respects the existing PowerShell execution policy. No modules are downloaded.'
$body.Controls.Add($logBox, 0, 13); $body.SetColumnSpan($logBox, 3)
$footnote = New-Object Windows.Forms.Label
$footnote.Text = 'Outputs: self-contained HTML, JSON and CSV. Reports may contain sensitive system configuration.' + [Environment]::NewLine + 'Coded by Nick Pylarinos'; $footnote.Dock = 'Fill'; $footnote.TextAlign = 'MiddleLeft'; $footnote.Font = New-Object Drawing.Font('Segoe UI', 9); $footnote.ForeColor = [Drawing.Color]::FromArgb(91, 110, 124)
$body.Controls.Add($footnote, 0, 14); $body.SetColumnSpan($footnote, 3)

$timer = New-Object Windows.Forms.Timer
$timer.Interval = 300
function Get-WskInputSnapshot {
    return ([ordered]@{ Target=$targetMode.SelectedIndex; Servers=$targetsField.Text; Transport=[string]$transportMode.SelectedItem; PsExecPath=$psExecField.Text; AcceptPsExecEula=$psExecEulaCheck.Checked; Client=$clientField.Text; Baseline=$baselineField.Text; Exceptions=$exceptionField.Text; Output=$outputField.Text; Credential=$credentialCheck.Checked; UseSSL=$sslCheck.Checked } | ConvertTo-Json -Compress)
}
function Get-WskSelectedControlIds {
    foreach ($row in $planGrid.Rows) {
        if ($row.Cells['Selected'].Value -eq $true -and $null -ne $row.Tag -and $row.Tag.Status -ceq 'Ready') { [string]$row.Tag.ControlId }
    }
}
function Update-WskApplyState {
    $applyButton.Enabled = ($null -eq $script:scanProcess -and $null -ne $script:hardeningPlan -and
        $script:planInputs -ceq (Get-WskInputSnapshot) -and @(Get-WskSelectedControlIds).Count -gt 0)
}
function Invalidate-WskHardeningPlan {
    $hadPlan = $null -ne $script:hardeningPlan
    $script:hardeningPlan = $null; $script:hardeningPlanPath = $null; $script:planInputs = $null; $script:planFileHash = $null
    $planGrid.Rows.Clear(); $planGrid.Visible = $false; $body.RowStyles[12].Height = 0
    $applyButton.Enabled = $false
    if ($hadPlan) {
        $script:lastHtmlPath = $null; $openButton.Enabled = $false
        $statusLabel.Text = 'Inputs changed. Preview hardening again before applying changes.'
    }
}
function Update-WskTargetState {
    $remote = $targetMode.SelectedIndex -eq 1
    $idle = $null -eq $script:scanProcess
    $psExec = $remote -and $transportMode.SelectedItem -eq 'PsExec'
    $targetsField.Enabled = $remote -and $idle
    $transportMode.Enabled = $remote -and $idle
    $credentialCheck.Enabled = $remote -and $idle -and -not $psExec
    $sslCheck.Enabled = $remote -and $idle -and -not $psExec
    foreach ($control in @($psExecField, $psExecLabel, $psExecButton, $psExecOptions)) { $control.Visible = $psExec; $control.Enabled = $psExec -and $idle }
    $body.RowStyles[4].Height = $(if ($psExec) { 38 } else { 0 })
    $body.RowStyles[5].Height = $(if ($psExec) { 70 } else { 0 })
    $body.AutoScrollMinSize = New-Object Drawing.Size(0, $(if ($psExec) { 894 } else { 786 }))
}
function Get-WskGuiTargets {
    $targets = @($targetsField.Text -split '[,;\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($targets.Count -eq 0) { throw 'Enter at least one remote server name.' }
    return $targets
}
function New-WskRequestFile {
    param([Parameter(Mandatory)][string[]]$Lines, [Parameter(Mandatory)][string]$Kind)
    $path = Join-Path ([IO.Path]::GetTempPath()) ('WintelSecurityKit-Gui-' + [guid]::NewGuid().ToString('N') + '-' + $Kind + '.txt')
    [IO.File]::WriteAllLines($path, $Lines, (New-Object Text.UTF8Encoding($false)))
    $script:requestFiles += $path
    return $path
}
function Remove-WskRequestFiles {
    foreach ($path in $script:requestFiles) {
        try { [IO.File]::Delete($path) } catch { $logBox.AppendText([Environment]::NewLine + "Could not remove request file: $path") }
    }
    $script:requestFiles = @()
}
function ConvertTo-WskPlanText {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return '(not available)' }
    if ($Value -is [string]) { return $Value }
    return (ConvertTo-Json -InputObject $Value -Depth 12 -Compress)
}
function Show-WskHardeningPlan {
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][string]$Path)
    if ($Plan.SchemaVersion -cne '1.0' -or $Plan.Actions -isnot [array] -or [string]::IsNullOrWhiteSpace($Plan.Context.ComputerName)) { throw 'The hardening plan is invalid.' }
    $planGuid = [guid]::Empty
    if (-not [guid]::TryParse([string]$Plan.PlanId, [ref]$planGuid) -or $planGuid -eq [guid]::Empty) { throw 'The hardening plan identity is invalid.' }
    $planGrid.Rows.Clear()
    foreach ($action in $Plan.Actions) {
        $index = $planGrid.Rows.Add($false, [string]$action.ControlId, [string]$action.Title, [string]$action.Status,
            (ConvertTo-WskPlanText $action.Current), (ConvertTo-WskPlanText $action.Proposed))
        $row = $planGrid.Rows[$index]; $row.Tag = $action
        $row.Cells['Selected'].ReadOnly = $action.Status -cne 'Ready'
        $row.Cells['Title'].ToolTipText = [string]$action.Reason + [Environment]::NewLine + [string]$action.Impact
        if ($action.Status -cne 'Ready') { $row.DefaultCellStyle.ForeColor = [Drawing.Color]::DimGray }
    }
    $script:hardeningPlan = $Plan; $script:hardeningPlanPath = $Path
    $script:planInputs = Get-WskInputSnapshot
    $script:planFileHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    $planGrid.Visible = $true; $body.RowStyles[12].Height = 180
    $ready = @($Plan.Actions | Where-Object { $_.Status -ceq 'Ready' }).Count
    $statusLabel.Text = "Preview complete for $($Plan.Context.ComputerName). $ready changes available; select individual changes to apply."
    $logBox.AppendText([Environment]::NewLine + 'No settings were changed. Review current values, proposed values and impacts before selecting changes.' + [Environment]::NewLine + "Plan: $Path")
    Update-WskApplyState
}
function Set-WskRunningState {
    param([bool]$Running)
    foreach ($control in @($runButton, $sampleButton, $previewButton, $clientField, $baselineField, $exceptionField, $outputField, $baselineButton, $exceptionButton, $outputButton, $targetMode, $planGrid)) { $control.Enabled = -not $Running }
    $openButton.Enabled = (-not $Running -and -not [string]::IsNullOrWhiteSpace($script:lastHtmlPath))
    $aiReviewButton.Enabled = (-not $Running -and $null -ne $script:aiAssessment)
    Update-WskTargetState
    Update-WskApplyState
}
function Show-WskAiReviewDialog {
    param([Parameter(Mandatory)]$Review)

    $dialog = New-Object Windows.Forms.Form
    $dialog.Text = 'Review findings with AI'
    $dialog.StartPosition = 'CenterParent'
    $dialog.Size = New-Object Drawing.Size(830, 650)
    $dialog.MinimumSize = New-Object Drawing.Size(620, 440)
    $dialog.Font = $form.Font
    $dialog.ShowInTaskbar = $false
    $layout = New-Object Windows.Forms.TableLayoutPanel
    $layout.Dock = 'Fill'; $layout.Padding = New-Object Windows.Forms.Padding(12)
    $layout.ColumnCount = 1; $layout.RowCount = 5
    foreach ($height in @(58, 54)) { [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute', $height))) }
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent', 100)))
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute', 34)))
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute', 44)))
    $dialog.Controls.Add($layout)

    $description = New-Object Windows.Forms.Label
    $description.Dock = 'Fill'
    $model = (ConvertFrom-Json -InputObject $Review.Body).model
    $description.Text = "OpenAI model $model. Review the $($Review.Count) findings below before sending." + [Environment]::NewLine +
        "$($Review.Omitted) additional findings omitted. Sending uses your OpenAI API project's quota."
    $layout.Controls.Add($description, 0, 0)
    $keyPanel = New-Object Windows.Forms.Panel
    $keyPanel.Dock = 'Fill'
    $keyLabel = New-Object Windows.Forms.Label
    $keyLabel.Text = 'OpenAI API key for this request'; $keyLabel.Dock = 'Top'; $keyLabel.Height = 21
    $keyField = New-Object Windows.Forms.TextBox
    $keyField.Dock = 'Top'; $keyField.UseSystemPasswordChar = $true; $keyField.MaxLength = 512
    $keyField.AccessibleName = 'OpenAI API key for this request'
    $keyPanel.Controls.Add($keyField)
    $keyPanel.Controls.Add($keyLabel)
    if (-not [string]::IsNullOrWhiteSpace($env:OPENAI_API_KEY)) {
        $keyLabel.Text = 'Using OPENAI_API_KEY from this process.'
        $keyField.Visible = $false
    }
    $layout.Controls.Add($keyPanel, 0, 1)

    $tabs = New-Object Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tabContent = [ordered]@{ 'Findings to send'=$Review.Findings; 'Exact request body'=$Review.Body; 'AI review'='' }
    $panels = @{}
    foreach ($name in $tabContent.Keys) {
        $page = New-Object Windows.Forms.TabPage($name)
        $box = New-Object Windows.Forms.TextBox
        $box.Multiline = $true; $box.ReadOnly = $true; $box.ScrollBars = 'Both'
        $box.WordWrap = $name -ne 'Exact request body'; $box.Dock = 'Fill'
        $box.Font = New-Object Drawing.Font('Consolas', 10)
        $box.Text = if ($name -eq 'Exact request body') { $Review.Body } else { $tabContent[$name] -replace '(?<!\r)\n', [Environment]::NewLine }
        $page.Controls.Add($box)
        $tabs.TabPages.Add($page)
        $panels[$name] = $box
    }
    $layout.Controls.Add($tabs, 0, 2)
    $status = New-Object Windows.Forms.Label
    $status.Dock = 'Fill'
    $status.Text = 'The review provides advice only. Server labels in the request are aliases.'
    $layout.Controls.Add($status, 0, 3)
    $actions = New-Object Windows.Forms.FlowLayoutPanel
    $actions.Dock = 'Fill'; $actions.FlowDirection = 'RightToLeft'; $actions.WrapContents = $false
    $close = New-Object Windows.Forms.Button
    $close.Text = 'Cancel'; $close.Size = New-Object Drawing.Size(95, 32); $close.DialogResult = 'Cancel'
    $send = New-Object Windows.Forms.Button
    $send.Text = 'Send to OpenAI'; $send.Size = New-Object Drawing.Size(150, 32)
    $actions.Controls.AddRange(@($close, $send))
    $dialog.CancelButton = $close
    $layout.Controls.Add($actions, 0, 4)

    $state = @{ Request=$null; Submitted=$false }
    $poll = New-Object Windows.Forms.Timer
    $poll.Interval = 200
    $send.Add_Click({
        if ($state.Submitted) { return }
        $key = if (-not [string]::IsNullOrWhiteSpace($env:OPENAI_API_KEY)) { $env:OPENAI_API_KEY } else { $keyField.Text }
        if ([string]::IsNullOrWhiteSpace($key)) { $status.Text = 'Enter an OpenAI API key to send the request.'; return }
        try {
            $state.Request = Start-WskAiReviewRequest -Body $Review.Body -ApiKey $key.Trim()
            $state.Submitted = $true
            $keyField.Clear()
            $keyField.Enabled = $false
            $send.Enabled = $false
            $close.Text = 'Close'
            $status.Text = 'Waiting for OpenAI. The request has been submitted.'
            $poll.Start()
        } catch { $status.Text = $_.Exception.Message }
        finally { $key = $null }
    })
    $poll.Add_Tick({
        if (-not $state.Request.Pending.IsCompleted) { return }
        $poll.Stop()
        try {
            $reviewText = Complete-WskAiReviewRequest -Request $state.Request
            $localReferences = foreach ($match in ([regex]::Matches($reviewText, '\bF[0-9]{3}\b') | Select-Object -ExpandProperty Value -Unique)) {
                if ($Review.References.ContainsKey($match)) { "$match  $($Review.References[$match])" }
            }
            $result = "AI triage for operator review" + [Environment]::NewLine + [Environment]::NewLine + $reviewText
            if (@($localReferences).Count -gt 0) {
                $result += [Environment]::NewLine + [Environment]::NewLine + 'Local report references' + [Environment]::NewLine + ($localReferences -join [Environment]::NewLine)
            }
            $status.Text = 'Review ready.'
        } catch {
            $result = $_.Exception.Message
            $status.Text = 'The review could not be completed.'
        } finally {
            Close-WskAiReviewRequest -Request $state.Request
            $state.Request = $null
        }
        $panels['AI review'].Text = $result -replace '(?<!\r)\n', [Environment]::NewLine
        $tabs.SelectedIndex = 2
    })
    try { [void]$dialog.ShowDialog($form) }
    finally {
        $poll.Stop()
        $poll.Dispose()
        Close-WskAiReviewRequest -Request $state.Request
        $keyField.Clear()
        $dialog.Dispose()
    }
}
function Start-WskAiReview {
    if ($null -ne $script:scanProcess -or $null -eq $script:aiAssessment) { return }
    try {
        Import-Module (Join-Path $script:kitRoot 'Modules\AiReview.psm1') -ErrorAction Stop
        $request = New-WskAiReviewRequest -Path $script:aiAssessment.Path -RunId $script:aiAssessment.RunId
        Show-WskAiReviewDialog -Review $request
    } catch {
        $statusLabel.Text = 'Unable to open the AI review.'
        $logBox.AppendText([Environment]::NewLine + $_.Exception.Message)
    }
}
function Show-WskBundledSample {
    if ($null -ne $script:scanProcess) { return }
    Invalidate-WskHardeningPlan
    $script:lastHtmlPath = $null
    $script:aiAssessment = $null
    try {
        $sampleDirectory = Join-Path $script:kitRoot 'Samples\Demo'
        $samplePath = Join-Path $sampleDirectory 'SecurityAssessment.html'
        if (-not [IO.File]::Exists($samplePath)) { throw "Missing bundled report: $samplePath" }
        $sample = Get-Content -LiteralPath (Join-Path $sampleDirectory 'SecurityAssessment.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($sample.Mode -ne 'Demo' -or $sample.Summary.Total -le 0) { throw 'The packaged sample JSON is invalid.' }
        $logBox.Text = "Bundled synthetic example for $($sample.Context.ComputerName)" + [Environment]::NewLine +
            "Baseline: $($sample.Baseline.Name) $($sample.Baseline.Version)" + [Environment]::NewLine +
            "Pass: $($sample.Summary.Pass)  Fail: $($sample.Summary.Fail)  Review: $($sample.Summary.Review)  Error: $($sample.Summary.Error)  Excepted: $($sample.Summary.Excepted)  Not applicable: $($sample.Summary.NotApplicable)" + [Environment]::NewLine +
            "Report: $samplePath"
        $script:lastHtmlPath = $samplePath
        $script:aiAssessment = @{ Path=(Join-Path $sampleDirectory 'SecurityAssessment.json'); RunId=$sample.RunId }
        $statusLabel.Text = 'Bundled synthetic sample loaded. Select Open HTML report.'
    } catch {
        $statusLabel.Text = 'Unable to load the bundled sample.'
        $logBox.Text = $_.Exception.Message + [Environment]::NewLine + 'Extract the complete kit, including the Samples\Demo folder.'
    }
    Set-WskRunningState $false
}
function Start-WskConsoleProcess {
    param([Diagnostics.ProcessStartInfo]$StartInfo)
    return [Diagnostics.Process]::Start($StartInfo)
}

function Start-WskAssessment {
    Start-WskGuiOperation -Operation Assess
}
function Start-WskHardeningPreview {
    Start-WskGuiOperation -Operation Preview
}
function Confirm-WskHardeningApply {
    param($Plan, [string[]]$ControlIds)
    $details = foreach ($action in $Plan.Actions | Where-Object { $_.ControlId -cin $ControlIds }) {
        "$($action.ControlId): $($action.Title)" + [Environment]::NewLine +
        '  Proposed: ' + (ConvertTo-WskPlanText $action.Proposed) + [Environment]::NewLine +
        "  Impact: $($action.Impact) | Restart required: $($action.RestartRequired)"
    }
    $message = "Apply $($ControlIds.Count) selected changes to $($Plan.Context.ComputerName)?" + [Environment]::NewLine +
        'This writes server configuration. Some changes can affect compatibility or require a restart.' + [Environment]::NewLine + [Environment]::NewLine +
        ($details -join ([Environment]::NewLine + [Environment]::NewLine))
    return ([Windows.Forms.MessageBox]::Show($form, $message, 'Confirm selected hardening changes', 'YesNo', 'Warning', 'Button2') -eq 'Yes')
}
function Start-WskHardeningApply {
    if ($null -ne $script:scanProcess) { return }
    try {
        [void]$planGrid.EndEdit()
        $selected = @(Get-WskSelectedControlIds)
        if ($null -eq $script:hardeningPlan -or $script:planInputs -cne (Get-WskInputSnapshot)) { throw 'Preview hardening again with the current inputs before applying changes.' }
        if ($selected.Count -eq 0) { throw 'Select at least one Ready change from the preview.' }
        if (-not (Test-Path -LiteralPath $script:hardeningPlanPath -PathType Leaf)) { throw 'The preview plan is missing. Preview hardening again.' }
        if ((Get-FileHash -LiteralPath $script:hardeningPlanPath -Algorithm SHA256 -ErrorAction Stop).Hash -cne $script:planFileHash) {
            Invalidate-WskHardeningPlan
            throw 'The plan file changed after preview. Preview hardening again before applying changes.'
        }
        if (-not (Confirm-WskHardeningApply -Plan $script:hardeningPlan -ControlIds $selected)) { return }
        Start-WskGuiOperation -Operation Apply -ControlIds $selected
    } catch {
        $statusLabel.Text = 'Unable to apply changes.'
        $logBox.AppendText([Environment]::NewLine + $_.Exception.Message)
    }
}
function Start-WskGuiOperation {
    param([ValidateSet('Assess','Preview','Apply')][string]$Operation, [string[]]$ControlIds = @())
    if ($null -ne $script:scanProcess) { return }
    $script:lastHtmlPath = $null
    $script:aiAssessment = $null
    $openButton.Enabled = $false
    $aiReviewButton.Enabled = $false
    try {
        if ([string]::IsNullOrWhiteSpace($outputField.Text)) { throw 'Choose a reports folder.' }
        $script:isRemoteOperation = $targetMode.SelectedIndex -eq 1
        $targets = @()
        if ($script:isRemoteOperation) {
            $targets = @(Get-WskGuiTargets)
            if ($Operation -ne 'Assess' -and $targets.Count -ne 1) { throw 'Hardening preview and apply require exactly one remote server.' }
            if ($transportMode.SelectedItem -eq 'PsExec' -and -not $psExecEulaCheck.Checked) { throw 'Review the PsExec license terms and select the acceptance checkbox before connecting.' }
        }
        $entryName = 'Invoke-WintelSecurityAssessment.ps1'
        if ($script:isRemoteOperation) { $entryName = 'Invoke-WintelSecurityRemote.ps1' }
        elseif ($Operation -ne 'Assess') { $entryName = 'Invoke-WintelSecurityHardening.ps1' }
        $entryPoint = Join-Path $script:kitRoot $entryName
        if (-not (Test-Path -LiteralPath $entryPoint -PathType Leaf)) { throw "Command-line entry point not found: $entryPoint" }
        $inputFields = @($baselineField, $exceptionField)
        if ($script:isRemoteOperation -and $transportMode.SelectedItem -eq 'PsExec') { $inputFields += $psExecField }
        foreach ($field in $inputFields) {
            if (-not [string]::IsNullOrWhiteSpace($field.Text) -and -not (Test-Path -LiteralPath $field.Text -PathType Leaf)) { throw "File not found: $($field.Text)" }
        }
        if ($Operation -eq 'Apply' -and ($null -eq $script:hardeningPlan -or $ControlIds.Count -eq 0 -or $script:planInputs -cne (Get-WskInputSnapshot))) { throw 'A current preview and selected changes are required.' }
        if ($Operation -ne 'Apply') { Invalidate-WskHardeningPlan }
        $script:activeOutput = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($outputField.Text)
        $script:runId = [guid]::NewGuid()
        $script:operation = $Operation
        $options = [ordered]@{ OutputDirectory = $script:activeOutput }
        $switches = @()
        if (-not [string]::IsNullOrWhiteSpace($baselineField.Text)) { $options.BaselinePath = (Resolve-Path -LiteralPath $baselineField.Text).ProviderPath }
        if (-not [string]::IsNullOrWhiteSpace($exceptionField.Text)) { $options.ExceptionsPath = (Resolve-Path -LiteralPath $exceptionField.Text).ProviderPath }
        if (-not [string]::IsNullOrWhiteSpace($clientField.Text)) { $options.ClientName = $clientField.Text }
        if ($script:isRemoteOperation) {
            $options.ComputerListPath = New-WskRequestFile -Lines $targets -Kind 'targets'
            $options.Operation = $Operation
            $options.Transport = [string]$transportMode.SelectedItem
            if ($transportMode.SelectedItem -eq 'PsExec') {
                if (-not [string]::IsNullOrWhiteSpace($psExecField.Text)) { $options.PsExecPath = (Resolve-Path -LiteralPath $psExecField.Text).ProviderPath }
                $switches += '-AcceptPsExecEula'
            } else {
                if ($credentialCheck.Checked) { $switches += '-PromptForCredential' }
                if ($sslCheck.Checked) { $switches += '-UseSSL' }
            }
        }
        if ($Operation -eq 'Apply') {
            $options.PlanPath = $script:hardeningPlanPath
            $options.ControlListPath = New-WskRequestFile -Lines $ControlIds -Kind 'controls'
            $script:expectedPlanId = [string]$script:hardeningPlan.PlanId
            if (-not $script:isRemoteOperation) { $switches += '-Apply' }
            $switches += '-Approved'
        }
        $arguments = @('-NoLogo', '-NoProfile', '-File', $entryPoint, '-RunId', $script:runId.ToString('D'))
        $script:retryCommand = "& '" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($entryPoint) + "'"
        foreach ($option in $options.GetEnumerator()) {
            $arguments += @(('-' + $option.Key), [string]$option.Value)
            $literal = [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent([string]$option.Value)
            $script:retryCommand += " -$($option.Key) '$literal'"
        }
        $arguments += $switches
        foreach ($switch in $switches) { $script:retryCommand += " $switch" }
        $info = New-Object Diagnostics.ProcessStartInfo
        $info.FileName = Join-Path $PSHOME 'powershell.exe'
        $info.Arguments = (@($arguments | ForEach-Object { ConvertTo-WskProcessArgument $_ }) -join ' ')
        # The operator needs the native host and its unredirected streams to
        # respond to Windows PowerShell's execution-policy and publisher prompts.
        $info.WorkingDirectory = $script:kitRoot
        $info.UseShellExecute = $true
        $info.WindowStyle = [Diagnostics.ProcessWindowStyle]::Normal
        $script:startedAt = [DateTime]::UtcNow
        $script:scanProcess = Start-WskConsoleProcess -StartInfo $info
        if ($Operation -eq 'Apply') { $script:hardeningPlan = $null; $script:hardeningPlanPath = $null; $script:planInputs = $null; $script:planFileHash = $null }
        $logBox.Text = "$Operation runs in the Windows PowerShell console. Review and answer any prompts there." + [Environment]::NewLine + 'Reports folder: ' + $script:activeOutput
        if ($script:isRemoteOperation) {
            $logBox.AppendText([Environment]::NewLine + 'Remote servers: ' + ($targets -join ', ') + [Environment]::NewLine + 'Connection: ' + [string]$transportMode.SelectedItem)
            if ($transportMode.SelectedItem -eq 'PsExec') { $logBox.AppendText([Environment]::NewLine + 'PsExec uses the current elevated Windows account; no password is passed on its command line.') }
        }
        Set-WskRunningState $true
        $timer.Start()
    } catch {
        if ($null -ne $script:scanProcess) { $script:scanProcess.Dispose(); $script:scanProcess = $null }
        $statusLabel.Text = "Unable to start $Operation."
        $logBox.AppendText([Environment]::NewLine + $_.Exception.Message)
        Remove-WskRequestFiles
        Set-WskRunningState $false
    }
}
function Write-WskStartupDiagnostics {
    $logBox.AppendText([Environment]::NewLine + 'For the original Windows error, run the following in an open 64-bit Windows PowerShell 5.1 console:' + [Environment]::NewLine + $script:retryCommand)
    $logBox.AppendText([Environment]::NewLine + 'Startup guide: ' + (Join-Path $script:kitRoot 'Docs\STARTUP.md'))
    try {
        $logBox.AppendText([Environment]::NewLine + 'Execution policy in this launcher: ' + (Get-ExecutionPolicy))
        foreach ($entry in Get-ExecutionPolicy -List) {
            $logBox.AppendText([Environment]::NewLine + "  $($entry.Scope): $($entry.ExecutionPolicy)")
        }
        foreach ($relative in @('Invoke-WintelSecurityAssessment.ps1', 'Modules\Assessment.psm1', 'Modules\Reporting.psm1', 'Modules\Collectors.psm1')) {
            $path = Join-Path $script:kitRoot $relative
            if (-not [IO.File]::Exists($path)) { continue }
            $signature = Get-AuthenticodeSignature -LiteralPath $path
            $zone = Get-Item -LiteralPath $path -Stream Zone.Identifier -ErrorAction SilentlyContinue
            $zoneId = 'none'
            if ($null -ne $zone) {
                $zoneId = 'unavailable'
                foreach ($line in (Get-Content -LiteralPath $path -Stream Zone.Identifier -ErrorAction SilentlyContinue)) {
                    if ($line -match '^\s*ZoneId\s*=\s*(\d+)\s*$') { $zoneId = $Matches[1]; break }
                }
            }
            $logBox.AppendText([Environment]::NewLine + "  $relative | Signature: $($signature.Status) | ZoneId: $zoneId")
        }
    } catch { $logBox.AppendText([Environment]::NewLine + 'Policy diagnostics unavailable: ' + $_.Exception.Message) }
}

function Complete-WskAssessment {
    param([int]$ExitCode)
    if ($script:operation -ne 'Assess' -or $script:isRemoteOperation) { Complete-WskGuiOperation -ExitCode $ExitCode; return }
    $script:lastHtmlPath = $null
    $script:aiAssessment = $null
    $statusLabel.Text = "Assessment could not complete (exit $ExitCode). See the console and startup details below."
    try {
        if ($ExitCode -notin @(0, 1, 3)) { throw "The PowerShell console exited with code $ExitCode." }
        $id = $script:runId.ToString('N')
        $candidates = @(Get-ChildItem -LiteralPath $script:activeOutput -Directory -ErrorAction SilentlyContinue | Where-Object {
            $_.Name.EndsWith('-' + $id.Substring(0, 8), [StringComparison]::OrdinalIgnoreCase) -or $_.Name.EndsWith('-' + $id, [StringComparison]::OrdinalIgnoreCase)
        })
        $matchesForRun = @(
            foreach ($candidate in $candidates) {
                $json = Join-Path $candidate.FullName 'SecurityAssessment.json'
                if (-not [IO.File]::Exists($json)) { continue }
                try { $candidateReport = Get-Content -LiteralPath $json -Raw -Encoding UTF8 | ConvertFrom-Json } catch { continue }
                if ($candidateReport.RunId -ceq $id) { [pscustomobject]@{ Directory = $candidate.FullName; Report = $candidateReport } }
            }
        )
        if ($matchesForRun.Count -ne 1) { throw "No unique completed report was found for run $id." }
        $runDirectory = $matchesForRun[0].Directory
        $report = $matchesForRun[0].Report
        $reportStarted = [DateTimeOffset]::Parse($report.StartedAtUtc, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
        if ($reportStarted -lt $script:startedAt) { throw 'The report predates this assessment.' }
        foreach ($extension in @('html', 'json', 'csv')) {
            $file = Get-Item -LiteralPath (Join-Path $runDirectory ('SecurityAssessment.' + $extension)) -ErrorAction Stop
            if ($file.PSIsContainer -or $file.Length -eq 0) { throw "The $extension report is incomplete." }
        }
        $statusLabel.Text = switch ($ExitCode) {
            0 { 'Assessment complete. No failed or incomplete checks.' }
            1 { 'Assessment complete. Failed controls require attention.' }
            3 { 'Assessment complete. Review outstanding evidence or approved exceptions.' }
        }
        $logBox.AppendText([Environment]::NewLine + "Pass: $($report.Summary.Pass)  Fail: $($report.Summary.Fail)  Review: $($report.Summary.Review)  Error: $($report.Summary.Error)" + [Environment]::NewLine + "Reports: $runDirectory")
        $script:lastHtmlPath = Join-Path $runDirectory 'SecurityAssessment.html'
        $script:aiAssessment = @{ Path=(Join-Path $runDirectory 'SecurityAssessment.json'); RunId=$id }
    } catch {
        $logBox.AppendText([Environment]::NewLine + $_.Exception.Message)
        Write-WskStartupDiagnostics
    } finally {
        Set-WskRunningState $false
    }
}
function Complete-WskGuiOperation {
    param([int]$ExitCode)
    $script:lastHtmlPath = $null
    $script:aiAssessment = $null
    $statusLabel.Text = "$($script:operation) could not complete (exit $ExitCode). See the console and startup details below."
    try {
        if ($ExitCode -notin @(0, 1, 2, 3)) { throw "The PowerShell console exited with code $ExitCode." }
        $stem = switch ($script:operation) { 'Preview' { 'HardeningPlan' }; 'Apply' { 'HardeningResult' }; default { 'BatchAssessment' } }
        $id = $script:runId.ToString('N')
        $candidates = @(Get-ChildItem -LiteralPath $script:activeOutput -Directory -ErrorAction SilentlyContinue | Where-Object {
            $_.Name.EndsWith('-' + $id.Substring(0, 8), [StringComparison]::OrdinalIgnoreCase) -or $_.Name.EndsWith('-' + $id, [StringComparison]::OrdinalIgnoreCase)
        })
        $matchesForRun = @(
            foreach ($candidate in $candidates) {
                $json = Join-Path $candidate.FullName ($stem + '.json')
                try {
                    $candidateReport = Get-Content -LiteralPath $json -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json
                    if ($candidateReport.RunId -ceq $id) { [pscustomobject]@{ Directory=$candidate.FullName; Report=$candidateReport; JsonPath=$json } }
                } catch { continue }
            }
        )
        if ($matchesForRun.Count -ne 1) { throw "No unique completed $stem report was found for run $id." }
        $match = $matchesForRun[0]; $report = $match.Report
        $timestamp = if ($script:operation -eq 'Preview') { $report.CreatedAtUtc } else { $report.StartedAtUtc }
        $reportStarted = [DateTimeOffset]::Parse($timestamp, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
        if ($reportStarted -lt $script:startedAt) { throw 'The report predates this operation.' }
        foreach ($extension in @('html', 'json')) {
            $file = Get-Item -LiteralPath (Join-Path $match.Directory ($stem + '.' + $extension)) -ErrorAction Stop
            if ($file.PSIsContainer -or $file.Length -eq 0) { throw "The $extension report is incomplete." }
        }
        if ($script:operation -eq 'Preview') {
            Show-WskHardeningPlan -Plan $report -Path $match.JsonPath
        } elseif ($script:operation -eq 'Apply') {
            if ($report.PlanId -cne $script:expectedPlanId) { throw 'The apply result does not match the reviewed plan.' }
            $statusLabel.Text = if ($ExitCode -eq 0) { 'Selected changes applied. Review the result and run a new assessment.' } else { 'Hardening finished with unresolved changes. Review the result before retrying.' }
            $logBox.AppendText([Environment]::NewLine + 'Run Preview hardening again before any further changes.')
        } else {
            $completed = @($report.Targets | Where-Object { $_.Status -ceq 'Completed' }).Count
            $failed = @($report.Targets | Where-Object { $_.Status -ceq 'Failed' }).Count
            $statusLabel.Text = "Remote assessment complete. $completed server(s) completed; $failed failed. Open the HTML report for individual results."
            foreach ($target in $report.Targets) { $logBox.AppendText([Environment]::NewLine + "$($target.ComputerName): $($target.Status) $($target.Error)") }
            if ($completed -gt 0) { $script:aiAssessment = @{ Path=$match.JsonPath; RunId=$id } }
        }
        $script:lastHtmlPath = Join-Path $match.Directory ($stem + '.html')
        $logBox.AppendText([Environment]::NewLine + 'Report: ' + $script:lastHtmlPath)
    } catch {
        $logBox.AppendText([Environment]::NewLine + $_.Exception.Message)
        Write-WskStartupDiagnostics
    } finally { Set-WskRunningState $false }
}
$timer.Add_Tick({
    try {
        if ($null -eq $script:scanProcess) { $timer.Stop(); return }
        $elapsed = [int]([DateTime]::UtcNow - $script:startedAt).TotalSeconds
        $statusLabel.Text = "$($script:operation) running... $elapsed seconds. See the PowerShell console for progress."
        if (-not $script:scanProcess.HasExited) { return }
        $timer.Stop()
        $exitCode = $script:scanProcess.ExitCode
        $script:scanProcess.Dispose(); $script:scanProcess = $null
        Complete-WskAssessment -ExitCode $exitCode
    } catch {
        $timer.Stop()
        $statusLabel.Text = 'Unable to finish displaying the assessment result.'
        $logBox.AppendText([Environment]::NewLine + $_.Exception.Message)
        if ($null -ne $script:scanProcess -and $script:scanProcess.HasExited) { $script:scanProcess.Dispose(); $script:scanProcess = $null }
        Set-WskRunningState ($null -ne $script:scanProcess)
    }
})
$runButton.Add_Click({ Start-WskAssessment })
$sampleButton.Add_Click({ Show-WskBundledSample })
$aiReviewButton.Add_Click({ Start-WskAiReview })
$previewButton.Add_Click({ Start-WskHardeningPreview })
$applyButton.Add_Click({ Start-WskHardeningApply })
foreach ($field in @($targetsField, $psExecField, $clientField, $baselineField, $exceptionField, $outputField)) { $field.Add_TextChanged({ Invalidate-WskHardeningPlan }) }
$targetMode.Add_SelectedIndexChanged({ Invalidate-WskHardeningPlan; Update-WskTargetState })
$transportMode.Add_SelectedIndexChanged({ Invalidate-WskHardeningPlan; Update-WskTargetState })
$psExecEulaCheck.Add_CheckedChanged({ Invalidate-WskHardeningPlan })
$credentialCheck.Add_CheckedChanged({ Invalidate-WskHardeningPlan })
$sslCheck.Add_CheckedChanged({ Invalidate-WskHardeningPlan })
$planGrid.Add_CurrentCellDirtyStateChanged({ if ($planGrid.IsCurrentCellDirty) { [void]$planGrid.CommitEdit([Windows.Forms.DataGridViewDataErrorContexts]::Commit) } })
$planGrid.Add_CellValueChanged({ Update-WskApplyState })
$planGrid.Add_SelectionChanged({
    if ($planGrid.SelectedRows.Count -gt 0 -and $null -ne $planGrid.SelectedRows[0].Tag) {
        $action = $planGrid.SelectedRows[0].Tag
        $logBox.Text = "$($action.ControlId): $($action.Title)" + [Environment]::NewLine +
            'Current: ' + (ConvertTo-WskPlanText $action.Current) + [Environment]::NewLine +
            'Proposed: ' + (ConvertTo-WskPlanText $action.Proposed) + [Environment]::NewLine +
            "Status: $($action.Status) | Restart required: $($action.RestartRequired)" + [Environment]::NewLine +
            "Reason: $($action.Reason)" + [Environment]::NewLine + "Impact: $($action.Impact)"
    }
})
Update-WskTargetState
$openButton.Add_Click({
    try {
        if (-not [string]::IsNullOrWhiteSpace($script:lastHtmlPath) -and (Test-Path -LiteralPath $script:lastHtmlPath -PathType Leaf)) {
            $openInfo = New-Object Diagnostics.ProcessStartInfo
            $openInfo.FileName = $script:lastHtmlPath; $openInfo.UseShellExecute = $true
            [void][Diagnostics.Process]::Start($openInfo)
        }
    } catch { [void][Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Could not open report', 'OK', 'Error') }
})
$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($null -ne $script:scanProcess -and -not $script:scanProcess.HasExited) {
        if ($script:operation -eq 'Apply') {
            $eventArgs.Cancel = $true
            [void][Windows.Forms.MessageBox]::Show($form, 'Hardening is applying changes. Wait for the result before closing this window.', 'Hardening in progress', 'OK', 'Information')
            return
        }
        $answer = [Windows.Forms.MessageBox]::Show($form, 'Stop the current read-only operation and close? Partial output may remain.', 'Operation running', 'YesNo', 'Question')
        if ($answer -ne 'Yes') { $eventArgs.Cancel = $true; return }
        try { $script:scanProcess.Kill() } catch { $eventArgs.Cancel = $true; return }
    }
    $timer.Stop()
})
# Dot-sourcing constructs the form for an embedding caller, which owns its lifetime.
if ($MyInvocation.InvocationName -eq '.') { return }
try { [void]$form.ShowDialog() }
finally {
    $timer.Dispose()
    if ($null -ne $script:scanProcess) { $script:scanProcess.Dispose() }
    Remove-WskRequestFiles
    $form.Dispose()
}
