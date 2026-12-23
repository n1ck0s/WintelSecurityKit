#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path $PSScriptRoot -Parent
$module = Import-Module (Join-Path $root 'Modules\AiReview.psm1') -Force -PassThru
$work = Join-Path $PSScriptRoot ('Output\ai-review-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $work

function Assert-Review([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Assert-Rejected([scriptblock]$Call, [string]$Pattern) {
    try { & $Call | Out-Null } catch {
        if ($_.Exception.Message -match $Pattern) { return }
        throw
    }
    throw "Expected a rejection matching $Pattern"
}
function Write-TestJson([string]$Path, $Document) {
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Document -Depth 25), [Text.UTF8Encoding]::new($false))
}

$sample = Get-Content -LiteralPath (Join-Path $root 'Samples\Demo\SecurityAssessment.json') -Raw | ConvertFrom-Json
$sample.ClientName = 'CUSTOMER-PRIVATE-MARKER'
$sample.Context.ComputerName = 'HOSTNAME-PRIVATE-MARKER'
$sample.Context | Add-Member -NotePropertyName MachineId -NotePropertyValue 'UUID-PRIVATE-MARKER' -Force
$sample.Results = @($sample.Results | Where-Object Status -eq Fail)
$known = $sample.Results[0]
$known.Evidence = 'EVIDENCE-PRIVATE-MARKER'
$known.Title = 'TITLE-PRIVATE-MARKER'
$known.Remediation = 'REMEDIATION-PRIVATE-MARKER'
$unknown = [pscustomobject]@{
    Id='CUSTOM-CONTROL-PRIVATE-MARKER'; Fact='FACT-PRIVATE-MARKER'; Status='Review'; Severity='Medium'
    Title='TITLE-PRIVATE-MARKER'; Actual='OBSERVED-PRIVATE-MARKER'; Expected='EXPECTED-PRIVATE-MARKER'
}
$sample.Results += $unknown
$individual = Join-Path $work 'SecurityAssessment.json'
Write-TestJson $individual $sample
$request = New-WskAiReviewRequest -Path $individual -RunId $sample.RunId
$api = ConvertFrom-Json $request.Body
$findings = ConvertFrom-Json $api.input[1].content
Assert-Review ($api.model -eq 'gpt-6.2-sol' -and $api.store -eq $false -and -not $api.PSObject.Properties['tools'] -and $api.input[1].content -ceq $request.Findings) 'The preview must be the real, tool-free request payload.'
Assert-Review ($request.Body -notmatch 'PRIVATE-MARKER' -and -not $request.Body.Contains($sample.RunId)) 'Private assessment fields escaped the allowlist.'
Assert-Review ($findings.findings[0].synthetic -and $findings.findings[0].server -ceq 'Server 1' -and $findings.findings[0].control_id -ceq $known.Id -and $findings.findings[0].observed -is [bool]) 'Known assessment values lost their identity or type.'
Assert-Review ($null -eq $findings.findings[-1].setting -and $null -eq $findings.findings[-1].observed -and $request.References['F001'] -like 'HOSTNAME-PRIVATE-MARKER*') 'Unknown evidence or the local reference map was mishandled.'
Assert-Rejected { New-WskAiReviewRequest -Path $individual -RunId ([guid]::NewGuid().ToString('N')) } 'match this run'

$child = Join-Path $work '001-SYNTHETIC'
$null = New-Item -ItemType Directory -Path $child
$batchPath = Join-Path $work 'BatchAssessment.json'
$batch = [pscustomobject]@{RunId=$sample.RunId;Targets=@(
    [pscustomobject]@{Status='Completed';ReportPath='001-SYNTHETIC/SecurityAssessment.html'}
    [pscustomobject]@{Status='Failed';ReportPath='';Error='CONNECTION-PRIVATE-MARKER'}
)}
$sample.Results = @(1..151 | ForEach-Object { $known })
Write-TestJson (Join-Path $child 'SecurityAssessment.json') $sample
Write-TestJson $batchPath $batch
$request = New-WskAiReviewRequest -Path $batchPath -RunId $sample.RunId
Assert-Review ($request.Count -eq 150 -and $request.Omitted -eq 1 -and $request.Body -notmatch 'PRIVATE-MARKER|001-SYNTHETIC') 'Batch scope, privacy or truncation is incorrect.'
$batch.Targets[0].ReportPath = '../SecurityAssessment.html'
Write-TestJson $batchPath $batch
Assert-Rejected { New-WskAiReviewRequest -Path $batchPath -RunId $sample.RunId } 'invalid report path'

& $module {
    $returnedText = 'F001 [example](https://example.invalid) <script>fake</script>'
    $response = @{status='completed';output=@(@{type='reasoning'},@{type='message';role='assistant';content=@(@{type='output_text';text=$returnedText})})}
    if ((ConvertFrom-WskAiReviewResponse ($response | ConvertTo-Json -Depth 8)) -cne $returnedText) { throw 'The response must remain plain text.' }
    $response.output[1].type = 'function_call'
    $blocked = $false
    try { ConvertFrom-WskAiReviewResponse ($response | ConvertTo-Json -Depth 8) } catch { $blocked = $_.Exception.Message -match 'unexpected response' }
    if (-not $blocked) { throw 'A tool response was not rejected.' }
    $response.output[1].type = 'message'
    $response.output[1].content[0].type = 'refusal'
    $blocked = $false
    try { ConvertFrom-WskAiReviewResponse ($response | ConvertTo-Json -Depth 8) } catch { $blocked = $_.Exception.Message -match 'declined' }
    if (-not $blocked) { throw 'A refusal was not identified.' }
}
Write-Host 'PASS: review data allowlist, request preview, report identity, batch scope, response validation and read-only output. No API requests were made.'
