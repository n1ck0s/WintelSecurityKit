# Preview and apply hardening

Version 0.3.0 adds explicitly mapped configuration changes. Assessment remains read-only. Hardening is a separate Preview → select controls → Apply workflow for one local or remote Windows Server at a time. It requires an elevated 64-bit Windows PowerShell 5.1 session on the target.

The foundation profile includes 28 optional actions for the kit's original settings policy. **It is not a CIS benchmark.** For CIS recommendations, import your authorised XCCDF with reviewed audit and hardening mappings for the exact edition, release and role. Unmapped or unsupported recommendations remain manual. The kit never executes XCCDF fix scripts or infers a change from recommendation prose.

## Use the GUI

1. Choose this server or enter exactly one remote server for hardening. For remote access, choose WinRM (optional credentials and HTTPS) or PsExec (current Windows account, approved executable and explicit license acceptance). See [remote setup](REMOTE-ASSESSMENT.md).
2. Select the reviewed baseline, client/site, exceptions and output folder.
3. Choose **Preview hardening**. Review each proposed value, current state, impact and restart indication. No settings are changed by the preview.
4. Select the eligible controls you intend to change, then choose **Apply selected** and confirm the target and selection.
5. Review the result and backup location. Verify workload connectivity and effective policy. Schedule any restart through your normal process.

Changing inputs invalidates the GUI preview. Apply also rechecks the actual machine UUID, baseline fingerprint, plan age and current settings. Changed settings require a new preview. Plans expire after 24 hours. A preview is a review artifact, not an executable script or transferable approval for another server.

## Use the CLI

```powershell
# Preview local changes. The output prints the path to HardeningPlan.json.
.\Invoke-WintelSecurityHardening.ps1 -ClientName 'Customer A' -OutputDirectory 'D:\SecurityReports'

# Apply only the selected IDs from that plan after reviewing it.
$plan = Read-Host 'Full path to the reviewed HardeningPlan.json'
.\Invoke-WintelSecurityHardening.ps1 -Apply -Approved -PlanPath $plan `
    -ControlId 'WSK-001','WSK-008' -ClientName 'Customer A' -OutputDirectory 'D:\SecurityReports'

# Preview and apply on one remote server; pass the same baseline and client.
.\Invoke-WintelSecurityRemote.ps1 -ComputerName 'SERVER01' -Operation Preview `
    -PromptForCredential -ClientName 'Customer A' -OutputDirectory 'D:\SecurityReports'
.\Invoke-WintelSecurityRemote.ps1 -ComputerName 'SERVER01' -Operation Apply `
    -PromptForCredential -PlanPath $plan -ControlId 'WSK-001','WSK-008' -Approved `
    -ClientName 'Customer A' -OutputDirectory 'D:\SecurityReports'
```

For custom or imported CIS profiles, supply the same `-BaselinePath` at preview and apply. `-ControlListPath` accepts a file of selected control IDs for scripted use. `-Approved` is an explicit apply acknowledgement; omitting it must not change settings. Assessments and previews do not imply approval to apply.

To use PsExec for those remote commands, replace `-PromptForCredential` with `-Transport PsExec -PsExecPath 'C:\AdminTools\PsExec64.exe' -AcceptPsExecEula` after reviewing its license. The same preview, explicit control selection, approval and backup requirements apply. PsExec does not accept alternate credentials from this kit.

## Supported changes

| Kind | Scope |
| --- | --- |
| Registry | HKLM 64-bit view, explicit DWORD or string value; key/value existence and native type are backed up |
| Firewall | Domain/Private/Public profile enabled state and default inbound action; changes target local PersistentStore and are checked against effective policy |
| SMB server | SMB1 server setting and required signing |
| SMB client | Required signing and insecure guest logons |
| Local account policy | Minimum password length, complexity, history, lockout threshold/duration/reset interval and reversible encryption; no domain-controller account-policy writes |

Already-compliant checks are not rewritten to a weaker threshold. Unsupported facts, absent providers, invalid action types, unavailable identity and unsupported role/release combinations do not become eligible changes. Local lockout settings must form a consistent combination. A domain GPO can override local settings; verification failure remains visible.

Firewall or authentication changes can disrupt application and management connections. A lost remote connection after Apply begins leaves an uncertain outcome: inspect the target's backup/result files and assess it again before retrying. The tool does not automatically restart the server or roll back a partial apply. Backups preserve the prior native values and account-policy export for an operator-reviewed recovery; they are not a tested one-click restore facility.

Backups are written before any changes. Local backup paths are recorded in the result. Remote backups remain under `%ProgramData%\WintelSecurityKit\Backups` on the target and are copied to the controller when the connection allows it. Keep these records with the change ticket and protect their access and retention as security-configuration evidence.

## Author a hardening mapping

An automated baseline control can carry optional `Hardening` metadata:

```json
"Hardening": {
  "Kind": "Firewall",
  "Value": true,
  "RestartRequired": false,
  "Impact": "Enabling this profile can block traffic without suitable allow rules."
}
```

The action target comes from the control's existing `Fact`; `Value` must satisfy its typed `Operator` and `Expected` comparison. `Kind` must match an implemented fact family. Registry actions also require `"ValueKind": "DWord"` or `"ValueKind": "String"`. No command, script block or arbitrary executable is accepted in this metadata.

Put the same optional object on a CIS mapping rule before import. The importer validates it, copies it to the selected automated control and includes the mapping fingerprint in baseline identity. See [the synthetic hardening mapping](../Samples/CisImport/hardening-mapping.example.json); it contains no CIS recommendation. Changes to the authorised source or mapping require a new import and preview.

Foundation profile version 1.1.0 adds explicit actions without changing its assessment thresholds. Exceptions tied to foundation 1.0.0 need review and reapproval for 1.1.0.

## Validation boundary

Offline tests use synthetic evidence and mocked setters; they must never change host security settings. Pilot the complete preview/apply/verification workflow on representative non-production Server 2019/2022/2025 machines before production use. Validate every imported CIS mapping against the authorised benchmark's complete audit and remediation instructions.

Implementation references: [Windows secedit configure](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-configure), [Windows secedit export](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/secedit-export), [Set-NetFirewallProfile](https://learn.microsoft.com/en-us/powershell/module/netsecurity/set-netfirewallprofile?view=windowsserver2022-ps).
