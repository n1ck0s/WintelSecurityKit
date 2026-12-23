# Wintel Security Kit 0.5.0

A portable PowerShell application for Windows Server assessment and explicitly approved hardening. Scan this server, one remote server or a server list; then preview and apply supported changes to one reviewed server at a time. It provides a Windows Forms interface, command line and self-contained HTML/JSON/CSV reports. Remote operations use existing WinRM or an optional Microsoft PsExec executable supplied by the operator. Local and WinRM operations need no additional software.

**See what a scan produces:** [Sample findings and output guide](Samples/Demo/README.md) · [Console transcript](Samples/Demo/CONSOLE.txt) · [CSV](Samples/Demo/SecurityAssessment.csv) · [JSON](Samples/Demo/SecurityAssessment.json). To try the interactive report, extract [the portable kit](Dist/WintelSecurityKit-0.5.0.zip) and open `Samples\Demo\SecurityAssessment.html` in your browser.

| Synthetic Server 2022 member server | Pass | Fail | Review | Error | Excepted | Not applicable |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Windows Server Foundation · 40 controls | 20 | 6 | 11 | 2 | 0 | 1 |

[![Preview of the synthetic Windows Server assessment report](Samples/Demo/Report-preview.png)](Samples/Demo/README.md)

The bundled foundation profile includes **32 automated checks and 8 manual evidence prompts**. It is an original, documented settings profile, not a complete CIS benchmark, Microsoft baseline, STIG assessment or Essential Eight maturity assessment. See [sources and policy choices](Docs/SOURCES.md) and the included [synthetic sample report](Samples/Demo/SecurityAssessment.html).

For a comparison with published Microsoft values, select `Baselines\microsoft-windows-server-subset.v1.json` in the GUI's **Baseline JSON** field or pass its path to the CLI. This profile checks selected settings from Microsoft's Azure compute security baseline. The [mapping notes](Docs/MICROSOFT-SUBSET.md) identify the source and scope of each setting.

## Review findings with AI

After an assessment or **Load sample**, select **Review findings with AI**. The dialog shows the findings and exact request body. Enter an [OpenAI API key](https://developers.openai.com/api/docs/quickstart), or start the GUI with `OPENAI_API_KEY` already set, then choose **Send to OpenAI**. The key authenticates the HTTPS request and stays out of the request body, reports and logs. A pasted key is held for that request only. The standard [GPT-6.2 Sol model](https://developers.openai.com/api/docs/models/gpt-6.2-sol) runs the review against your API project's quota.

The request includes temporary server labels, server roles and releases, finding statuses and severities, and recognised control metadata and scalar values. Hostnames, customer names, machine IDs, run IDs, free-text evidence and benchmark text stay local. Unknown settings get a reference and status only. A review caps the number of submitted findings at 150 and shows the omitted count. For a partly completed remote batch, it uses the completed reports. The app requests `store: false`. Your project's [OpenAI data controls](https://developers.openai.com/api/docs/guides/your-data) still govern API processing and retention.

The model receives no tools and returns advisory text. Actual assessment results and the hardening plan are separate. The review cannot start a scan or apply changes. Try the bundled synthetic sample before authorising any live report data to leave the machine.

## Changes in 0.4.0

- Choose WinRM or PsExec for a single server or server-list scan, and for single-server hardening preview/apply.
- PsExec uses the current Windows account, Microsoft-signed executable validation and explicit license acceptance. Passwords are never passed to PsExec. Supply the executable yourself; it is not downloaded or bundled.
- PsExec stages files over administrative SMB shares and executes the same assessment/hardening engine on the target. A timeout or lost apply result is reported as an uncertain outcome, with staging and durable backups retained for review.
- The GUI keeps the selected connection method with its reviewed plan and invalidates that plan when connection settings change. See [remote setup and examples](Docs/REMOTE-ASSESSMENT.md).

## Changes in 0.3.0

- Scan one or many servers over WinRM, with optional credentials and HTTPS, individual reports and a combined result index. [Remote scanning guide](Docs/REMOTE-ASSESSMENT.md)
- Preview and apply selected registry, firewall, SMB and local-account policy changes. Explicit mappings, machine/baseline binding, pre-change backups, drift checks and post-change verification keep the workflow reviewable. [Hardening guide](Docs/HARDENING.md)
- Import optional hardening actions alongside CIS audit mappings. Recommendations without a supported action remain manual.
- Foundation profile 1.1.0 adds 28 optional hardening actions for the kit's original policy. Its assessment thresholds are unchanged; exceptions tied to foundation 1.0.0 require review and reapproval.

The bundled foundation policy is not CIS. CIS hardening requires your authorised benchmark and reviewed mappings. Hardening is single-server per approval; batch scans remain read-only. Live-server and authorised CIS-export validation remain outstanding.

## Reliability fixes included from 0.2.2

- Demo role arguments accept any letter case and retain the correct control applicability. For example, `-DemoRole memberserver` now produces the same results as `-DemoRole MemberServer`.
- CIS import role arguments accept any letter case while generated baselines and mapping validation retain canonical role names.
- HTML and CSV reports preserve empty and single-item evidence arrays as `[]` and `["value"]`, matching the typed JSON evidence.

These fixes have regression coverage in the offline PowerShell 5.1 suites. Live-server and authorised CIS-export validation remain outstanding.

## Start here

For **CIS Level 1 and Level 2**, import your authorised Windows Server XCCDF file once per release and role. Choose either generated JSON in the GUI's **Baseline JSON** field or use it with `-BaselinePath`. A selected recommendation appears as **Review** until you supply a reviewed automation mapping. [CIS import walkthrough](Docs/CIS-IMPORT.md)

1. Extract the complete kit folder to a local directory on the target server.
2. Review the source and baseline through your normal software approval process. The development package is not Authenticode-signed; use your organisation's trusted signing and script execution policy. [Sign a release to avoid repeated unblocking](Docs/SIGNING.md)
3. Open **64-bit Windows PowerShell 5.1**, as administrator for fuller evidence collection, and change to the extracted folder.
4. Run `Start-WintelSecurityGui.ps1` or `Launch-GUI.cmd`. Choose **Load sample**, then **Open HTML report** for the bundled synthetic example. Choose local or remote targets and **Run assessment** for a live scan. Use **Preview hardening** to review supported changes, then select controls and explicitly confirm Apply.

```powershell
.\Start-WintelSecurityGui.ps1

# Synthetic preview; no host evidence collected. Also works on a workstation.
.\Invoke-WintelSecurityAssessment.ps1 -Demo -ClientName 'Example client'

# Assess the server on which this command is running.
.\Invoke-WintelSecurityAssessment.ps1 -ClientName 'Client / site' -OutputDirectory 'D:\SecurityReports'

# Scan one or several remote servers; prompt for credentials only when requested.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerName 'SERVER01','SERVER02' -PromptForCredential -ClientName 'Client / site'

# PsExec scan after reviewing its license; use the current Windows account.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerName 'SERVER01','SERVER02' -Transport PsExec `
    -PsExecPath 'C:\AdminTools\PsExec64.exe' -AcceptPsExecEula -ClientName 'Client / site'

# Preview local hardening; no settings are changed by this command.
.\Invoke-WintelSecurityHardening.ps1 -ClientName 'Client / site'

# Compare local evidence against the included Microsoft baseline subset.
.\Invoke-WintelSecurityAssessment.ps1 -BaselinePath '.\Baselines\microsoft-windows-server-subset.v1.json'

# Use a reviewed customer profile and approved exceptions.
.\Invoke-WintelSecurityAssessment.ps1 -ClientName 'Customer A' -BaselinePath '.\Baselines\customer.json' -ExceptionsPath '.\client-exceptions.json'
```

**Run assessment** opens a visible Windows PowerShell console. Review any Windows security prompts there. On completion, use **Open HTML report** in the GUI. If the console closes before you can read the error, run `.\Invoke-WintelSecurityAssessment.ps1` directly in an open Windows PowerShell window. [Startup troubleshooting](Docs/STARTUP.md)

The launcher does not elevate itself or bypass execution policy. If Windows blocks scripts, arrange approved signing/execution policy with your endpoint administrators. Group Policy, application control, constrained language mode and downloaded-file restrictions can also prevent execution. Do not weaken server controls to run this kit.

## Supported environment

| Component | Scope |
| --- | --- |
| Servers | Windows Server 2019 / 2022 / 2025, builds 17763 / 20348 / 26100 |
| Roles | Member server, standalone server, domain controller |
| Runtime | 64-bit Windows PowerShell 5.1; PowerShell 7 is not a supported live collector host |
| Interface | Windows Forms on Desktop Experience; CLI on Server Core |
| Dependencies | Built-in .NET and Windows tools; no runtime downloads; remote WinRM or optional operator-supplied Microsoft PsExec |
| Access | Elevated local session recommended; restricted access becomes Review/Error |
| Scope | Local assessment; one/many remote assessments; one-server hardening per reviewed plan |

Optional components such as Defender and BitLocker may be absent. Missing providers/settings are not inferred to be secure. Approved alternative protection needs separate evidence and customer interpretation.

## Assessment coverage

- Firewall profile/default inbound configuration, SMB signing, insecure guest access and SMB1 server configuration.
- Defender-specific health and intelligence age; OS-volume BitLocker protection and full encryption.
- Local-account password and lockout policy on member and standalone servers.
- Explicit UAC, legacy authentication, WDigest, PowerShell logging, inactivity, installer, audit-precedence and LLMNR settings.
- Manual prompts for MFA, protected backups and recovery, patch/vulnerability management, application control, effective domain policy, alternate endpoint security, DC LDAP security and remote-access exposure.
- Expiring exceptions bound to the customer, machine UUID, host and baseline, with reason, accountable owner and ticket.

Domain controllers exclude local-account policy checks. Effective domain and fine-grained password policies remain manual; a local export cannot prove every user's resultant policy.

## Results and scoring

| Status | Meaning |
| --- | --- |
| Pass | Collected evidence meets this specific setting |
| Fail | Collected evidence does not meet the setting |
| Review | Manual decision, missing value, provider or evidence |
| Error | Collection, evidence-type or evaluation failure |
| NotApplicable | Outside the declared server release or role |
| Excepted | A confirmed failure has a matching, unexpired approved exception |

**Tested pass rate** = underlying passes / (underlying passes + underlying failures). Exceptions never improve it. **Automated coverage** = automated checks with Pass/Fail evidence / applicable automated checks. Manual reviews are excluded from automated coverage and remain visible. No evaluated checks means a null pass rate, not 100%.

This is a simple control count, not a risk score or official compliance percentage. A registry policy proves stored configuration, not runtime enforcement, completed restart, network reachability or application compatibility. A successful subset cannot establish overall security.

Each scan creates a unique folder with `SecurityAssessment.html`, `.json` and `.csv`. HTML supports offline search, status filters and expandable evidence. CSV text is protected against common spreadsheet formula injection. JSON retains typed evidence for integrations. Timestamps are UTC.

## Exceptions and manual evidence

Copy `Samples\exceptions.example.json` and replace all placeholders. Exception schema **1.1** requires `ClientName` and `MachineId` alongside the computer name, baseline ID, baseline version and control ID. Run an assessment without exceptions first, then copy `ClientName`, `Context.MachineId` and `Context.ComputerName` from its JSON report. Supply the same `-ClientName` on future runs (or the GUI client field); customer names match exactly, including case and spaces. Use a unique, consistent customer identifier here.

`MachineId` is the normalized SMBIOS UUID read from `Win32_ComputerSystemProduct`. An unavailable, malformed, all-zero or all-F UUID leaves ordinary assessments running but prevents exceptions from applying. Check `Context.MachineIdReason` in the JSON if it is empty. Ensure VM clones have unique UUIDs; changing hardware identity or rebuilding a VM requires exception review. These identifiers scope supplied approvals; they do not authenticate the approver or ticket.

**Upgrading from 0.2.0:** schema 1.0 exception ledgers are read but their entries are ignored with warnings. Reapprove each entry for its customer and machine, add the two identity fields, and change the document's `SchemaVersion` to `1.1`. Do not bulk-copy an exception across customers based only on a shared hostname.

Wildcards in computer names are rejected. `ExpiresOn` is valid through that UTC date. Expired or mismatched entries are ignored with a warning. Only confirmed failures can be excepted; unknown evidence remains unresolved.

Manual checks remain Review. Record their assessment and evidence in your service-management or GRC system; this release does not write manual decisions back into a report.

## CLI exit codes

| Code | Meaning |
| --- | --- |
| 0 | No failed, incomplete or excepted controls; at least one evaluated check |
| 1 | Report generated with unexcepted failures; may also have Review/Error |
| 2 | Run could not complete: invalid input, unsupported OS or output failure |
| 3 | Report generated with Review/Error/Excepted, or no evaluated checks, and no unexcepted failures |

Read the JSON summary for full detail. The foundation profile intentionally includes manual checks, so runs normally return 1 or 3. A nonzero code is not necessarily a crash.

## Data handling

Assessment reads configuration only. Hardening is a separate explicitly approved action that can change the mapped registry, firewall, SMB and local-account policy settings. It records backups and results and never automatically restarts the server. Remote operations stage the required files and return reports through a WinRM session or administrative SMB shares with PsExec. PsExec also creates its temporary execution service on the target. No credentials are saved in target files or reports. See [hardening](Docs/HARDENING.md) and [remote scanning](Docs/REMOTE-ASSESSMENT.md) for the workflow and recovery limits.

Assessment `secedit /export /mergedpolicy` creates a temporary local-account policy export and log, then removes its owned directory. Reports, hardening backups, remote staging, test artifacts and package artifacts are deliberate file writes. Interrupted operations may leave owned temporary directories; treat them as configuration evidence and use normal housekeeping. Keep hardening backups until the change has been validated and retention requirements are met.

Reports contain host identity and security configuration. Use an access-controlled customer location and your normal retention process. The kit does not collect credentials or BitLocker recovery keys. Remediation text requires normal change review and compatibility testing.

## Formal baselines and extension

[BASELINE-FORMAT.md](Docs/BASELINE-FORMAT.md) documents custom profiles and collectors. Custom JSON contains data, not executable expressions. Unknown fact names remain Review; unsupported checks need a reviewed collector enhancement or manual control.

For formal CIS work, obtain the exact licensed benchmark/version for each role and release, confirm permitted managed-service use and create a complete reviewed mapping. No CIS benchmark text, commercial licence or assessor certification is included. Microsoft SCT/OSConfig and Essential Eight references are linked in the source notes.

## Verification and packaging

```powershell
.\Tests\Test-Kit.ps1
.\Tests\Test-Collectors.ps1
.\Tests\Test-Gui.ps1
.\Tests\Test-XccdfImport.ps1
.\Tests\Test-Hardening.ps1
.\Tests\Test-Remote.ps1
.\Tests\Test-PsExec.ps1
.\Tests\Test-AiReview.ps1
.\Build-Kit.ps1
```

Tests use synthetic evidence and mocks, not a live host assessment or live hardening. Coverage includes schema rejection, typed evaluation, role applicability, exceptions, missing evidence, collectors, report escaping, GUI/process behavior, hardening approval/backup/verification and remote orchestration failure handling.

Build-Kit creates `Dist\WintelSecurityKit-0.5.0.zip`, its SHA-256 sidecar and `SHA256SUMS.txt`. It excludes customer XCCDF files, imported baselines, live reports, backups, the external PsExec executable and test output.

**Validation boundary:** PowerShell 5.1 synthetic and mocked tests have run on a Windows workstation. Live pilot validation remains necessary on representative Server 2019/2022/2025 member servers and domain controllers, including Server Core. Follow [PILOT-ACCEPTANCE.md](Docs/PILOT-ACCEPTANCE.md).
