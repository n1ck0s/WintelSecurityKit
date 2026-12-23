# Scan one or multiple servers

Run the kit from a Windows management computer using 64-bit Windows PowerShell 5.1. Remote targets remain Windows Server 2019, 2022 or 2025. Choose an existing WinRM connection or Microsoft Sysinternals PsExec. The tool does not enable remote services, change TrustedHosts, change firewall rules for connectivity, or bypass script execution policy.

## GUI

Choose remote targets, enter one or several server names, select **WinRM** or **PsExec**, and choose **Run assessment**. Enter one name per line or separate names with commas. Use the CLI's `-ComputerListPath` option to read directly from a server-list file.

For WinRM, the optional credential prompt asks once in the child process; credentials are not saved in reports or command-line arguments. The HTTPS option requires a correctly configured HTTPS WinRM listener. The chosen account must have permission to use the target's PowerShell endpoint and read its configuration.

For PsExec, browse to your approved Microsoft-signed `PsExec64.exe` or `PsExec.exe` (or leave the field blank to search PATH), review the linked license, and explicitly check its acceptance box. PsExec uses the current Windows account; the WinRM credential and HTTPS controls are disabled. Changing the connection method, executable or license choice invalidates a reviewed hardening plan.

The combined HTML report links to each completed server report and lists connection or collection failures separately. A failed server does not discard results from other targets. Assessment reads configuration; transport activity also stages kit files, writes reports and, with PsExec, creates a temporary remote execution service.

## CLI

```powershell
# Local assessment remains the default.
.\Invoke-WintelSecurityAssessment.ps1 -ClientName 'Customer A'

# One remote server, current Windows account.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerName 'SERVER01' -ClientName 'Customer A'

# Multiple remote servers, optional credential prompt.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerName 'SERVER01','SERVER02' `
    -PromptForCredential -ClientName 'Customer A' -OutputDirectory 'D:\SecurityReports'

# Or read one host per line from a local text file.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerListPath '.\servers.txt' `
    -BaselinePath '.\Baselines\windows-server-foundation.v1.json' `
    -ClientName 'Customer A' -UseSSL

# PsExec: one target or an explicit list, using the current Windows account.
# Review Microsoft's PsExec license before supplying AcceptPsExecEula.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerName 'SERVER01','SERVER02' `
    -Transport PsExec -PsExecPath 'C:\AdminTools\PsExec64.exe' -AcceptPsExecEula `
    -ClientName 'Customer A' -OutputDirectory 'D:\SecurityReports'

# PsExec with a server-list file; executable is resolved from PATH.
.\Invoke-WintelSecurityAssessment.ps1 -ComputerListPath '.\servers.txt' `
    -Transport PsExec -AcceptPsExecEula -ClientName 'Customer A'
```

The dedicated `Invoke-WintelSecurityRemote.ps1` entry point accepts the same scan options with `-Operation Assess`. It also provides single-server hardening preview/apply; see [HARDENING.md](HARDENING.md). Hardening requires exactly one remote target per reviewed plan.

Use explicit server names, FQDNs or supported IPv4 addresses; wildcard discovery is not performed. Prefer domain server names for integrated authentication. For WinRM, workgroup and IP-based authentication can require separately configured trust or HTTPS; follow your organisation's WinRM setup rather than weakening it in the kit. See [Microsoft's remote requirements](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements?view=powershell-5.1).

## PsExec prerequisites and behavior

- Obtain PsExec from [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec). It is a separate licensed dependency and is not bundled or downloaded automatically. The kit checks its Microsoft Authenticode signature and product identity before use.
- Run the kit under an approved Windows administrator account with access to the target's administrative shares and permission to create/start its temporary service. Use an elevated controller shell. Administrative SMB connectivity (normally TCP 445) and remote service-control access must already be allowed by your environment. PsExec does not require WinRM.
- Endpoint protection and application-control policy must permit PsExec and the kit. The kit does not change those policies. In environments requiring signed scripts, sign the static `Tools\Invoke-WskPsExecWorker.ps1` and all modules as described in [SIGNING.md](SIGNING.md); target publisher trust is also required.
- `-PromptForCredential`, `-Credential` and `-UseSSL` are WinRM-only. The kit never supplies PsExec `-u` or `-p` arguments and never starts the worker as SYSTEM. It requests the current account's elevated target token with `-h`. To use a different identity, start the kit under that approved Windows account.
- License acceptance is separate from hardening approval. `-AcceptPsExecEula` permits PsExec's license acceptance flag; it does not approve any configuration change. Preview, selected controls and `-Approved` remain required for Apply.

PsExec staging uses `\\SERVER\ADMIN$\Temp\WintelSecurityKit-PsExec-<GUID>`, with access restricted to Administrators and SYSTEM before inputs are copied. The target resolves its own Windows directory; it is not assumed to be on C:. The static worker runs the same assessment/hardening engine and returns a full run-ID-bound JSON result. Reports and backups return through administrative SMB shares. Returning durable backups can also require the administrative drive share for the target's ProgramData volume.

With WinRM, staging is in the remote session's temporary directory and reports return through that same PSSession. Both methods stage only the required kit files and selected baseline/exception/plan inputs. Completed operations clean their owned staging directories; durable hardening backups are never treated as temporary staging.

## Timeouts and recovery

Targets are processed sequentially. WinRM has a 15-second connection-open timeout and a separate five-minute worker limit. PsExec uses a 15-second connection timeout and a five-minute local process wait; SMB file operations additionally depend on Windows network timeouts. These limits are not a guarantee that the target process has stopped.

A connection loss or timeout can leave staging for administrator review. With PsExec, a worker that may still be running keeps its staging, including after an assessment timeout. An uncertain Apply is explicitly reported as **UNKNOWN**, with no automatic retry, restart or rollback. Inspect the target and its `%ProgramData%\WintelSecurityKit\Backups` records before retrying. If Apply completed but copying its artifacts failed, the error distinguishes that outcome and retains the target files. Do not remove staging or a PsExec service until you have confirmed that the remote operation has ended.

Reports contain host identities and security evidence; use an access-controlled output location. Optional WinRM credentials live only in the running PowerShell process and are never written to target lists, plans or JSON reports. PsExec uses Windows authentication from the current account. Live PsExec validation on your network remains a pilot requirement; the automated suites use mocks and never run PsExec against a server.
