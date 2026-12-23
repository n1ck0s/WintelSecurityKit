# Scan one or multiple servers

Run the kit from a Windows management computer using 64-bit Windows PowerShell 5.1. Remote targets remain Windows Server 2019, 2022 or 2025. WinRM must already be configured and reachable, and the chosen account must have permission to use the target's PowerShell session endpoint and read the configuration. The tool does not enable WinRM, change TrustedHosts, change firewall rules for connectivity, or bypass execution policy.

## GUI

Choose remote targets, enter one or several server names, and choose **Run assessment**. Use one name per line. The optional credential prompt asks once in the child process; credentials are not saved in reports or command-line arguments. The HTTPS option requires a correctly configured HTTPS WinRM listener.

The combined HTML report links to each completed server report and lists connection or collection failures separately. A failed server does not discard results from other targets. Assessment is read-only apart from staging kit files and writing reports.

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
```

The dedicated `Invoke-WintelSecurityRemote.ps1` entry point accepts the same scan options with `-Operation Assess`. It also provides single-server hardening preview/apply; see [HARDENING.md](HARDENING.md). Hardening requires exactly one remote target per reviewed plan.

Use explicit server names, FQDNs or supported IP addresses; wildcard discovery is not performed. Prefer domain server names for integrated authentication. Workgroup and IP-based authentication can require separately configured trust or HTTPS; follow your organisation's WinRM setup rather than weakening it in the kit. See [Microsoft's remote requirements](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_remote_requirements?view=powershell-5.1).

Each target receives a temporary, uniquely named staging directory containing only the required modules and selected baseline/exception inputs. Reports return through the same PSSession, avoiding a network-share credential hop. Completed sessions and their owned staging directories are cleaned up. A connection loss can leave staging files for administrator housekeeping; do not delete hardening backups as temporary scan data.

Targets are processed sequentially, with a 15-second connection-open timeout and a separate five-minute limit for each remote worker. A hardening timeout can leave partial changes and must be reviewed before retrying. This release focuses on reliable per-server results rather than parallel orchestration. Reports contain host identities and security evidence; use an access-controlled output location. Optional credentials live only in the running PowerShell process and are never written to target lists, plans or JSON reports.
