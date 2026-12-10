# Sign a release for trusted execution

Wintel Security Kit uses PowerShell scripts and modules. Authenticode-sign every shipped `.ps1` and `.psm1` file, including the GUI launcher and its imported modules. Signing only the ZIP or the GUI script does not sign the code loaded underneath it.

Under RemoteSigned, downloaded scripts can run when their signatures and publisher are trusted. Signing does not remove the download mark: it gives Windows a way to verify the code while that mark remains. Restricted policy still blocks scripts; application-control policy can also require a separate publisher allowance. See [PowerShell signing](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_signing?view=powershell-5.1) and [execution policies](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-5.1).

## Certificate and endpoint trust

For managed servers, obtain a code-signing certificate from your organisation's certificate authority, or use a public code-signing provider. The certificate must have the code-signing purpose and a private key accessible to the release signer. A self-signed test certificate does not automatically establish trust on other computers.

Deploy the approved public trust chain and publisher to the management computer and every target server through your normal certificate-management process:

- Issuing root CA in Trusted Root Certification Authorities, and intermediates in Intermediate Certification Authorities where required.
- The signing publisher's public certificate in Trusted Publishers, so an unattended remote session does not need a publisher prompt.

Keep the private key on the signing machine or protected signing service. Do not copy a PFX/private key into the kit, Git repository, or target servers. Trust only the approved publisher; do not weaken execution policy to make an unsigned package run.

## Sign the final release files

Use a clean release staging folder, such as an extracted copy of the tested ZIP. Run the following in that folder using Windows PowerShell 5.1. Obtain the certificate thumbprint and Authenticode-compatible timestamp URL from your CA or signing service.

```powershell
$ErrorActionPreference = 'Stop'
$kitPath = (Get-Location).Path
$thumbprint = Read-Host 'Code-signing certificate thumbprint'
$timestampUrl = Read-Host 'CA-provided Authenticode timestamp URL'
$cert = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $thumbprint)
if (-not $cert.HasPrivateKey) { throw 'The signing private key is unavailable.' }

# Enumerate only shipped code directories, excluding Reports and Tests\Output.
$files = @(
    Get-ChildItem -LiteralPath $kitPath -File
    foreach ($directory in @('Modules','Tools','Tests')) {
        Get-ChildItem -LiteralPath (Join-Path $kitPath $directory) -File
    }
) | Where-Object { $_.Extension -in @('.ps1','.psm1') }

foreach ($file in $files) {
    $signature = Set-AuthenticodeSignature -LiteralPath $file.FullName `
        -Certificate $cert -HashAlgorithm SHA256 -TimestampServer $timestampUrl
    if ($signature.Status -ne 'Valid' -or $null -eq $signature.TimeStamperCertificate) {
        throw "Signing or timestamp verification failed: $($file.FullName) ($($signature.Status))"
    }
}

$files | Get-AuthenticodeSignature |
    Select-Object Path, Status, @{Name='Publisher';Expression={$_.SignerCertificate.Subject}}

# Rebuild after signing so the manifest and ZIP contain the signed bytes.
.\Build-Kit.ps1
```

`Set-AuthenticodeSignature` supports SHA256 signing and timestamping. Timestamping helps signatures remain valid after the signing certificate expires. The exact timestamp endpoint must come from your provider; a generic URL is not interchangeable with an Authenticode timestamp service. [Microsoft command reference](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature?view=powershell-5.1)

The release sequence is **finish edits → test → sign → verify → build ZIP**. Do not edit or transform signed files afterward. Re-sign each changed script for every release, then rebuild the manifest and ZIP. Use the resulting staging folder's `Dist` ZIP rather than the earlier unsigned archive.

The `.cmd` convenience launcher and JSON baselines are not PowerShell Authenticode script files. The launcher's PowerShell entry point and every module it loads are signed. Baselines remain reviewed data inputs protected by the package hashes and hardening plan's baseline fingerprint.

## Verify on a target

Extract the signed ZIP on an approved pilot server and inspect the signatures:

```powershell
Get-ExecutionPolicy -List
Get-AuthenticodeSignature -LiteralPath '.\Start-WintelSecurityGui.ps1'
Get-ChildItem -LiteralPath '.\Modules' -Filter '*.psm1' -File |
    Get-AuthenticodeSignature | Select-Object Path,Status
```

Expect Valid signatures and an approved publisher before running a scan. If a publisher prompt remains, verify Trusted Publishers and the CA chain under the account/machine used to run the kit. If signatures are Valid but execution is still blocked, investigate Group Policy, WDAC/AppLocker and constrained-language rules through the target's administrator. The distributed development package is unsigned until an authorised release signer performs this process.
