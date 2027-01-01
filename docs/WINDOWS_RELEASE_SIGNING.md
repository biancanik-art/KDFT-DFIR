# KDFT Windows Release Builds, Code Signing & False-Positive Handling

This document explains how KDFT's Windows executables are built for release, how they are
identified to Windows, how to sign them with Authenticode, and what to do when Microsoft
Defender or SmartScreen still flags a build. The workflow is automated by
[scripts/build-windows-release.ps1](../scripts/build-windows-release.ps1).

---

## 1. Why Windows Flags Unsigned Forensic Tools

Microsoft Defender and SmartScreen score an unknown program by what they can verify about
it. A freshly built Rust executable starts with none of that:

| Signal | Missing in a plain `cargo build` | How KDFT addresses it |
| :--- | :--- | :--- |
| **Identity** | No `VERSIONINFO` resource: no product name, description, publisher, or file version in the file's properties | Every KDFT executable embeds a complete `VERSIONINFO` block at build time (section 2) |
| **Toolchain fingerprints** | MinGW (`*-pc-windows-gnu`) builds carry the MinGW C runtime start-up objects, which some engine heuristics treat as suspicious | Release builds target `x86_64-pc-windows-msvc` explicitly (section 3) |
| **Publisher trust** | The file is not signed, so no certificate chain, no reputation, and no way to attribute the program to a publisher | Optional Authenticode signing with `signtool` or Azure Trusted Signing (sections 4 and 5) |
| **Prevalence** | A brand-new hash has never been seen by Microsoft's cloud protection | Submit the build to Microsoft if it is still detected (section 6) |

None of these steps changes what the program does. They only change how Windows reasons about
it.

---

## 2. Embedded Version Metadata (`VERSIONINFO`)

Each Windows executable embeds a `VERSIONINFO` resource through the build-time helper
`crates/kdft-version-info`, which wraps the [`winresource`](https://crates.io/crates/winresource)
crate from the executable's `build.rs`. The values are:

| Field | `kdft.exe` | `kdft-ui.exe` | `kdft-desktop.exe` |
| :--- | :--- | :--- | :--- |
| `ProductName` | `KDFT-DFIR` | `KDFT-DFIR` | `KDFT-DFIR` |
| `FileDescription` | `KDFT-DFIR Read-Only Forensic CLI` | `KDFT-DFIR Web Workbench` | `KDFT-DFIR Desktop Forensic Workbench` |
| `CompanyName` | `KDFT-DFIR contributors` | same | same |
| `LegalCopyright` | taken from the repository `NOTICE` file | same | same |
| `InternalName` / `OriginalFilename` | `kdft` / `kdft.exe` | `kdft-ui` / `kdft-ui.exe` | `kdft-desktop` / `kdft-desktop.exe` |
| `FileVersion` / `ProductVersion` | workspace version from `Cargo.toml` (for example `1.0.4`) | same | same |

The product name and copyright line come from `NOTICE`, and the version from the package
being built, so they cannot drift apart. An organisation that signs and distributes its own
builds can publish under its own name by setting one environment variable before building:

```powershell
$env:KDFT_PUBLISHER_NAME = "Example Incident Response Ltd"
cargo build --release --locked --target x86_64-pc-windows-msvc -p kdft-cli
```

The resource is compiled with `rc.exe` from the Windows SDK on MSVC targets and with
`windres.exe` on MinGW targets. On non-Windows hosts the step is a no-op, so Linux and macOS
builds are unaffected.

Verify the metadata of any build:

```powershell
(Get-Item .\kdft.exe).VersionInfo | Format-List ProductName, FileDescription, CompanyName, LegalCopyright, FileVersion, OriginalFilename
```

---

## 3. Release Build Script

`scripts/build-windows-release.ps1` produces a clean, locked, target-specific release build and
optionally signs it. It runs under Windows PowerShell 5.1 and PowerShell 7.

### 3.1 What it does

1. Validates the repository, the requested packages, the native toolchain for the target, and
   (if requested) the signing configuration. It **fails closed before building anything** when
   something is missing.
2. Builds with `cargo build --release --locked --target <Target>`, so the result is
   reproducible from `Cargo.lock`.
3. Copies the binaries into a **new** directory `dist\windows-release\kdft-<version>-<arch>-<timestamp>[-dirty]\`.
   Earlier outputs are never deleted or overwritten, and a dirty working tree is called out in
   the directory name.
4. Signs each binary when `-SignMode` is given, then verifies the signature with
   `Get-AuthenticodeSignature`. A status other than `Valid` fails the run unless
   `-AllowUntrustedSignature` is given (useful with a test certificate).
5. Computes SHA-256 checksums **after** signing and writes `<binary>.sha256`, a
   `SHA256SUMS.txt` manifest, and a `build-info.json` provenance record (git commit, dirty
   state, toolchain, signing mode, signer certificate, hashes).

### 3.2 Usage

```powershell
# Check prerequisites and the signing configuration without building anything.
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -DryRun -SignMode signtool

# Clean MSVC release build of kdft.exe (unsigned).
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -Clean

# Build and sign with a certificate in the certificate store (settings via environment variables).
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -SignMode signtool -Zip

# Build and sign the CLI and the web workbench with Azure Trusted Signing.
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -SignMode azure-trusted-signing -Packages kdft-cli,kdft-ui -Zip
```

| Parameter | Purpose |
| :--- | :--- |
| `-Target` | Rust target triple. Default `x86_64-pc-windows-msvc`. |
| `-Packages` | Cargo packages to build: `kdft-cli` (default), `kdft-ui`, `kdft-desktop`. |
| `-SignMode` | `none` (default), `signtool`, or `azure-trusted-signing`. |
| `-Clean` | Run `cargo clean --release --target <Target>` for the selected packages first. |
| `-Zip` | Also produce a `.zip` of every binary. |
| `-DistRoot` | Output root. Default `dist\windows-release`. |
| `-DryRun` | Validate and print the plan; build, sign, and write nothing. |
| `-AllowUntrustedSignature` | Keep a signed build whose chain is not trusted on this machine. |
| `-InstallSigningTools` | Install the `TrustedSigning` PowerShell module when needed. |

### 3.3 Prerequisites for the MSVC target

- **Visual Studio 2022 Build Tools** (or Visual Studio) with the *Desktop development with C++*
  workload, which provides `link.exe`.
- **Windows 10 or Windows 11 SDK**, which provides `rc.exe` (for `VERSIONINFO`) and
  `signtool.exe`.
- **Rust** through rustup. The script installs the `x86_64-pc-windows-msvc` target if it is
  missing.

On a machine without these components the script stops before building and names what to
install. The GitHub Actions release workflow (`release.yml`) builds on `windows-latest`, where
the MSVC toolchain and Windows SDK are preinstalled.

---

## 4. Signing with `signtool`

Use this mode with a code-signing certificate you already hold: one purchased from a public
certificate authority, or an internal certificate for testing. The script reads **only**
environment variables; nothing is stored in the repository, printed to the console, or written
to `build-info.json` beyond the certificate's store location and thumbprint.

| Variable | Required | Meaning |
| :--- | :--- | :--- |
| `KDFT_SIGN_CERT_THUMBPRINT` | one of this or `KDFT_SIGN_PFX_PATH` | SHA-1 thumbprint of a code-signing certificate with an accessible private key in a Windows store. Preferred: no secret on disk. |
| `KDFT_SIGN_CERT_STORE` | no | `CurrentUser\My` (default) or `LocalMachine\My`. |
| `KDFT_SIGN_PFX_PATH` | one of this or the thumbprint | Path to a PFX file. |
| `KDFT_SIGN_PFX_PASSWORD` | no | PFX password. `signtool` only accepts passwords on its command line, so prefer the thumbprint or Trusted Signing. |
| `KDFT_SIGN_TIMESTAMP_URL` | no | RFC 3161 timestamp server. Default `http://timestamp.digicert.com`. |
| `KDFT_SIGNTOOL_PATH` | no | Explicit `signtool.exe` location when it is not discoverable through the Windows SDK. |

```powershell
# Import a certificate into the current user's store, then sign from that store.
Import-PfxCertificate -FilePath .\kdft-codesign.pfx -CertStoreLocation Cert:\CurrentUser\My
$env:KDFT_SIGN_CERT_THUMBPRINT = (Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -like "*KDFT*" }).Thumbprint
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -SignMode signtool -Zip
```

Files are signed with `/fd SHA256 /td SHA256 /tr <timestamp server>`. The timestamp matters:
without it the signature stops being trusted when the certificate expires, even though the file
is unchanged.

A test certificate that you created yourself is not trusted by other machines, and
`Get-AuthenticodeSignature` reports a status other than `Valid` for it even on the build
machine. Use `-AllowUntrustedSignature` to exercise the pipeline with such a certificate; the
status is still recorded in `build-info.json`.

---

## 5. Signing with Azure Trusted Signing

[Azure Trusted Signing](https://learn.microsoft.com/azure/trusted-signing/overview) is
Microsoft's managed code-signing service. The signing key never leaves the service, the
certificate chain is publicly trusted, and signatures are timestamped by the service.

### 5.1 One-time setup in Azure

1. Create a **Trusted Signing account** in the Azure portal and note its endpoint, for example
   `https://weu.codesigning.azure.net` (the region is part of the host name).
2. Complete **identity validation** for the account. Publicly trusted certificates require
   Microsoft to validate the requesting organisation or individual; see the
   [quickstart](https://learn.microsoft.com/azure/trusted-signing/quickstart).
3. Create a **certificate profile** (public trust) and note its name.
4. Grant the signing identity the **Trusted Signing Certificate Profile Signer** role on the
   account (or on the resource group that contains it).
5. Choose how the script authenticates. Both options are handled by the
   `DefaultAzureCredential` chain inside Microsoft's module; the script itself never sees a
   credential:
   - a service principal, through `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and
     `AZURE_CLIENT_SECRET`; or
   - an interactive developer session created with `az login`.

### 5.2 Sign a build

```powershell
Install-Module -Name TrustedSigning -Scope CurrentUser   # once, or pass -InstallSigningTools
$env:KDFT_TRUSTED_SIGNING_ENDPOINT = "https://weu.codesigning.azure.net"
$env:KDFT_TRUSTED_SIGNING_ACCOUNT_NAME = "example-ir"
$env:KDFT_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME = "kdft-release"
$env:AZURE_TENANT_ID     = "<tenant guid>"       # or run: az login
$env:AZURE_CLIENT_ID     = "<service principal app id>"
$env:AZURE_CLIENT_SECRET = "<secret>"
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -DryRun -SignMode azure-trusted-signing
pwsh -ExecutionPolicy Bypass -File .\scripts\build-windows-release.ps1 -SignMode azure-trusted-signing -Zip
```

| Variable | Required | Meaning |
| :--- | :--- | :--- |
| `KDFT_TRUSTED_SIGNING_ENDPOINT` | yes | Trusted Signing account endpoint. |
| `KDFT_TRUSTED_SIGNING_ACCOUNT_NAME` | yes | Account name. |
| `KDFT_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME` | yes | Certificate profile name. |
| `KDFT_TRUSTED_SIGNING_DESCRIPTION` | no | Text embedded in the signature, for example `KDFT-DFIR`. |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | for a service principal | Read by the `TrustedSigning` module, never by the script. |

The module downloads `signtool.exe` and the Trusted Signing library on first use, so the
machine needs network access to the NuGet package source. The same environment variables can
be provided as masked secrets in CI; the script is written to be driven entirely by its
parameters and the environment.

---

## 6. If a Build Is Still Detected: Microsoft WDSI Submission

A signed, metadata-complete, MSVC-built program can still be flagged while its hash is new.
Submit it to the Microsoft Security Intelligence team so the detection is reviewed and the
file can be allowed:

1. Go to the Microsoft Security Intelligence submission portal:
   <https://www.microsoft.com/en-us/wdsi/filesubmission>.
2. Choose **Submit a file for analysis** and sign in with a Microsoft account. Select the
   **Software developer** submission type, which registers you as the publisher of the file;
   accepting the program terms is required the first time.
3. Upload the **exact file that was detected**, unchanged (the same bytes and SHA-256 that the
   script wrote to `SHA256SUMS.txt`). If several executables were flagged, submit each one.
4. Fill in the product and company details. Use the same names that are embedded in the
   file's `VERSIONINFO` (section 2), and paste the detection name exactly as Defender shows it
   (for example `Trojan:Win32/...`), the SHA-256, and a short description of what the program
   is and does.
5. Keep the submission confirmation. Review outcomes appear in the portal; an accepted
   correction is distributed through Defender security intelligence updates, after which the
   same file stops being detected on updated machines.

Practical notes:

- Resubmit after any change to the binary. A recompiled executable is a new hash and has to be
  reviewed separately, which is one reason to sign and timestamp a stable release build
  rather than ad-hoc compiles.
- While a review is in progress, examiners can use Defender's allowed-threat or exclusion
  controls on the specific host, in line with their organisation's policy.
- If the submission portal reports that a file is already detected incorrectly, include the
  previously assigned case or submission identifier in the new submission to link them.

---

## 7. Verifying a Signed Build

```powershell
# Status must be Valid; the signer and timestamp certificates are listed in build-info.json.
Get-AuthenticodeSignature -LiteralPath .\kdft.exe | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate

# Independent check with the Windows SDK tool, including the certificate chain and timestamp.
signtool verify /pa /v /kp .\kdft.exe

# Confirm the distributed bytes match the manifest.
Get-FileHash -Algorithm SHA256 -LiteralPath .\kdft.exe
Get-Content .\SHA256SUMS.txt
```

`build-info.json` records, for every file, the SHA-256, the signature status, the signer
subject and thumbprint, the signer's expiry, the timestamp certificate, and the embedded
version metadata, so a reviewer can confirm exactly what was built, signed, and published.
