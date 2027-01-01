<#
.SYNOPSIS
    Clean Windows release build of the KDFT executables with optional Authenticode signing
    and SHA-256 checksums.

.DESCRIPTION
    Builds the KDFT executables for an explicit Windows Rust target (x86_64-pc-windows-msvc by
    default), copies the binaries into a fresh, uniquely named directory under
    dist\windows-release\, optionally Authenticode-signs them, verifies each signature with
    Get-AuthenticodeSignature, and writes a SHA-256 checksum next to every binary plus a
    SHA256SUMS.txt manifest and a build-info.json provenance record.

    Why this script exists:
      - Unsigned executables without version metadata are a common source of SmartScreen and
        Microsoft Defender false positives. Every KDFT executable embeds PE VERSIONINFO
        (see crates\kdft-version-info); building for the MSVC target additionally avoids the
        MinGW C runtime startup objects that some engine heuristics score as suspicious.
      - An Authenticode signature (with an RFC 3161 timestamp) lets SmartScreen and Defender
        attribute the program to a publisher and build reputation for it.
      - If a build is still detected, submit it to Microsoft for analysis:
        https://www.microsoft.com/en-us/wdsi/filesubmission (see docs\WINDOWS_RELEASE_SIGNING.md).

    Signing (-SignMode):
      none                   Build only; no signature step (default).
      signtool               Sign with a code-signing certificate through signtool.exe. All
                             certificate settings are read ONLY from these environment variables:
                               KDFT_SIGN_CERT_THUMBPRINT   SHA-1 thumbprint of a code-signing
                                                          certificate in a Windows store (preferred:
                                                          no secret on disk or on a command line).
                               KDFT_SIGN_CERT_STORE        Store: "CurrentUser\My" (default) or
                                                          "LocalMachine\My".
                               KDFT_SIGN_PFX_PATH          Path to a PFX file (alternative to the
                                                          thumbprint).
                               KDFT_SIGN_PFX_PASSWORD      Optional PFX password. signtool only
                                                          accepts passwords on its command line, so
                                                          prefer the thumbprint or Trusted Signing.
                               KDFT_SIGN_TIMESTAMP_URL     RFC 3161 timestamp server (default
                                                          http://timestamp.digicert.com).
                               KDFT_SIGNTOOL_PATH          Explicit signtool.exe location (optional).
      azure-trusted-signing  Sign with Azure Trusted Signing through Microsoft's TrustedSigning
                             PowerShell module. All settings are read ONLY from environment variables:
                               KDFT_TRUSTED_SIGNING_ENDPOINT                 e.g. https://weu.codesigning.azure.net
                               KDFT_TRUSTED_SIGNING_ACCOUNT_NAME             Trusted Signing account name
                               KDFT_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME  Certificate profile name
                               KDFT_TRUSTED_SIGNING_DESCRIPTION             Optional signature description
                             The module authenticates with DefaultAzureCredential: provide a service
                             principal through AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET,
                             or run "az login" first. This script never reads, stores, or prints those
                             credentials.

    Safety and Integrity Guarantees:
      - Fails closed before building when a signing mode lacks its tools or settings.
      - Never deletes or overwrites previous output directories; every run creates a new one.
      - Builds with --locked so the binaries are reproducible from Cargo.lock.
      - Records the git commit and dirty working-tree state in the console and build-info.json.
      - Checksums are computed AFTER signing so they cover the distributed bytes.
      - The publisher name embedded in the binaries can be set with KDFT_PUBLISHER_NAME
        (see crates\kdft-version-info).

.PARAMETER SignMode
    none | signtool | azure-trusted-signing. Default: none.
.PARAMETER Target
    Rust target triple. Default: x86_64-pc-windows-msvc.
.PARAMETER Packages
    Cargo packages to build. Default: kdft-cli. kdft-ui and kdft-desktop are also supported.
.PARAMETER DistRoot
    Output root directory. Default: dist\windows-release (relative paths resolve against the
    repository root).
.PARAMETER Clean
    Runs "cargo clean --release --target <Target>" for the selected packages before building.
.PARAMETER AllowUntrustedSignature
    Do not fail when Get-AuthenticodeSignature reports a status other than Valid (for example
    when testing with a certificate whose root is not trusted on this machine). The status is
    still printed and recorded.
.PARAMETER InstallSigningTools
    Installs the TrustedSigning PowerShell module from the PowerShell Gallery when
    -SignMode azure-trusted-signing requires it.
.PARAMETER Zip
    Also produces a .zip of every binary for distribution.
.PARAMETER DryRun
    Validates prerequisites, toolchain and signing configuration, prints the plan, and exits
    without building, signing, or writing anything.

.EXAMPLE
    .\scripts\build-windows-release.ps1 -DryRun -SignMode signtool
    Checks that signtool and the configured certificate are available without building.

.EXAMPLE
    .\scripts\build-windows-release.ps1
    Builds kdft.exe for x86_64-pc-windows-msvc into a new dist\windows-release\ directory.
.EXAMPLE
    .\scripts\build-windows-release.ps1 -SignMode signtool -Clean
    Rebuilds from clean artifacts and signs with the certificate identified by
    KDFT_SIGN_CERT_THUMBPRINT.
.EXAMPLE
    .\scripts\build-windows-release.ps1 -SignMode azure-trusted-signing -Packages kdft-cli,kdft-ui -Zip
    Builds and signs the CLI and web workbench with Azure Trusted Signing, then zips them.
#>

[CmdletBinding()]
param(
    [ValidateSet("none", "signtool", "azure-trusted-signing")]
    [string]$SignMode = "none",

    [string]$Target = "x86_64-pc-windows-msvc",

    [string[]]$Packages = @("kdft-cli"),

    [string]$DistRoot = "",

    [switch]$Clean,
    [switch]$AllowUntrustedSignature,
    [switch]$InstallSigningTools,
    [switch]$Zip,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# -----------------------------------------------------------------------------
# 1. Path Resolution and Workspace Validation
# -----------------------------------------------------------------------------
$scriptDir = $PSScriptRoot
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $scriptDir "..")).Path
$cargoTomlPath = Join-Path $repoRoot "Cargo.toml"
if (-not (Test-Path -LiteralPath $cargoTomlPath -PathType Leaf)) {
    throw "Safety failure: Cargo.toml not found at the repository root: $repoRoot"
}

if ([string]::IsNullOrWhiteSpace($DistRoot)) {
    $finalDistRoot = Join-Path $repoRoot "dist\windows-release"
} elseif ([System.IO.Path]::IsPathRooted($DistRoot)) {
    $finalDistRoot = [System.IO.Path]::GetFullPath($DistRoot)
} else {
    $finalDistRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $DistRoot))
}

# Cargo package -> executable produced by `cargo build --release`.
$ExecutableByPackage = [ordered]@{
    "kdft-cli"     = "kdft.exe"
    "kdft-ui"      = "kdft-ui.exe"
    "kdft-desktop" = "kdft-desktop.exe"
}
foreach ($package in $Packages) {
    if (-not $ExecutableByPackage.Contains($package)) {
        $known = ($ExecutableByPackage.Keys -join ", ")
        throw "Safety failure: unsupported package '$package'. Supported packages: $known"
    }
}

# -----------------------------------------------------------------------------
# 2. Helpers
# -----------------------------------------------------------------------------
function Get-EnvValue {
    param([Parameter(Mandatory = $true)][string]$Name)
    $item = Get-Item -LiteralPath "Env:$Name" -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $null }
    $value = [string]$item.Value
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    return $value.Trim()
}

function Get-WorkspaceVersion {
    $text = [System.IO.File]::ReadAllText($cargoTomlPath)
    $match = [regex]::Match($text, '(?ms)^\[workspace\.package\].*?^version\s*=\s*"([^"]+)"')
    if (-not $match.Success) {
        throw "Safety failure: could not read [workspace.package] version from $cargoTomlPath"
    }
    return $match.Groups[1].Value
}

function Get-ArchitectureLabel {
    param([Parameter(Mandatory = $true)][string]$Triple)
    if ($Triple -match '^(x86_64|amd64)-') { return "x64" }
    if ($Triple -match '^(aarch64|arm64)-') { return "arm64" }
    if ($Triple -match '^(i[3-6]86|x86)-') { return "x86" }
    return $Triple
}

function Get-GitProvenance {
    param([Parameter(Mandatory = $true)][string]$RepoPath)
    $info = [ordered]@{ Commit = "UNKNOWN"; CommitShort = "UNKNOWN"; Branch = "UNKNOWN"; IsDirty = $false; StatusSummary = "" }
    try {
        $info.Commit = ((& git -C $RepoPath rev-parse HEAD 2>$null) | Out-String).Trim()
        $info.CommitShort = $info.Commit.Substring(0, [Math]::Min(7, $info.Commit.Length))
        $info.Branch = ((& git -C $RepoPath rev-parse --abbrev-ref HEAD 2>$null) | Out-String).Trim()
        $status = @(& git -C $RepoPath status --porcelain 2>$null)
        $info.IsDirty = ($status.Count -gt 0)
        if ($info.IsDirty) { $info.StatusSummary = "$($status.Count) change(s)" }
    } catch {
        $info.StatusSummary = "git unavailable"
    }
    return $info
}

function Get-ToolchainInfo {
    $info = [ordered]@{ RustcVersion = "UNKNOWN"; CargoVersion = "UNKNOWN" }
    try {
        $rustcOut = & rustc --version 2>&1
        if ($LASTEXITCODE -eq 0 -and $rustcOut) { $info.RustcVersion = ($rustcOut | Out-String).Trim() }
    } catch {}
    try {
        $cargoOut = & cargo --version 2>&1
        if ($LASTEXITCODE -eq 0 -and $cargoOut) { $info.CargoVersion = ($cargoOut | Out-String).Trim() }
    } catch {}
    return $info
}

function Invoke-NativeChecked {
    param(
        [Parameter(Mandatory = $true)][string]$Program,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$FailureMessage
    )
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$FailureMessage (exit code $LASTEXITCODE)"
    }
}

# Registry roots that list installed Windows Kits, most preferred first.
function Get-WindowsKitsRoots {
    $roots = @()
    foreach ($key in @("HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots",
                       "HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots")) {
        if (Test-Path -LiteralPath $key) {
            $properties = Get-ItemProperty -LiteralPath $key
            foreach ($name in @("KitsRoot10", "KitsRoot81", "KitsRoot")) {
                $value = [string]$properties.$name
                if (-not [string]::IsNullOrWhiteSpace($value)) { $roots += $value.TrimEnd("\") }
            }
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:WindowsSdkDir)) { $roots += $env:WindowsSdkDir.TrimEnd("\") }
    return @($roots | Select-Object -Unique)
}

# Windows SDK `bin\<version>` subdirectories are named x64 / arm64 / x86,
# whereas PROCESSOR_ARCHITECTURE reports AMD64 / ARM64 / x86.
function Get-SdkPlatformLabel {
    $native = [string]$env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $native = [string]$env:PROCESSOR_ARCHITEW6432 }
    switch ($native.ToUpperInvariant()) {
        "ARM64" { return "arm64" }
        "X86"   { return "x86" }
        default { return "x64" }   # AMD64 (and any other 64-bit host) uses the x64 tools
    }
}

# Finds a Windows SDK binary such as rc.exe or signtool.exe for the native host
# architecture, newest kit version first.
function Find-WindowsSdkTool {
    param([Parameter(Mandatory = $true)][string]$FileName)
    $platform = Get-SdkPlatformLabel
    if (-not [string]::IsNullOrWhiteSpace($env:WindowsSdkVerBinPath)) {
        $candidate = Join-Path $env:WindowsSdkVerBinPath "$platform\$FileName"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    foreach ($root in (Get-WindowsKitsRoots)) {
        $bin = Join-Path $root "bin"
        if (-not (Test-Path -LiteralPath $bin -PathType Container)) { continue }
        $versions = Get-ChildItem -LiteralPath $bin -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending
        foreach ($version in $versions) {
            $candidate = Join-Path $version.FullName "$platform\$FileName"
            if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
        }
    }
    $onPath = Get-Command -Name $FileName -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    return $null
}

function Find-VisualStudioToolchain {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) { return $null }
    try {
        $output = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($LASTEXITCODE -eq 0 -and $output) { return ([string]($output | Select-Object -First 1)).Trim() }
    } catch {}
    return $null
}

# Verifies the host can produce the requested target. Returns a description of
# the native toolchain that will be used, for the provenance record.
function Assert-TargetToolchain {
    param([Parameter(Mandatory = $true)][string]$Triple)
    $description = [ordered]@{ MsvcTools = $null; WindowsSdkTool = $null; WindowsSdkToolSource = $null }
    # Native tools are checked first so a machine without them fails before
    # anything is downloaded or built.
    if ($Triple -match "-msvc$") {
        $description.MsvcTools = Find-VisualStudioToolchain
        if ([string]::IsNullOrWhiteSpace($description.MsvcTools)) {
            throw @(
                "Safety failure: $Triple needs the MSVC build tools, which were not found."
                "Install 'Desktop development with C++' (or the Visual Studio Build Tools with the"
                "'C++ build tools' workload) including the Windows 10/11 SDK, then rerun."
            ) -join " "
        }
        # The PE VERSIONINFO resource is compiled with rc.exe from the Windows SDK.
        $rc = Find-WindowsSdkTool -FileName "rc.exe"
        if (-not $rc) {
            throw @(
                "Safety failure: $Triple needs rc.exe from the Windows SDK to embed VERSIONINFO,"
                "and it was not found. Install the Windows 10/11 SDK component and rerun."
            ) -join " "
        }
        $description.WindowsSdkTool = $rc
        $description.WindowsSdkToolSource = "Windows SDK"
    } else {
        $windres = Get-Command -Name "windres.exe" -ErrorAction SilentlyContinue
        if (-not $windres) {
            throw "Safety failure: $Triple needs windres.exe (MinGW binutils) on PATH to embed VERSIONINFO."
        }
        $description.WindowsSdkTool = $windres.Source
        $description.WindowsSdkToolSource = "MinGW windres"
    }

    $installed = @(& rustup target list --installed 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw "Safety failure: 'rustup target list --installed' failed. Install Rust with rustup and retry."
    }
    $installed = @($installed | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
    if ($installed -notcontains $Triple) {
        if ($DryRun) {
            Write-Host "Rust target $Triple is not installed; a real run installs it with rustup." -ForegroundColor Yellow
        } else {
            Write-Host "Rust target $Triple is not installed; installing it with rustup." -ForegroundColor Yellow
            Invoke-NativeChecked -Program "rustup" -Arguments @("target", "add", $Triple) `
                -FailureMessage "Safety failure: could not install Rust target $Triple"
        }
    }
    return $description
}

# Validates the settings for the requested signing mode. Fails closed before
# anything is built. Never returns or prints secret values.
function Assert-SigningConfiguration {
    param([Parameter(Mandatory = $true)][string]$Mode)
    $config = [ordered]@{ Mode = $Mode; SignToolPath = $null; TimestampUrl = $null; CertificateSource = $null }

    if ($Mode -eq "none") { return $config }

    if ($Mode -eq "signtool") {
        $config.SignToolPath = Get-EnvValue -Name "KDFT_SIGNTOOL_PATH"
        if ([string]::IsNullOrWhiteSpace($config.SignToolPath)) {
            $config.SignToolPath = Find-WindowsSdkTool -FileName "signtool.exe"
        }
        if (-not $config.SignToolPath -or -not (Test-Path -LiteralPath $config.SignToolPath -PathType Leaf)) {
            throw "Safety failure: signtool.exe was not found. Install the Windows SDK or set KDFT_SIGNTOOL_PATH."
        }
        $thumbprint = Get-EnvValue -Name "KDFT_SIGN_CERT_THUMBPRINT"
        $pfxPath = Get-EnvValue -Name "KDFT_SIGN_PFX_PATH"
        if ([string]::IsNullOrWhiteSpace($thumbprint) -and [string]::IsNullOrWhiteSpace($pfxPath)) {
            throw "Safety failure: -SignMode signtool needs KDFT_SIGN_CERT_THUMBPRINT or KDFT_SIGN_PFX_PATH."
        }
        if (-not [string]::IsNullOrWhiteSpace($thumbprint)) {
            $store = Get-EnvValue -Name "KDFT_SIGN_CERT_STORE"
            if ([string]::IsNullOrWhiteSpace($store)) { $store = "CurrentUser\My" }
            if ($store -notin @("CurrentUser\My", "LocalMachine\My")) {
                throw "Safety failure: KDFT_SIGN_CERT_STORE must be 'CurrentUser\My' or 'LocalMachine\My'."
            }
            $certificate = Get-ChildItem -Path "Cert:\$store" | Where-Object { $_.Thumbprint -eq $thumbprint }
            if (-not $certificate) {
                throw "Safety failure: no certificate with thumbprint $thumbprint exists in Cert:\$store."
            }
            $config.CertificateSource = "store:$store (thumbprint $thumbprint)"
        } else {
            if (-not (Test-Path -LiteralPath $pfxPath -PathType Leaf)) {
                throw "Safety failure: KDFT_SIGN_PFX_PATH does not point to a file."
            }
            $config.CertificateSource = "PFX file ($(Split-Path -Leaf $pfxPath))"
        }
        $config.TimestampUrl = Get-EnvValue -Name "KDFT_SIGN_TIMESTAMP_URL"
        if ([string]::IsNullOrWhiteSpace($config.TimestampUrl)) { $config.TimestampUrl = "http://timestamp.digicert.com" }
        return $config
    }

    # azure-trusted-signing
    $endpoint = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_ENDPOINT"
    $account = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_ACCOUNT_NAME"
    $profile = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME"
    foreach ($pair in @(@("KDFT_TRUSTED_SIGNING_ENDPOINT", $endpoint),
                        @("KDFT_TRUSTED_SIGNING_ACCOUNT_NAME", $account),
                        @("KDFT_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME", $profile))) {
        if ([string]::IsNullOrWhiteSpace([string]$pair[1])) {
            throw "Safety failure: -SignMode azure-trusted-signing requires the $($pair[0]) environment variable."
        }
    }
    if (-not (Get-Command -Name "Invoke-TrustedSigning" -ErrorAction SilentlyContinue)) {
        if ($InstallSigningTools) {
            Write-Host "Installing the TrustedSigning PowerShell module." -ForegroundColor Yellow
            Install-Module -Name "TrustedSigning" -Scope CurrentUser -Force -ErrorAction Stop
        } else {
            throw @(
                "Safety failure: -SignMode azure-trusted-signing needs Microsoft's TrustedSigning PowerShell"
                "module. Run 'Install-Module -Name TrustedSigning -Scope CurrentUser' or rerun with"
                "-InstallSigningTools. See docs\WINDOWS_RELEASE_SIGNING.md."
            ) -join " "
        }
    }
    Import-Module -Name "TrustedSigning" -ErrorAction Stop
    $config.CertificateSource = "Azure Trusted Signing account '$account', profile '$profile'"
    return $config
}

function Invoke-Signing {
    param(
        [Parameter(Mandatory = $true)][System.Collections.IDictionary]$Config,
        [Parameter(Mandatory = $true)][string]$Directory,
        [Parameter(Mandatory = $true)][string]$FileName
    )
    if ($Config.Mode -eq "none") { return }
    $path = Join-Path $Directory $FileName
    Write-Host "  Signing $FileName with $($Config.Mode)..." -ForegroundColor Cyan

    if ($Config.Mode -eq "signtool") {
        $arguments = @("sign", "/fd", "SHA256", "/td", "SHA256", "/tr", [string]$Config.TimestampUrl, "/v")
        $thumbprint = Get-EnvValue -Name "KDFT_SIGN_CERT_THUMBPRINT"
        if (-not [string]::IsNullOrWhiteSpace($thumbprint)) {
            $store = Get-EnvValue -Name "KDFT_SIGN_CERT_STORE"
            if ([string]::IsNullOrWhiteSpace($store)) { $store = "CurrentUser\My" }
            $arguments += @("/sha1", $thumbprint, "/s", "My")
            if ($store -eq "LocalMachine\My") { $arguments += "/sm" }
        } else {
            $arguments += @("/f", (Get-EnvValue -Name "KDFT_SIGN_PFX_PATH"))
            $password = Get-EnvValue -Name "KDFT_SIGN_PFX_PASSWORD"
            if (-not [string]::IsNullOrWhiteSpace($password)) { $arguments += @("/p", $password) }
        }
        $arguments += $path
        Invoke-NativeChecked -Program ([string]$Config.SignToolPath) -Arguments $arguments `
            -FailureMessage "Signing failed for $FileName"
        return
    }

    $signingArguments = @{
        Endpoint                = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_ENDPOINT"
        CodeSigningAccountName  = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_ACCOUNT_NAME"
        CertificateProfileName  = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_CERTIFICATE_PROFILE_NAME"
        FileDigest              = "SHA256"
        FilesFolder             = $Directory
        FilesFolderFilter       = $FileName
    }
    $description = Get-EnvValue -Name "KDFT_TRUSTED_SIGNING_DESCRIPTION"
    if (-not [string]::IsNullOrWhiteSpace($description)) { $signingArguments["Description"] = $description }
    Invoke-TrustedSigning @signingArguments -ErrorAction Stop | Out-Null
}

function Get-SignatureRecord {
    param([Parameter(Mandatory = $true)][string]$Path)
    $record = [ordered]@{
        SignatureStatus   = "NotSigned"
        StatusMessage     = $null
        SignerSubject     = $null
        SignerThumbprint  = $null
        SignerNotAfterUtc = $null
        TimestampSubject  = $null
    }
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $record.SignatureStatus = [string]$signature.Status
    $record.StatusMessage = [string]$signature.StatusMessage
    if ($signature.SignerCertificate) {
        $record.SignerSubject = $signature.SignerCertificate.Subject
        $record.SignerThumbprint = $signature.SignerCertificate.Thumbprint
        $record.SignerNotAfterUtc = $signature.SignerCertificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    if ($signature.TimeStamperCertificate) {
        $record.TimestampSubject = $signature.TimeStamperCertificate.Subject
    }
    return $record
}

function Write-AsciiText {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.ASCIIEncoding))
}

# -----------------------------------------------------------------------------
# 3. Banner and Provenance
# -----------------------------------------------------------------------------
$version = Get-WorkspaceVersion
$architecture = Get-ArchitectureLabel -Triple $Target
$gitInfo = Get-GitProvenance -RepoPath $repoRoot
$toolchain = Get-ToolchainInfo

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  KDFT Windows Release Build" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "Repository root : $repoRoot"
Write-Host "Version         : $version ($($Packages -join ', '))"
Write-Host "Target          : $Target ($architecture)"
Write-Host "Sign mode       : $SignMode"
Write-Host "Git commit      : $($gitInfo.CommitShort) ($($gitInfo.Commit)) on $($gitInfo.Branch)"
if ($gitInfo.IsDirty) {
    Write-Host "Working tree    : DIRTY ($($gitInfo.StatusSummary))" -ForegroundColor Yellow
} else {
    Write-Host "Working tree    : CLEAN" -ForegroundColor Green
}
Write-Host "rustc           : $($toolchain.RustcVersion)"
Write-Host "cargo           : $($toolchain.CargoVersion)"

# -----------------------------------------------------------------------------
# 4. Pre-flight: fail closed before building anything
# -----------------------------------------------------------------------------
Write-Host ""
Write-Host "Pre-flight checks" -ForegroundColor Cyan
$nativeToolchain = Assert-TargetToolchain -Triple $Target
Write-Host "  Resource compiler : $($nativeToolchain.WindowsSdkTool) ($($nativeToolchain.WindowsSdkToolSource))"
if ($nativeToolchain.MsvcTools) { Write-Host "  MSVC tools        : $($nativeToolchain.MsvcTools)" }
$signingConfig = Assert-SigningConfiguration -Mode $SignMode
if ($SignMode -ne "none") {
    Write-Host "  Signing           : $($signingConfig.CertificateSource)"
    if ($signingConfig.TimestampUrl) { Write-Host "  Timestamp server  : $($signingConfig.TimestampUrl)" }
} else {
    Write-Host "  Signing           : disabled (unsigned build; pass -SignMode to sign)"
}

if ($DryRun) {
    Write-Host ""
    Write-Host "Dry run: prerequisites satisfied. No files were built, signed, or written." -ForegroundColor Green
    Write-Host "Plan: cargo build --release --locked --target $Target " (($Packages | ForEach-Object { "-p $_" }) -join " ") "-> $finalDistRoot"
    exit 0
}

# -----------------------------------------------------------------------------
# 5. Build
# -----------------------------------------------------------------------------
$cargoArguments = @("build", "--release", "--locked", "--target", $Target)
foreach ($package in $Packages) { $cargoArguments += @("-p", $package) }

if ($Clean) {
    Write-Host ""
    Write-Host "Cleaning release artifacts for $($Packages -join ', ') ($Target)." -ForegroundColor Cyan
    foreach ($package in $Packages) {
        & cargo clean --release --target $Target -p $package
        if ($LASTEXITCODE -ne 0) { throw "Safety failure: cargo clean failed for $package (exit code $LASTEXITCODE)" }
    }
}

Write-Host ""
Write-Host "Building with cargo $($cargoArguments -join ' ')" -ForegroundColor Cyan
Invoke-NativeChecked -Program "cargo" -Arguments $cargoArguments -FailureMessage "Safety failure: cargo build failed"
if ($Clean) {
    # cargo clean removes the target directory, so the build above ran with no stale artifacts.
    Write-Host "Clean build completed." -ForegroundColor Green
}

$releaseDir = Join-Path $repoRoot "target\$Target\release"
foreach ($package in $Packages) {
    $exe = $ExecutableByPackage[$package]
    if (-not (Test-Path -LiteralPath (Join-Path $releaseDir $exe) -PathType Leaf)) {
        throw "Safety failure: expected $exe was not produced in $releaseDir"
    }
}

# -----------------------------------------------------------------------------
# 6. Stage into a fresh output directory (never overwrite earlier outputs)
# -----------------------------------------------------------------------------
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
$dirtySuffix = if ($gitInfo.IsDirty) { "-dirty" } else { "" }
$outputDir = Join-Path $finalDistRoot "kdft-$version-$architecture-$stamp$dirtySuffix"
$suffix = 1
while (Test-Path -LiteralPath $outputDir) {
    $suffix++
    $outputDir = Join-Path $finalDistRoot "kdft-$version-$architecture-$stamp$dirtySuffix-$suffix"
}
New-Item -ItemType Directory -Path $outputDir -ErrorAction Stop | Out-Null
Write-Host ""
Write-Host "Staging into $outputDir" -ForegroundColor Cyan

$records = @()
foreach ($package in $Packages) {
    $exe = $ExecutableByPackage[$package]
    $source = Join-Path $releaseDir $exe
    $destination = Join-Path $outputDir $exe
    Copy-Item -LiteralPath $source -Destination $destination -ErrorAction Stop

    Invoke-Signing -Config $signingConfig -Directory $outputDir -FileName $exe

    $signature = Get-SignatureRecord -Path $destination
    if ($SignMode -ne "none" -and $signature.SignatureStatus -ne "Valid" -and -not $AllowUntrustedSignature) {
        throw @(
            "Safety failure: signature status for $exe is '$($signature.SignatureStatus)'"
            "$(if ($signature.StatusMessage) { ': ' + $signature.StatusMessage })."
            "The certificate chain may be untrusted on this machine (common for test certificates);"
            "rerun with -AllowUntrustedSignature to keep this build anyway."
        ) -join " "
    }

    $versionInfo = (Get-Item -LiteralPath $destination).VersionInfo
    $record = [ordered]@{
        Package            = $package
        Name               = $exe
        SizeBytes          = (Get-Item -LiteralPath $destination).Length
        Sha256             = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
        SignatureStatus    = $signature.SignatureStatus
        StatusMessage      = $signature.StatusMessage
        SignerSubject      = $signature.SignerSubject
        SignerThumbprint   = $signature.SignerThumbprint
        SignerNotAfterUtc  = $signature.SignerNotAfterUtc
        TimestampSubject   = $signature.TimestampSubject
        ProductName        = $versionInfo.ProductName
        FileDescription    = $versionInfo.FileDescription
        CompanyName        = $versionInfo.CompanyName
        FileVersion        = $versionInfo.FileVersion
        OriginalFilename   = $versionInfo.OriginalFilename
        Zip                = $null
        ZipSha256          = $null
    }
    Write-AsciiText -Path "$destination.sha256" -Text ("{0} *{1}`n" -f $record.Sha256, $exe)

    if ($Zip) {
        $zipName = [System.IO.Path]::GetFileNameWithoutExtension($exe) + "-v$version-$architecture.zip"
        $zipPath = Join-Path $outputDir $zipName
        Compress-Archive -LiteralPath $destination -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
        $record.Zip = $zipName
        $record.ZipSha256 = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-AsciiText -Path "$zipPath.sha256" -Text ("{0} *{1}`n" -f $record.ZipSha256, $zipName)
    }
    $records += [pscustomobject]$record

    $statusColor = if ($signature.SignatureStatus -eq "Valid") { "Green" } elseif ($SignMode -eq "none") { "Gray" } else { "Yellow" }
    Write-Host ("  {0,-18} {1,12:N0} bytes  sha256 {2}" -f $exe, $record.SizeBytes, $record.Sha256)
    Write-Host ("  {0,-18} signature: {1}{2}" -f "", $signature.SignatureStatus, $(if ($signature.SignerSubject) { " - " + $signature.SignerSubject } else { "" })) -ForegroundColor $statusColor
}

# SHA256SUMS.txt covers every distributed file in the directory (binaries and zips).
$manifestLines = @()
foreach ($record in $records) {
    $manifestLines += "{0} *{1}" -f $record.Sha256, $record.Name
    if ($record.Zip) { $manifestLines += "{0} *{1}" -f $record.ZipSha256, $record.Zip }
}
Write-AsciiText -Path (Join-Path $outputDir "SHA256SUMS.txt") -Text (($manifestLines -join "`n") + "`n")

$buildInfo = [ordered]@{
    Tool          = "scripts/build-windows-release.ps1"
    BuiltAtUtc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Version       = $version
    Target        = $Target
    Architecture  = $architecture
    Packages      = @($Packages)
    SignMode      = $SignMode
    TimestampUrl  = $signingConfig.TimestampUrl
    Certificate   = $signingConfig.CertificateSource
    Git           = [ordered]@{ Commit = $gitInfo.Commit; Branch = $gitInfo.Branch; Dirty = $gitInfo.IsDirty }
    Toolchain     = [ordered]@{
        Rustc     = $toolchain.RustcVersion
        Cargo     = $toolchain.CargoVersion
        MsvcTools = $nativeToolchain.MsvcTools
        ResourceCompiler = $nativeToolchain.WindowsSdkTool
    }
    Files         = @($records | ForEach-Object {
        [ordered]@{
            Name = $_.Name; SizeBytes = $_.SizeBytes; Sha256 = $_.Sha256
            SignatureStatus = $_.SignatureStatus; SignerSubject = $_.SignerSubject
            SignerThumbprint = $_.SignerThumbprint; SignerNotAfterUtc = $_.SignerNotAfterUtc
            TimestampSubject = $_.TimestampSubject
            FileDescription = $_.FileDescription; CompanyName = $_.CompanyName; FileVersion = $_.FileVersion
            Zip = $_.Zip; ZipSha256 = $_.ZipSha256
        }
    })
}
$buildInfoJson = $buildInfo | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText((Join-Path $outputDir "build-info.json"), $buildInfoJson, (New-Object System.Text.UTF8Encoding $false))

# -----------------------------------------------------------------------------
# 7. Summary
# -----------------------------------------------------------------------------
Write-Host ""
Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "  Output: $outputDir" -ForegroundColor Green
foreach ($record in $records) {
    Write-Host ("  {0}  (signature: {1})" -f $record.Name, $record.SignatureStatus)
    if ($record.Zip) { Write-Host ("  {0}" -f $record.Zip) }
}
Write-Host "  SHA256SUMS.txt, per-file .sha256 checksums, build-info.json"
if ($SignMode -eq "none") {
    Write-Host "  Note: this build is unsigned. Sign it with -SignMode signtool or -SignMode azure-trusted-signing" -ForegroundColor Yellow
    Write-Host "        before public distribution; see docs\WINDOWS_RELEASE_SIGNING.md." -ForegroundColor Yellow
}
Write-Host "======================================================================" -ForegroundColor Cyan
