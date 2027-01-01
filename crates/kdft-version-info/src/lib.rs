//! Build-time Windows `VERSIONINFO` metadata for KDFT executables.
//!
//! An unsigned executable with no version resource presents to Windows as an
//! unnamed binary, which is one of the strongest inputs to SmartScreen and
//! Microsoft Defender heuristics. Every KDFT program embeds a complete
//! `VERSIONINFO` block (product name, description, publisher, copyright,
//! original file name, version) through this helper so the binaries identify
//! themselves consistently. The values are sourced once: the product name and
//! copyright line come from the repository `NOTICE` file, and the version from
//! the package being built.
//!
//! Usage from an executable crate's `build.rs` (which must declare this crate
//! under `[build-dependencies]`):
//!
//! ```no_run
//! kdft_version_info::emit_rerun_directives();
//! let metadata = kdft_version_info::ExecutableMetadata {
//!     file_description: "KDFT-DFIR Read-Only Forensic CLI",
//!     internal_name: "kdft",
//!     original_filename: "kdft.exe",
//! };
//! if let Err(error) = kdft_version_info::embed(&metadata) {
//!     eprintln!("failed to embed Windows VERSIONINFO: {error}");
//!     std::process::exit(1);
//! }
//! ```
//!
//! Off Windows the call is a no-op; `winresource` is only compiled for
//! Windows hosts. The helper never panics: a failed resource compile is
//! reported to the caller, which fails the build with a diagnostic.

// Keep in sync with the repository NOTICE; `include_str!` makes cargo rebuild
// this crate (and therefore re-run dependent build scripts) when it changes.
const NOTICE: &str = include_str!("../../../NOTICE");
const PRODUCT_NAME: &str = "KDFT-DFIR";
const DEFAULT_COMPANY_NAME: &str = "KDFT-DFIR contributors";
const DEFAULT_LEGAL_COPYRIGHT: &str = "Copyright KDFT-DFIR contributors";
/// Environment variable an organisation may set to publish the binaries
/// under its own name (for example when it signs them with its own
/// Authenticode certificate).
const PUBLISHER_ENV: &str = "KDFT_PUBLISHER_NAME";

/// Identifying strings that differ between the executables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutableMetadata {
    /// Shown to examiners in file properties, SmartScreen and Defender alerts.
    pub file_description: &'static str,
    /// Usually the binary name without extension.
    pub internal_name: &'static str,
    /// The name the file is expected to carry when distributed.
    pub original_filename: &'static str,
}

/// Cargo directives for the inputs that live outside the compiled sources.
pub fn emit_rerun_directives() {
    println!("cargo:rerun-if-env-changed={PUBLISHER_ENV}");
}

/// Product name embedded in every KDFT executable (matches the `NOTICE`
/// heading).
pub fn product_name() -> &'static str {
    PRODUCT_NAME
}

/// Embeds the `VERSIONINFO` resource for the package currently being built.
/// Does nothing on non-Windows hosts. On failure the error describes what
/// could not be compiled so `build.rs` can fail the build with a diagnostic.
pub fn embed(metadata: &ExecutableMetadata) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        embed_windows(metadata)
    }
    #[cfg(not(windows))]
    {
        let _ = metadata;
        Ok(())
    }
}

#[cfg(windows)]
fn embed_windows(metadata: &ExecutableMetadata) -> std::io::Result<()> {
    let package_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let mut resource = winresource::WindowsResource::new();
    resource
        .set("ProductName", product_name())
        .set("FileDescription", metadata.file_description)
        .set("CompanyName", &company_name())
        .set("InternalName", metadata.internal_name)
        .set("OriginalFilename", metadata.original_filename)
        .set("LegalCopyright", &legal_copyright())
        .set("FileVersion", &package_version)
        .set("ProductVersion", &package_version)
        // English (United States); the string tables are stored as UTF-16
        // regardless of the code page, so non-ASCII values survive intact.
        .set_language(0x0409);
    resource.compile()
}

/// Publisher shown in the file properties. Overridable through
/// [`PUBLISHER_ENV`] so a signing organisation can publish under its own name.
pub fn company_name() -> String {
    company_name_from(std::env::var(PUBLISHER_ENV).ok().as_deref())
}

fn company_name_from(override_value: Option<&str>) -> String {
    match override_value.map(str::trim) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ => DEFAULT_COMPANY_NAME.to_string(),
    }
}

/// The `Copyright` line of the repository `NOTICE` file.
pub fn legal_copyright() -> String {
    legal_copyright_from(NOTICE)
}

fn legal_copyright_from(notice: &str) -> String {
    notice
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("Copyright"))
        .unwrap_or(DEFAULT_LEGAL_COPYRIGHT)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_supplies_the_copyright_line() {
        assert_eq!(
            legal_copyright_from(NOTICE),
            "Copyright 2026 KDFT-DFIR contributors"
        );
    }

    #[test]
    fn missing_copyright_line_falls_back_to_the_project_default() {
        assert_eq!(
            legal_copyright_from("KDFT-DFIR\nno rights statement here\n"),
            DEFAULT_LEGAL_COPYRIGHT
        );
        assert_eq!(
            legal_copyright_from("  Copyright 2031 Example  "),
            "Copyright 2031 Example"
        );
    }

    #[test]
    fn publisher_name_defaults_to_notice_and_honours_an_override() {
        assert_eq!(company_name_from(None), DEFAULT_COMPANY_NAME);
        assert_eq!(company_name_from(Some("   ")), DEFAULT_COMPANY_NAME);
        assert_eq!(company_name_from(Some("Acme IR Ltd")), "Acme IR Ltd");
    }

    #[test]
    fn product_name_matches_notice_heading() {
        assert_eq!(NOTICE.lines().next().map(str::trim), Some(PRODUCT_NAME));
    }
}
