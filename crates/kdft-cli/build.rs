//! Embeds the Windows `VERSIONINFO` resource into `kdft.exe`.
//!
//! See `crates/kdft-version-info` for the shared metadata (product name,
//! publisher, copyright) and the rationale: an identified program is far less
//! likely to trigger SmartScreen or Microsoft Defender heuristics than an
//! unnamed binary. The step is a no-op on non-Windows hosts.

#![forbid(unsafe_code)]

fn main() {
    kdft_version_info::emit_rerun_directives();
    let metadata = kdft_version_info::ExecutableMetadata {
        file_description: "KDFT-DFIR Read-Only Forensic CLI",
        internal_name: "kdft",
        original_filename: "kdft.exe",
    };
    if let Err(error) = kdft_version_info::embed(&metadata) {
        eprintln!("kdft-cli build.rs: failed to embed Windows VERSIONINFO: {error}");
        std::process::exit(1);
    }
}
