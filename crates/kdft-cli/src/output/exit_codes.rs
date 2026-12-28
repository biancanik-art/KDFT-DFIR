#![forbid(unsafe_code)]

//! Documented exit codes for `kdft` automation and CI scripting.

use kdft_case::case_lock::CaseBusyError;
use std::process::ExitCode;

/// Stable CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    /// Completed cleanly without errors or partial coverage.
    Success = 0,
    /// Processing or general command execution failed.
    ProcessingFailed = 1,
    /// Invalid CLI arguments or configuration syntax (matches Clap).
    InvalidArguments = 2,
    /// Completed with diagnostics, warnings, or partial artifact coverage.
    SuccessWithDiagnostics = 3,
    /// Case database or job lock is currently held by another KDFT process.
    CaseBusy = 4,
    /// Evidence format, layout, or requested processor is unsupported.
    Unsupported = 5,
    /// Operation was cancelled before completion and reached a terminal state.
    Cancelled = 7,
    /// Artifact, report, or performance export failed.
    ExportFailed = 8,
    /// Corpus or forensic integrity verification failed.
    IntegrityVerificationFailed = 9,
}

impl CliExitCode {
    #[allow(dead_code)]
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn into_exit_code(self) -> ExitCode {
        ExitCode::from(self as u8)
    }
}

/// Typed CLI failure carrying a documented exit code without losing context.
#[derive(Debug)]
pub struct CliCommandError {
    pub exit_code: CliExitCode,
    pub message: String,
}

impl CliCommandError {
    pub fn new(exit_code: CliExitCode, message: impl Into<String>) -> Self {
        Self {
            exit_code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CliCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for CliCommandError {}

/// Classifies an error chain into a documented CLI exit code.
pub fn classify_error(error: &anyhow::Error) -> CliExitCode {
    if let Some(cli_err) = error.downcast_ref::<CliCommandError>() {
        return cli_err.exit_code;
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<CaseBusyError>().is_some())
    {
        return CliExitCode::CaseBusy;
    }
    let lower = format!("{error:#}").to_ascii_lowercase();
    if lower.contains("case is busy")
        || lower.contains("already has an active forensic analysis")
        || lower.contains("database is locked")
        || lower.contains("database is busy")
    {
        return CliExitCode::CaseBusy;
    }
    if lower.contains("golden corpus validation did not pass")
        || lower.contains("integrity verification")
        || lower.contains("checksum mismatch")
    {
        return CliExitCode::IntegrityVerificationFailed;
    }
    if lower.contains("unsupported") || lower.contains("not implemented") {
        return CliExitCode::Unsupported;
    }
    if lower.contains("cancelled") || lower.contains("canceled") {
        return CliExitCode::Cancelled;
    }
    if lower.contains("export") && lower.contains("failed") {
        return CliExitCode::ExportFailed;
    }
    if lower.contains("must be a json object")
        || lower.contains("conflicts with")
        || lower.contains("invalid volume index")
        || lower.contains("unknown evidence kind")
    {
        return CliExitCode::InvalidArguments;
    }
    CliExitCode::ProcessingFailed
}
