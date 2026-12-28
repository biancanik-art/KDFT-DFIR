#![forbid(unsafe_code)]

//! Deliberate stdout/stderr formatting, terminal escaping, and bounded error emission.

use crate::cli::{GlobalOptionsArgs, OutputFormatArg, ProgressModeArg};
use anyhow::Result;
use serde::Serialize;
use std::io::{self, IsTerminal, Write};

pub const MAX_ERROR_CHARS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Human,
    Json,
    Jsonl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveProgressMode {
    None,
    PlainStdout,
    PlainStderr,
    JsonlStdout,
    JsonlStderr,
}

#[derive(Debug, Clone)]
pub struct OutputContext {
    pub format: OutputFormat,
    pub progress_mode: ProgressModeArg,
    pub quiet: bool,
    #[allow(dead_code)]
    pub no_color: bool,
    pub non_interactive: bool,
    pub stdout_is_tty: bool,
    #[allow(dead_code)]
    pub stderr_is_tty: bool,
}

impl OutputContext {
    pub fn resolve(global: &GlobalOptionsArgs, legacy_json: bool) -> Self {
        let format = match global.format {
            Some(OutputFormatArg::Human) => OutputFormat::Human,
            Some(OutputFormatArg::Json) => OutputFormat::Json,
            Some(OutputFormatArg::Jsonl) => OutputFormat::Jsonl,
            None if legacy_json => OutputFormat::Json,
            None => OutputFormat::Human,
        };
        Self {
            format,
            progress_mode: global.progress,
            quiet: global.quiet,
            no_color: global.no_color || std::env::var_os("NO_COLOR").is_some(),
            non_interactive: global.non_interactive,
            stdout_is_tty: io::stdout().is_terminal(),
            stderr_is_tty: io::stderr().is_terminal(),
        }
    }

    #[cfg(test)]
    pub fn test_context(
        format: OutputFormat,
        progress_mode: ProgressModeArg,
        quiet: bool,
        non_interactive: bool,
        stdout_is_tty: bool,
    ) -> Self {
        Self {
            format,
            progress_mode,
            quiet,
            no_color: true,
            non_interactive,
            stdout_is_tty,
            stderr_is_tty: false,
        }
    }

    pub fn is_machine_readable(&self) -> bool {
        matches!(self.format, OutputFormat::Json | OutputFormat::Jsonl)
    }

    /// Resolves where and how progress updates are emitted so:
    /// - JSON stdout is NEVER contaminated by progress text;
    /// - PowerShell users running interactive human commands do not receive
    ///   normal progress as misleading red stderr error records;
    /// - `--progress none` and `--quiet` remain completely silent;
    /// - redirected/non-interactive runs never emit spinners or ANSI codes.
    pub fn effective_progress(&self) -> EffectiveProgressMode {
        if self.quiet {
            return EffectiveProgressMode::None;
        }
        match self.progress_mode {
            ProgressModeArg::None => EffectiveProgressMode::None,
            ProgressModeArg::Jsonl => match self.format {
                OutputFormat::Jsonl => EffectiveProgressMode::JsonlStdout,
                OutputFormat::Json | OutputFormat::Human => EffectiveProgressMode::JsonlStderr,
            },
            ProgressModeArg::Plain | ProgressModeArg::Tty => match self.format {
                OutputFormat::Human => EffectiveProgressMode::PlainStdout,
                OutputFormat::Json | OutputFormat::Jsonl => EffectiveProgressMode::PlainStderr,
            },
            ProgressModeArg::Auto => {
                if self.is_machine_readable() || self.non_interactive || !self.stdout_is_tty {
                    EffectiveProgressMode::None
                } else {
                    EffectiveProgressMode::PlainStdout
                }
            }
        }
    }

    pub fn emit_value<T: Serialize + std::fmt::Debug>(&self, value: &T) -> Result<()> {
        let mut stdout = io::stdout().lock();
        self.write_value(&mut stdout, value)
    }

    pub fn write_value<W: Write, T: Serialize + std::fmt::Debug>(
        &self,
        writer: &mut W,
        value: &T,
    ) -> Result<()> {
        match self.format {
            OutputFormat::Json => {
                writeln!(writer, "{}", serde_json::to_string_pretty(value)?)?;
            }
            OutputFormat::Jsonl => {
                writeln!(writer, "{}", serde_json::to_string(value)?)?;
            }
            OutputFormat::Human => {
                writeln!(writer, "{value:#?}")?;
            }
        }
        Ok(())
    }

    pub fn emit_human_or_structured<T: Serialize>(
        &self,
        value: &T,
        human_text: impl FnOnce() -> String,
    ) -> Result<()> {
        let mut stdout = io::stdout().lock();
        self.write_human_or_structured(&mut stdout, value, human_text)
    }

    pub fn write_human_or_structured<W: Write, T: Serialize>(
        &self,
        writer: &mut W,
        value: &T,
        human_text: impl FnOnce() -> String,
    ) -> Result<()> {
        match self.format {
            OutputFormat::Json => {
                writeln!(writer, "{}", serde_json::to_string_pretty(value)?)?;
            }
            OutputFormat::Jsonl => {
                writeln!(writer, "{}", serde_json::to_string(value)?)?;
            }
            OutputFormat::Human => {
                let text = escape_terminal_text(&human_text());
                write!(writer, "{text}")?;
                if !text.ends_with('\n') {
                    writeln!(writer)?;
                }
            }
        }
        Ok(())
    }
}

/// Escapes untrusted ASCII control characters (ESC, BEL, BS, etc.) while
/// preserving printable UTF-8 text, tabs, and newlines so hostile evidence
/// filenames or log values cannot inject terminal escape sequences.
pub fn escape_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            '\r' => {}
            c if c.is_control() => {
                out.push_str(&format!("\\u{{{:04X}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn bound_diagnostic_text(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let escaped = escape_terminal_text(&collapsed);
    let mut chars = escaped.chars();
    let bounded: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{bounded}... [truncated]")
    } else {
        bounded
    }
}
