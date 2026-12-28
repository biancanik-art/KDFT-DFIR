#![forbid(unsafe_code)]

use crate::cli::{GlobalOptionsArgs, ReportCommand};
use crate::output::exit_codes::{CliCommandError, CliExitCode};
use crate::output::format::OutputContext;
use anyhow::{Context, Result};
use kdft_case::report_data;
use std::fs;

pub fn run(global: &GlobalOptionsArgs, command: ReportCommand) -> Result<CliExitCode> {
    match command {
        ReportCommand::Preview(args) => {
            let out = OutputContext::resolve(global, args.json);
            let report = report_data(&args.case)?;
            out.emit_value(&report)?;
        }
        ReportCommand::Export(args) => {
            let out = OutputContext::resolve(global, args.json);
            let report = report_data(&args.case)?;
            let rendered = kdft_case::render_report(&report);
            if let Some(parent) = args
                .output
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
            {
                fs::create_dir_all(parent)
                    .with_context(|| format!("creating report directory {}", parent.display()))
                    .map_err(|err| {
                        CliCommandError::new(
                            CliExitCode::ExportFailed,
                            format!("report export failed: {err:#}"),
                        )
                    })?;
            }
            kdft_case::write_new_file_atomically(&args.output, rendered.html.as_bytes())
                .with_context(|| format!("writing report {}", args.output.display()))
                .map_err(|err| {
                    CliCommandError::new(
                        CliExitCode::ExportFailed,
                        format!("report export failed: {err:#}"),
                    )
                })?;
            let report_file_sha256 = kdft_case::sha256_hex(&fs::read(&args.output)?);
            kdft_case::record_report_export(
                &args.case,
                &args.output.to_string_lossy(),
                &rendered.content_prefix_sha256,
                &report_file_sha256,
            )?;
            let payload = serde_json::json!({
                "report": args.output,
                "folders": report.folders.len(),
                "content_prefix_sha256": rendered.content_prefix_sha256,
                "report_file_sha256": report_file_sha256
            });
            out.emit_human_or_structured(&payload, || {
                format!(
                    "Wrote report {} (file SHA-256 {report_file_sha256})",
                    args.output.display()
                )
            })?;
        }
    }
    Ok(CliExitCode::Success)
}
