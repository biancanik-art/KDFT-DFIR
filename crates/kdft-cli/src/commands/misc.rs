#![forbid(unsafe_code)]

use crate::cli::{
    CorpusCommand, GlobalOptionsArgs, HistoryCommand, OptionsCommand, ResourcesCommand,
};
use crate::output::exit_codes::{CliCommandError, CliExitCode};
use crate::output::format::OutputContext;
use anyhow::Result;
use kdft_case::corpus::validate_corpus_manifest;
use kdft_case::{
    global_options, import_browser_history, list_installed_resources, update_global_options,
    GlobalOptionPathUpdate, ImportBrowserHistoryOptions, UpdateGlobalOptions,
};
use std::path::PathBuf;

pub fn run_options(global: &GlobalOptionsArgs, command: OptionsCommand) -> Result<CliExitCode> {
    match command {
        OptionsCommand::Get(args) => {
            let out = OutputContext::resolve(global, args.json);
            let options = global_options(&args.case)?;
            out.emit_value(&options)?;
        }
        OptionsCommand::Set(args) => {
            let out = OutputContext::resolve(global, args.json);
            let options = update_global_options(
                &args.case,
                UpdateGlobalOptions {
                    config_root: path_update(
                        args.config_root,
                        args.clear_config_root,
                        "config-root",
                    )?,
                    evidence_library_root: path_update(
                        args.evidence_library_root,
                        args.clear_evidence_library_root,
                        "evidence-library-root",
                    )?,
                    default_storage_root: path_update(
                        args.default_storage_root,
                        args.clear_default_storage_root,
                        "default-storage-root",
                    )?,
                },
            )?;
            out.emit_value(&options)?;
        }
    }
    Ok(CliExitCode::Success)
}

pub fn run_resources(global: &GlobalOptionsArgs, command: ResourcesCommand) -> Result<CliExitCode> {
    match command {
        ResourcesCommand::List(args) => {
            let out = OutputContext::resolve(global, args.json);
            let resources = list_installed_resources(&args.case)?;
            out.emit_value(&resources)?;
        }
    }
    Ok(CliExitCode::Success)
}

pub fn run_history(global: &GlobalOptionsArgs, command: HistoryCommand) -> Result<CliExitCode> {
    match command {
        HistoryCommand::Import(args) => {
            let out = OutputContext::resolve(global, args.json);
            let result = import_browser_history(
                &args.case,
                ImportBrowserHistoryOptions {
                    history_path: args.path,
                    max_visits: args.max_visits,
                    evidence_name: args.name,
                },
            )?;
            out.emit_value(&result)?;
        }
    }
    Ok(CliExitCode::Success)
}

pub fn run_corpus(global: &GlobalOptionsArgs, command: CorpusCommand) -> Result<CliExitCode> {
    match command {
        CorpusCommand::Validate(args) => {
            let out = OutputContext::resolve(global, args.json);
            let report = validate_corpus_manifest(&args.manifest);
            out.emit_human_or_structured(&report, || {
                let mut text = report.to_human_string();
                if !report.structural_errors.is_empty() {
                    text.push_str("\nStructural errors:\n");
                    for error in &report.structural_errors {
                        text.push_str(&format!("- {error}\n"));
                    }
                }
                text
            })?;
            if !report.passed {
                return Err(CliCommandError::new(
                    CliExitCode::IntegrityVerificationFailed,
                    format!(
                        "golden corpus validation did not pass ({})",
                        report.status.as_str()
                    ),
                )
                .into());
            }
        }
    }
    Ok(CliExitCode::Success)
}

fn path_update(
    value: Option<PathBuf>,
    clear: bool,
    field: &str,
) -> Result<Option<GlobalOptionPathUpdate>> {
    match (value, clear) {
        (Some(_), true) => anyhow::bail!("--{field} conflicts with --clear-{field}"),
        (Some(value), false) => Ok(Some(GlobalOptionPathUpdate::Set(value))),
        (None, true) => Ok(Some(GlobalOptionPathUpdate::Clear)),
        (None, false) => Ok(None),
    }
}
