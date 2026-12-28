#![forbid(unsafe_code)]

use crate::cli::{CaseCommand, GlobalOptionsArgs};
use crate::output::exit_codes::CliExitCode;
use crate::output::format::OutputContext;
use anyhow::Result;
use kdft_case::{case_info, create_case, CreateCaseOptions};

pub fn run(global: &GlobalOptionsArgs, command: CaseCommand) -> Result<CliExitCode> {
    match command {
        CaseCommand::Create(args) => {
            let args = *args;
            let out = OutputContext::resolve(global, args.json);
            let id = create_case(
                &args.case,
                CreateCaseOptions {
                    name: args.name,
                    examiner_name: args.examiner,
                    case_number: args.case_number,
                    case_type: args.case_type,
                    description: args.description,
                    default_export_folder: args.default_export_folder,
                    temporary_folder: args.temporary_folder,
                    index_folder: args.index_folder,
                },
            )?;
            let payload = serde_json::json!({ "case_id": id, "case": args.case });
            out.emit_human_or_structured(&payload, || {
                format!("Created case {} at {}", id, args.case.display())
            })?;
            Ok(CliExitCode::Success)
        }
        CaseCommand::Info(args) => {
            let out = OutputContext::resolve(global, args.json);
            let info = case_info(&args.case)?;
            out.emit_value(&info)?;
            Ok(CliExitCode::Success)
        }
    }
}
