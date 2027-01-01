#![forbid(unsafe_code)]

use crate::cli::{
    resolve_processor_selection, AddEvidenceArgs, EvidenceCommand, EvidencePathArgs,
    EvidenceVolumesArgs, GlobalOptionsArgs, ProcessEvidenceArgs,
};
use crate::output::exit_codes::{CliCommandError, CliExitCode};
use crate::output::format::{bound_diagnostic_text, OutputContext};
use crate::output::progress::{cli_progress_tracker, persist_failed_progress};
use crate::performance::plan::{
    apply_volume_selection, build_evidence_plan, format_evidence_plan_human,
};
use anyhow::{Context, Result};
use kdft_case::progress::{with_job_progress, JobProgressSnapshot, JobProgressState};
use kdft_case::{
    add_evidence, analyze_signatures, filesystem_entry_count, import_browser_history_for_family,
    list_evidence, AddEvidenceOptions, AnalyzeSignaturesOptions, BrowserDatabaseDetected,
    EvidenceKind, ImportBrowserHistoryOptions,
};
use kdft_desktop_core::processing::{VolumeInclusion, VolumeRole};
use kdft_desktop_core::{
    NativeCollectedTriageExportService, NativePerformanceExportService, NativeProcessingService,
    ProcessingPreset, ProcessorGroupSelection,
};
use serde::Serialize;

pub const MAX_VOLUME_DIAGNOSTIC_CHARS: usize = 512;

#[derive(Debug)]
pub enum AddEvidenceOutcome {
    Standard {
        evidence_id: i64,
        filesystem_entries: usize,
    },
    BrowserDatabase {
        detected_label: String,
        result: Box<kdft_case::BrowserHistoryImportResult>,
        value: serde_json::Value,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceVolumesReport {
    pub evidence_id: i64,
    pub source_kind: String,
    pub volume_count: usize,
    pub volumes: Vec<VolumeInclusion>,
}

pub fn cli_processor_selection(
    args: &ProcessEvidenceArgs,
) -> (ProcessingPreset, ProcessorGroupSelection) {
    resolve_processor_selection(
        args.preset,
        &args.processors,
        args.metadata_only,
        args.skip_emails,
        args.registry_full_tree,
    )
}

pub fn execute_add_evidence(args: &AddEvidenceArgs) -> Result<AddEvidenceOutcome> {
    let evidence_path = args.path.clone();
    let add_result = add_evidence(
        &args.case,
        AddEvidenceOptions {
            path: args.path.clone(),
            kind: EvidenceKind::parse(&args.kind)?,
            read_file_system_requested: args.read_file_system.unwrap_or(!args.no_read_file_system),
            notes: args.notes.clone(),
        },
    );
    match add_result {
        Ok(id) => {
            let filesystem_entries =
                usize::try_from(filesystem_entry_count(&args.case)?.max(0)).unwrap_or_default();
            Ok(AddEvidenceOutcome::Standard {
                evidence_id: id,
                filesystem_entries,
            })
        }
        Err(error) => {
            let Some(detected) = error.downcast_ref::<BrowserDatabaseDetected>() else {
                return Err(error);
            };
            let family = detected.family;
            let result = import_browser_history_for_family(
                &args.case,
                family,
                ImportBrowserHistoryOptions {
                    history_path: evidence_path,
                    max_visits: 0,
                    evidence_name: None,
                },
            )?;
            let mut value = serde_json::to_value(&result)?;
            let object = value
                .as_object_mut()
                .with_context(|| "browser history import result was not a JSON object")?;
            object.insert(
                "detected".to_string(),
                serde_json::Value::String(format!("{}_history_database", family.as_str())),
            );
            Ok(AddEvidenceOutcome::BrowserDatabase {
                detected_label: family.label().to_string(),
                result: Box::new(result),
                value,
            })
        }
    }
}

pub fn volume_role_human_label(role: VolumeRole) -> &'static str {
    match role {
        VolumeRole::PhysicalPartition => "physical partition",
        VolumeRole::LvmPhysicalVolume => "LVM2 physical-volume container",
        VolumeRole::LvmLogicalVolume => "LVM logical volume",
    }
}

/// Read-only partition discovery for a raw image or container on disk. No case
/// is opened, created, or modified, and the source is never written to.
pub fn execute_evidence_partitions(args: &EvidencePathArgs) -> Result<Vec<kdft_case::LiveVolume>> {
    let volumes = kdft_case::list_image_volumes(&args.path)?;
    anyhow::ensure!(
        !volumes.is_empty(),
        "No readable volume layout found in {}. Verify the image and segment set.",
        args.path.display()
    );
    Ok(volumes)
}

pub fn execute_evidence_volumes(args: &EvidenceVolumesArgs) -> Result<EvidenceVolumesReport> {
    let mut config = NativeProcessingService::inspect_evidence(&args.case, args.evidence_id, None)
        .map_err(|error| {
            anyhow::anyhow!(bound_diagnostic_text(
                &format!(
                    "Volume inspection unavailable for evidence {}: {error:#}",
                    args.evidence_id
                ),
                MAX_VOLUME_DIAGNOSTIC_CHARS,
            ))
        })?;
    for volume in &mut config.volumes {
        if let Some(lvm) = &mut volume.lvm {
            if let Some(warning) = &lvm.warning {
                lvm.warning = Some(bound_diagnostic_text(warning, MAX_VOLUME_DIAGNOSTIC_CHARS));
            }
        }
    }
    let volume_count = config.volumes.len();
    Ok(EvidenceVolumesReport {
        evidence_id: config.evidence_id,
        source_kind: config.source_kind,
        volume_count,
        volumes: config.volumes,
    })
}

pub fn format_evidence_volumes_human(report: &EvidenceVolumesReport) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Evidence #{} ({}): {} discovered volume(s)",
        report.evidence_id, report.source_kind, report.volume_count
    );
    if report.volumes.is_empty() {
        if report.source_kind == "image" {
            let _ = writeln!(out, "No partitions or LVM volumes were discovered.");
        } else {
            let _ = writeln!(
                out,
                "No disk partitions or LVM volumes (source kind '{}' is non-image evidence).",
                report.source_kind
            );
        }
        return out;
    }

    for volume in &report.volumes {
        let role = volume_role_human_label(volume.role);
        let partition_text = volume
            .partition_number_one_based
            .map(|n| format!("#{n}"))
            .unwrap_or_else(|| "none (whole image)".to_string());

        match volume.role {
            VolumeRole::LvmLogicalVolume => {
                let parent_part = volume
                    .partition_number_one_based
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| "unknown".to_string());
                let _ = writeln!(
                    out,
                    "Volume #{} | role: {} | parent partition: {} | name: {}",
                    volume.volume_index, role, parent_part, volume.name
                );
                let _ = writeln!(
                    out,
                    "  Filesystem: {} | Logical size: {} bytes",
                    volume.filesystem, volume.size_bytes
                );
                if let Some(lvm) = &volume.lvm {
                    if lvm.physical_volume_name.is_empty() {
                        let _ = writeln!(
                            out,
                            "  LVM: VG {} / LV {}",
                            lvm.volume_group_name, lvm.logical_volume_name
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "  LVM: VG {} / LV {} (PV {})",
                            lvm.volume_group_name,
                            lvm.logical_volume_name,
                            lvm.physical_volume_name
                        );
                    }
                    let _ = writeln!(
                        out,
                        "  Parent partition: {} | start 0x{:X} ({} bytes), size {} bytes",
                        parent_part,
                        lvm.parent_partition_start_offset,
                        lvm.parent_partition_start_offset,
                        lvm.parent_partition_size_bytes
                    );
                    let _ = writeln!(
                        out,
                        "  Browsable: {} | LVM reader supported: {}",
                        if volume.browsable { "yes" } else { "no" },
                        if lvm.reader_supported { "yes" } else { "no" }
                    );
                    if let Some(warning) = &lvm.warning {
                        let _ = writeln!(
                            out,
                            "  Warning: {}",
                            bound_diagnostic_text(warning, MAX_VOLUME_DIAGNOSTIC_CHARS)
                        );
                    }
                } else {
                    let _ = writeln!(
                        out,
                        "  Browsable: {}",
                        if volume.browsable { "yes" } else { "no" }
                    );
                }
                let _ = writeln!(
                    out,
                    "  Coordinates: Physical, filesystem-volume, and decoded-media offsets are unavailable for LVM logical bytes because exact LVM extent mapping is not proven."
                );
            }
            VolumeRole::LvmPhysicalVolume => {
                let _ = writeln!(
                    out,
                    "Volume #{} | role: {} | partition: {} | name: {}",
                    volume.volume_index, role, partition_text, volume.name
                );
                let _ = writeln!(
                    out,
                    "  Filesystem: {} | Logical size: {} bytes | Physical partition: start 0x{:X} ({} bytes), size {} bytes",
                    volume.filesystem,
                    volume.size_bytes,
                    volume.start_offset,
                    volume.start_offset,
                    volume.size_bytes
                );
                let _ = writeln!(
                    out,
                    "  Browsable: no (LVM2 physical-volume container; inspect its listed logical volumes)"
                );
            }
            VolumeRole::PhysicalPartition => {
                let _ = writeln!(
                    out,
                    "Volume #{} | role: {} | partition: {} | name: {}",
                    volume.volume_index, role, partition_text, volume.name
                );
                let range_label = if volume.partition_number_one_based.is_some() {
                    "Physical partition"
                } else {
                    "Whole-image range"
                };
                let _ = writeln!(
                    out,
                    "  Filesystem: {} | Logical size: {} bytes | {}: start 0x{:X} ({} bytes), size {} bytes",
                    volume.filesystem,
                    volume.size_bytes,
                    range_label,
                    volume.start_offset,
                    volume.start_offset,
                    volume.size_bytes
                );
                if volume.is_locked_bitlocker() {
                    let _ = writeln!(
                        out,
                        "  Access: locked (BitLocker volume is locked and unavailable)"
                    );
                } else if volume.is_bitlocker {
                    let _ = writeln!(
                        out,
                        "  Access: BitLocker (unlocked for session) | Browsable: {}",
                        if volume.browsable { "yes" } else { "no" }
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  Browsable: {}",
                        if volume.browsable { "yes" } else { "no" }
                    );
                }
                if volume.filesystem == "BTRFS" {
                    let _ = writeln!(
                        out,
                        "  Coordinates: Logical file offsets only; physical offsets are unavailable for Btrfs CoW, compressed, sparse, or fragmented extents."
                    );
                }
            }
        }
    }

    out
}

/// Keep the CLI's top-level process contract aligned with the UI: a partial
/// optional parser pass makes the *pipeline* partial even when the filesystem
/// inventory itself completed successfully.
pub fn apply_cli_pipeline_status(
    output: &mut serde_json::Value,
    stopped_at_examiner_limit: bool,
    completed_with_diagnostics: bool,
    progress: &JobProgressSnapshot,
) -> Result<()> {
    let object = output
        .as_object_mut()
        .context("process result serialized to a non-object")?;
    object.insert(
        "status".to_string(),
        serde_json::Value::String(
            if stopped_at_examiner_limit {
                "truncated"
            } else if completed_with_diagnostics {
                "completed_with_diagnostics"
            } else {
                "completed"
            }
            .to_string(),
        ),
    );
    object.insert(
        "truncated".to_string(),
        serde_json::Value::Bool(stopped_at_examiner_limit),
    );
    object.insert(
        "completed_with_diagnostics".to_string(),
        serde_json::Value::Bool(completed_with_diagnostics),
    );
    object.insert(
        "partial_artifact_coverage".to_string(),
        serde_json::Value::Bool(stopped_at_examiner_limit || completed_with_diagnostics),
    );
    object.insert(
        "progress".to_string(),
        serde_json::to_value(progress).context("serializing final process progress")?,
    );
    Ok(())
}

pub fn execute_process_evidence(
    args: &ProcessEvidenceArgs,
    output_ctx: &OutputContext,
) -> Result<(serde_json::Value, CliExitCode)> {
    let (preset, processors) = cli_processor_selection(args);
    let mut config = NativeProcessingService::inspect_evidence(&args.case, args.evidence_id, None)?;
    if output_ctx.non_interactive
        && preset != ProcessingPreset::CollectedTriage
        && config.source_kind != "collected_triage"
        && !args.rebuild_filesystem_snapshot
    {
        let existing_entries =
            kdft_case::filesystem_entry_count_for_evidence(&args.case, args.evidence_id)?;
        if existing_entries > 0 {
            return Err(CliCommandError::new(
                CliExitCode::InvalidArguments,
                format!(
                    "Evidence {} already has {} indexed filesystem entries; pass --rebuild-filesystem-snapshot to authorize replacing the existing snapshot in --non-interactive mode.",
                    args.evidence_id, existing_entries
                ),
            )
            .into());
        }
    }
    apply_volume_selection(
        &mut config.volumes,
        &args.volumes,
        args.all_browsable_volumes,
    )?;
    config.preset = preset;
    config.processors = processors.clone();
    config.max_entries = args.max_entries;

    let tracker = cli_progress_tracker(args.evidence_id, "process", output_ctx);
    let analyzed = with_job_progress(&tracker, || {
        NativeProcessingService::execute_analysis(&config, &tracker, None)
    });
    let result = match analyzed {
        Ok(result) => result,
        Err(error) => {
            tracker.record_error(None);
            tracker.finish(JobProgressState::Failed);
            persist_failed_progress(&args.case, &tracker);
            return Err(error);
        }
    };

    let csv_export = if let Some(export_dir) = args.export_csv_dir.as_ref() {
        if !result.cancelled {
            Some(
                NativeCollectedTriageExportService::export_bundle_csvs(
                    &args.case,
                    args.evidence_id,
                    export_dir,
                )
                .map_err(|err| {
                    CliCommandError::new(
                        CliExitCode::ExportFailed,
                        format!("collected triage CSV export failed: {err:#}"),
                    )
                })?,
            )
        } else {
            None
        }
    } else {
        None
    };

    let stopped_at_examiner_limit = result.truncated;
    let completed_with_diagnostics =
        !stopped_at_examiner_limit && (result.completed_with_diagnostics || result.partial);
    let final_progress = tracker.snapshot();
    let mut output = serde_json::json!({
        "job_id": result.job_id,
        "evidence_id": result.evidence_id,
        "entries_indexed": result.entries_indexed,
        "attempt_entries_indexed": result.attempt_entries_indexed,
        "replacement_committed": result.replacement_committed,
        "canonical_generation_preserved": result.canonical_generation_preserved,
        "retained_entry_count": result.retained_entry_count,
        "cancelled": result.cancelled,
        "terminal_state": format!("{:?}", result.terminal_state).to_ascii_lowercase(),
        "processing_preset": preset.as_str(),
        "processor_selection": processors,
        "stage_summaries": result.stage_summaries,
        "csv_export": csv_export,
    });
    apply_cli_pipeline_status(
        &mut output,
        stopped_at_examiner_limit,
        completed_with_diagnostics,
        &final_progress,
    )?;
    if result.cancelled {
        let object = output
            .as_object_mut()
            .context("process result serialized to a non-object")?;
        object.insert(
            "status".to_string(),
            serde_json::Value::String("cancelled".to_string()),
        );
    }

    let exit_code = if result.cancelled {
        CliExitCode::Cancelled
    } else if stopped_at_examiner_limit || completed_with_diagnostics {
        CliExitCode::SuccessWithDiagnostics
    } else {
        CliExitCode::Success
    };
    Ok((output, exit_code))
}

pub fn run(global: &GlobalOptionsArgs, command: EvidenceCommand) -> Result<CliExitCode> {
    match command {
        EvidenceCommand::Add(args) => {
            let out = OutputContext::resolve(global, args.json);
            match execute_add_evidence(&args)? {
                AddEvidenceOutcome::Standard {
                    evidence_id,
                    filesystem_entries,
                } => {
                    let payload = serde_json::json!({
                        "evidence_id": evidence_id,
                        "filesystem_entries": filesystem_entries,
                        "indexed": false
                    });
                    out.emit_human_or_structured(&payload, || {
                        format!("Attached evidence source {evidence_id}; no indexing was run.")
                    })?;
                }
                AddEvidenceOutcome::BrowserDatabase {
                    detected_label,
                    result,
                    value,
                } => {
                    out.emit_human_or_structured(&value, || {
                        format!(
                            "Detected {detected_label} history database at {} - parsed {} records ({} visits).\n{result:#?}",
                            args.path.display(),
                            result.entries_indexed,
                            result.visits_indexed,
                        )
                    })?;
                }
            }
            Ok(CliExitCode::Success)
        }
        EvidenceCommand::Plan(args) => {
            let out = OutputContext::resolve(global, args.json);
            let plan = build_evidence_plan(&args)?;
            out.emit_human_or_structured(&plan, || format_evidence_plan_human(&plan))?;
            Ok(CliExitCode::Success)
        }
        EvidenceCommand::Process(args) => {
            let out = OutputContext::resolve(global, args.json);
            let (output, exit_code) = execute_process_evidence(&args, &out)?;
            out.emit_value(&output)?;
            Ok(exit_code)
        }
        EvidenceCommand::SignatureAnalysis(args) => {
            let out = OutputContext::resolve(global, args.json);
            let tracker = cli_progress_tracker(args.evidence_id.unwrap_or(0), "analyze", &out);
            tracker.start_stage("File signature analysis", 1, Some(2), "files", None);
            if let Some(evidence_id) = args.evidence_id {
                tracker.set_evidence_id(evidence_id);
            }
            let analyzed = with_job_progress(&tracker, || {
                analyze_signatures(
                    &args.case,
                    AnalyzeSignaturesOptions {
                        evidence_id: args.evidence_id,
                        max_entries: args.max_entries,
                    },
                )
            });
            let result = match analyzed {
                Ok(result) => result,
                Err(error) => {
                    tracker.record_error(None);
                    tracker.finish(JobProgressState::Failed);
                    persist_failed_progress(&args.case, &tracker);
                    return Err(error);
                }
            };
            tracker.start_stage("Finalization", 2, Some(2), "steps", Some(1));
            tracker.advance(1, Some("Analysis results committed".to_string()));
            tracker.finish(if args.max_entries > 0 && result.truncated {
                JobProgressState::Truncated
            } else if result.truncated {
                JobProgressState::CompleteWithDiagnostics
            } else {
                JobProgressState::Complete
            });
            kdft_case::record_job_progress_summary(&args.case, result.job_id, &tracker.snapshot())?;
            out.emit_value(&result)?;
            Ok(if result.truncated {
                CliExitCode::SuccessWithDiagnostics
            } else {
                CliExitCode::Success
            })
        }
        EvidenceCommand::List(args) => {
            let out = OutputContext::resolve(global, args.json);
            let evidence = list_evidence(&args.case)?;
            out.emit_value(&evidence)?;
            Ok(CliExitCode::Success)
        }
        EvidenceCommand::Volumes(args) => {
            let out = OutputContext::resolve(global, args.json);
            let report = execute_evidence_volumes(&args)?;
            out.emit_human_or_structured(&report, || format_evidence_volumes_human(&report))?;
            Ok(CliExitCode::Success)
        }
        EvidenceCommand::Partitions(args) => {
            let out = OutputContext::resolve(global, args.json);
            let volumes = execute_evidence_partitions(&args)?;
            out.emit_value(&volumes)?;
            Ok(CliExitCode::Success)
        }
        EvidenceCommand::Inspect(args) => {
            let out = OutputContext::resolve(global, args.json);
            let report = kdft_case::inspect_image_disk(&args.path)?;
            out.emit_value(&report)?;
            Ok(CliExitCode::Success)
        }
        EvidenceCommand::PerfSummary(args) => {
            let out = OutputContext::resolve(global, args.json);
            let summary =
                NativePerformanceExportService::summarize_job_performance(&args.case, args.job_id)?;
            if let Some(json_dest) = args.export_json.as_ref() {
                NativePerformanceExportService::export_job_performance_json(
                    &args.case,
                    Some(summary.job_id),
                    json_dest,
                )
                .map_err(|err| {
                    CliCommandError::new(
                        CliExitCode::ExportFailed,
                        format!("performance JSON export failed: {err:#}"),
                    )
                })?;
            }
            if let Some(csv_dest) = args.export_csv.as_ref() {
                NativePerformanceExportService::export_job_performance_csv(
                    &args.case,
                    Some(summary.job_id),
                    csv_dest,
                )
                .map_err(|err| {
                    CliCommandError::new(
                        CliExitCode::ExportFailed,
                        format!("performance CSV export failed: {err:#}"),
                    )
                })?;
            }
            out.emit_human_or_structured(&summary, || {
                use std::fmt::Write as _;
                let mut text = String::new();
                let _ = writeln!(
                    text,
                    "Job #{} ({}, preset={}, status={}): {} stages, elapsed={}ms, discovered={}, completed={}, partial={}, failed={}, skipped={}, rows={}, bytes_read={}",
                    summary.job_id,
                    summary.evidence_name,
                    summary.preset_name.as_deref().unwrap_or("-"),
                    summary.status,
                    summary.stages.len(),
                    summary.total_elapsed_ms,
                    summary.total_candidates_discovered,
                    summary.total_candidates_completed,
                    summary.total_candidates_partial,
                    summary.total_candidates_failed,
                    summary.total_candidates_skipped,
                    summary.total_rows_produced,
                    summary.total_bytes_read,
                );
                for stage in &summary.stages {
                    let _ = writeln!(
                        text,
                        "  Stage #{} {}: status={}, elapsed={}ms, disc={}, comp={}, part={}, fail={}, skip={}, rows={}, bytes={}, class={}, stall={}",
                        stage.stage_index,
                        stage.processor_name,
                        stage.status,
                        stage.elapsed_ms,
                        stage.candidates_discovered,
                        stage.candidates_completed,
                        stage.candidates_partial,
                        stage.candidates_failed,
                        stage.candidates_skipped,
                        stage.rows_produced,
                        stage.bytes_read,
                        stage.blocking_candidate_class.as_deref().unwrap_or("-"),
                        stage.stall_status,
                    );
                }
                text
            })?;
            Ok(CliExitCode::Success)
        }
    }
}
