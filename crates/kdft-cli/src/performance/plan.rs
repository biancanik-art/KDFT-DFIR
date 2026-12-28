#![forbid(unsafe_code)]

//! Shared read-only processing plan builder (`kdft evidence plan`).
//!
//! Resolves preset, processor selection, volume selection, and deduplicated
//! physical targets over the exact shared `NativeProcessingService`,
//! `ProcessingPreset`, and `ProcessorGroupSelection` engine models.

use crate::cli::{resolve_processor_selection, EvidencePlanArgs};
use crate::output::format::bound_diagnostic_text;
use anyhow::{bail, Result};
use kdft_case::filesystem_entry_count_for_evidence;
use kdft_desktop_core::processing::{VolumeInclusion, VolumeRole};
use kdft_desktop_core::{
    NativeProcessingService, ProcessingPreset, ProcessorGroupSelection, PROCESSOR_CATALOG,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::Path;

const MAX_PLAN_PATH_CHARS: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct DeduplicatedPhysicalTarget {
    pub partition_number_one_based: Option<usize>,
    pub start_offset: u64,
    pub size_bytes: u64,
    pub target_role: String,
    pub source_volume_indices: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessorPlanEntry {
    pub id: &'static str,
    pub label: &'static str,
    pub status: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceProcessingPlan {
    pub schema_version: &'static str,
    pub read_only: bool,
    pub evidence_id: i64,
    pub evidence_name: String,
    pub evidence_type: String,
    pub source_path_bounded: String,
    pub preset: String,
    pub preset_label: String,
    pub discovered_volume_count: usize,
    pub discovered_volumes: Vec<VolumeInclusion>,
    pub selected_volume_indices: Vec<usize>,
    pub deduplicated_physical_targets: Vec<DeduplicatedPhysicalTarget>,
    pub enabled_processors: Vec<ProcessorPlanEntry>,
    pub skipped_processors: Vec<ProcessorPlanEntry>,
    pub unsupported_processors: Vec<ProcessorPlanEntry>,
    pub processor_selection: ProcessorGroupSelection,
    pub filesystem_indexing_will_run: bool,
    pub existing_snapshot_entries: u64,
    pub snapshot_behavior: String,
    pub content_capture_runs: bool,
    pub whole_file_hashing_runs: bool,
    pub evidence_hashing_runs: bool,
    pub carving_runs: bool,
    pub estimated_candidate_scope: String,
    pub known_limitations: Vec<String>,
}

/// Applies explicit CLI volume selection flags onto inspected volumes.
/// Returns an error if an invalid volume index is supplied.
pub fn apply_volume_selection(
    volumes: &mut [VolumeInclusion],
    selected: &[usize],
    all_browsable: bool,
) -> Result<()> {
    if selected.is_empty() && !all_browsable {
        return Ok(());
    }
    if all_browsable {
        for v in volumes.iter_mut() {
            v.included = v.browsable && !v.is_locked_bitlocker();
        }
        return Ok(());
    }
    let known: BTreeSet<usize> = volumes.iter().map(|v| v.volume_index).collect();
    for idx in selected {
        if !known.contains(idx) {
            bail!(
                "invalid volume index {idx}; discovered indices are {:?}",
                known
            );
        }
    }
    let chosen: BTreeSet<usize> = selected.iter().copied().collect();
    for v in volumes.iter_mut() {
        v.included = chosen.contains(&v.volume_index);
    }
    Ok(())
}

/// Deduplicates selected volumes into physical processing targets so selecting
/// multiple LVM logical volumes on the same physical volume never produces
/// duplicate physical partition scans.
pub fn deduplicate_physical_targets(
    volumes: &[VolumeInclusion],
) -> Vec<DeduplicatedPhysicalTarget> {
    let mut targets: Vec<DeduplicatedPhysicalTarget> = Vec::new();
    for v in volumes
        .iter()
        .filter(|v| v.included && !v.is_locked_bitlocker())
    {
        let (start_offset, size_bytes, target_role) = if let Some(lvm) = &v.lvm {
            (
                lvm.parent_partition_start_offset,
                lvm.parent_partition_size_bytes,
                "lvm2_parent_physical_volume".to_string(),
            )
        } else {
            let role = match v.role {
                VolumeRole::PhysicalPartition => "physical_partition",
                VolumeRole::LvmPhysicalVolume => "lvm2_physical_volume",
                VolumeRole::LvmLogicalVolume => "lvm2_parent_physical_volume",
            };
            (v.start_offset, v.size_bytes, role.to_string())
        };

        if let Some(existing) = targets
            .iter_mut()
            .find(|t| t.start_offset == start_offset && t.size_bytes == size_bytes)
        {
            existing.source_volume_indices.push(v.volume_index);
        } else {
            targets.push(DeduplicatedPhysicalTarget {
                partition_number_one_based: v.partition_number_one_based,
                start_offset,
                size_bytes,
                target_role,
                source_volume_indices: vec![v.volume_index],
            });
        }
    }
    targets
}

fn read_existing_entry_count(case_path: &Path, evidence_id: i64) -> Result<u64> {
    filesystem_entry_count_for_evidence(case_path, evidence_id)
}

pub fn build_evidence_plan(args: &EvidencePlanArgs) -> Result<EvidenceProcessingPlan> {
    let (preset, processors) = resolve_processor_selection(
        args.preset,
        &args.processors,
        args.metadata_only,
        args.skip_emails,
        args.registry_full_tree,
    );
    let mut config = NativeProcessingService::inspect_evidence(&args.case, args.evidence_id, None)?;
    apply_volume_selection(
        &mut config.volumes,
        &args.volumes,
        args.all_browsable_volumes,
    )?;

    let existing_snapshot_entries = read_existing_entry_count(&args.case, args.evidence_id)?;
    let is_collected_triage =
        preset == ProcessingPreset::CollectedTriage || config.source_kind == "collected_triage";
    let filesystem_indexing_will_run = !is_collected_triage && processors.filesystem_metadata;
    let snapshot_behavior = if is_collected_triage {
        "collected_triage_manifest (skips full disk filesystem inventory)".to_string()
    } else if existing_snapshot_entries == 0 {
        "build_initial_snapshot".to_string()
    } else if args.rebuild_filesystem_snapshot {
        "rebuild_filesystem_snapshot (explicitly authorized)".to_string()
    } else {
        "retain_or_update_existing_snapshot (existing canonical entries preserved unless explicitly rebuilt)"
            .to_string()
    };

    let selected_volume_indices: Vec<usize> = config
        .volumes
        .iter()
        .filter(|v| v.included)
        .map(|v| v.volume_index)
        .collect();
    let deduplicated_physical_targets = deduplicate_physical_targets(&config.volumes);

    let mut enabled_processors = Vec::new();
    let mut skipped_processors = Vec::new();

    if is_collected_triage {
        enabled_processors.push(ProcessorPlanEntry {
            id: "collected_triage_manifest",
            label: "Collected Triage Candidate Discovery",
            status: "enabled",
            reason: "bounded discovery for KAPE/Binalyze collected triage bundle".to_string(),
        });
        skipped_processors.push(ProcessorPlanEntry {
            id: "filesystem_inventory",
            label: "Filesystem Metadata Inventory",
            status: "skipped",
            reason: "collected_triage skips full disk filesystem walk and raw-sector work"
                .to_string(),
        });
    }

    let mut push_proc =
        |id: &'static str, label: &'static str, enabled: bool, skip_reason: &str| {
            if enabled {
                enabled_processors.push(ProcessorPlanEntry {
                    id,
                    label,
                    status: "enabled",
                    reason: format!("selected by preset '{}'", preset.as_str()),
                });
            } else {
                skipped_processors.push(ProcessorPlanEntry {
                    id,
                    label,
                    status: "skipped",
                    reason: skip_reason.to_string(),
                });
            }
        };

    if !is_collected_triage {
        push_proc(
            "filesystem_inventory",
            "Filesystem Metadata Inventory",
            processors.filesystem_metadata,
            "disabled in selection",
        );
    }

    push_proc(
        "deleted_recovery_metadata",
        "Deleted & Recovery Metadata",
        processors.deleted_recovery_metadata && !is_collected_triage,
        if is_collected_triage {
            "not applicable to collected triage folders"
        } else {
            "disabled by selected preset/options"
        },
    );
    push_proc(
        "windows_registry",
        "Windows Registry (Targeted Artifacts)",
        processors.windows_registry,
        "omitted by selected preset/options",
    );
    push_proc(
        "registry_full_tree",
        "Windows Registry (Full Tree Materialization)",
        processors.registry_full_tree,
        "deferred unless --registry-full-tree is explicitly requested",
    );
    push_proc(
        "windows_event_logs",
        "Windows Event Logs (EVTX)",
        processors.windows_event_logs,
        "omitted by selected preset/options",
    );
    push_proc(
        "prefetch",
        "Windows Prefetch",
        processors.prefetch,
        "omitted by selected preset/options",
    );
    push_proc(
        "lnk_jump_lists",
        "LNK & Jump Lists",
        processors.lnk_jump_lists,
        "omitted by selected preset/options",
    );
    push_proc(
        "scheduled_tasks",
        "Scheduled Tasks",
        processors.scheduled_tasks,
        "omitted by selected preset/options",
    );
    push_proc(
        "srum_network",
        "SRUM & Network",
        processors.srum_network,
        "omitted by selected preset/options",
    );
    push_proc(
        "browser_activity",
        "Web Browsers (History & Cache)",
        processors.browser_activity,
        "omitted by selected preset/options",
    );
    push_proc(
        "accounts_identity",
        "Accounts & Identity",
        processors.accounts_identity,
        "omitted by selected preset/options",
    );
    push_proc(
        "linux_system_artifacts",
        "Linux System, Audit, Auth, Package & Shell Logs",
        processors.linux_system_artifacts,
        "omitted by selected preset/options",
    );
    push_proc(
        "aws_cloud_artifacts",
        "AWS CloudTrail, GuardDuty, VPC Flow & Profiles (Secret-Withheld)",
        processors.aws_cloud_artifacts,
        "omitted by selected preset/options",
    );
    push_proc(
        "office_documents",
        "Documents & Office Text Extraction",
        processors.office_documents,
        "omitted by selected preset/options (expensive full-content pass)",
    );
    push_proc(
        "archives_containers",
        "Archives & Containers (ZIP)",
        processors.archives_containers,
        "omitted by selected preset/options (expensive archive expansion)",
    );
    push_proc(
        "email",
        "Email & Mailboxes (RFC-822 / PST)",
        processors.email,
        "omitted by selected preset/options",
    );
    push_proc(
        "hashing_content_capture",
        "Content-Head Capture (4 KiB/file)",
        processors.hashing_content_capture && !is_collected_triage,
        "omitted by selected preset/options",
    );

    // Reserved catalog groups with no engine stage are disclosed here,
    // generated from the shared catalog so they can never silently vanish
    // from the plan when the catalog changes.
    let mut unsupported_processors: Vec<ProcessorPlanEntry> = PROCESSOR_CATALOG
        .iter()
        .filter(|entry| !entry.implemented)
        .map(|entry| ProcessorPlanEntry {
            id: entry.plan_id,
            label: entry.label,
            status: "unsupported",
            reason: "not implemented in this build; no engine stage exists for this group"
                .to_string(),
        })
        .collect();
    unsupported_processors.extend([
        ProcessorPlanEntry {
            id: "sqlite_arbitrary_recovery",
            label: "Arbitrary SQLite Schema Recovery",
            status: "unsupported",
            reason: "generic arbitrary SQLite database carving/recovery is not implemented"
                .to_string(),
        },
        ProcessorPlanEntry {
            id: "linux_binary_logs",
            label: "Binary Linux wtmp/btmp/lastlog and systemd .journal",
            status: "unsupported",
            reason: "detected and recorded as explicit linux_unsupported_source diagnostics; binary decoding deferred"
                .to_string(),
        },
        ProcessorPlanEntry {
            id: "registry_dirty_log_replay",
            label: "Windows Registry Transaction Log Replay (.LOG1/.LOG2)",
            status: "unsupported",
            reason: "transaction logs are cataloged truthfully; allocated hive state is parsed without dirty-log replay"
                .to_string(),
        },
    ]);

    let estimated_candidate_scope = if is_collected_triage {
        "bounded triage candidate manifest (KAPE/Binalyze layout discovery)".to_string()
    } else if preset == ProcessingPreset::IncidentResponseTriage {
        format!(
            "targeted high-value Windows/Linux/AWS paths ({} existing indexed entries in case)",
            existing_snapshot_entries
        )
    } else if config.source_kind == "image" {
        format!(
            "{} selected volume(s) across {} deduplicated physical target(s) ({} existing indexed entries)",
            selected_volume_indices.len(),
            deduplicated_physical_targets.len(),
            existing_snapshot_entries
        )
    } else {
        format!(
            "all files under {} source ({} existing indexed entries)",
            config.source_kind, existing_snapshot_entries
        )
    };

    let mut known_limitations = vec![
        "Evidence is accessed strictly read-only and all processing remains local.".to_string(),
        "AWS credentials and BitLocker recovery keys are never printed, logged, or persisted."
            .to_string(),
        "Traditional BSD syslog and local package timestamps without year/timezone remain raw timestamps rather than fabricated UTC."
            .to_string(),
    ];
    if config
        .volumes
        .iter()
        .any(|v| v.role == VolumeRole::LvmLogicalVolume)
    {
        known_limitations.push(
            "LVM logical volumes expose logical file offsets only; physical/decoded-media offsets remain unavailable unless exact LVM2 extents are proven."
                .to_string(),
        );
    }
    if config.volumes.iter().any(|v| v.filesystem == "BTRFS") {
        known_limitations.push(
            "Single-device Btrfs exposes logical offsets only; multi-device Btrfs pools are explicitly refused."
                .to_string(),
        );
    }
    if config.volumes.iter().any(|v| v.is_locked_bitlocker()) {
        known_limitations.push(
            "Locked BitLocker volumes cannot be read without a memory-only unlock session and are excluded."
                .to_string(),
        );
    }

    let evidence_name = Path::new(&config.evidence_path)
        .file_name()
        .and_then(|v| v.to_str())
        .filter(|v| !v.is_empty())
        .map(String::from)
        .unwrap_or_else(|| config.evidence_path.clone());

    Ok(EvidenceProcessingPlan {
        schema_version: "kdft.processing-plan.v1",
        read_only: true,
        evidence_id: config.evidence_id,
        evidence_name,
        evidence_type: config.source_kind,
        source_path_bounded: bound_diagnostic_text(&config.evidence_path, MAX_PLAN_PATH_CHARS),
        preset: preset.as_str().to_string(),
        preset_label: preset.label().to_string(),
        discovered_volume_count: config.volumes.len(),
        discovered_volumes: config.volumes,
        selected_volume_indices,
        deduplicated_physical_targets,
        enabled_processors,
        skipped_processors,
        unsupported_processors,
        processor_selection: processors.clone(),
        filesystem_indexing_will_run,
        existing_snapshot_entries,
        snapshot_behavior,
        content_capture_runs: processors.hashing_content_capture && !is_collected_triage,
        whole_file_hashing_runs: false,
        evidence_hashing_runs: false,
        carving_runs: false,
        estimated_candidate_scope,
        known_limitations,
    })
}

pub fn format_evidence_plan_human(plan: &EvidenceProcessingPlan) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Processing Plan (read-only) — Evidence #{} ({})",
        plan.evidence_id, plan.evidence_name
    );
    let _ = writeln!(
        out,
        "  Evidence type: {} | Source: {}",
        plan.evidence_type, plan.source_path_bounded
    );
    let _ = writeln!(out, "  Preset: {} ({})", plan.preset_label, plan.preset);
    let _ = writeln!(
        out,
        "  Filesystem indexing: {} | Snapshot: {} (existing entries: {})",
        if plan.filesystem_indexing_will_run {
            "yes"
        } else {
            "no"
        },
        plan.snapshot_behavior,
        plan.existing_snapshot_entries
    );
    let _ = writeln!(
        out,
        "  Content capture: {} | Whole-file hashing: {} | Evidence hashing: {} | Carving: {}",
        if plan.content_capture_runs {
            "yes"
        } else {
            "no"
        },
        if plan.whole_file_hashing_runs {
            "yes"
        } else {
            "no"
        },
        if plan.evidence_hashing_runs {
            "yes"
        } else {
            "no"
        },
        if plan.carving_runs { "yes" } else { "no" }
    );
    let _ = writeln!(out, "  Candidate scope: {}", plan.estimated_candidate_scope);

    if !plan.discovered_volumes.is_empty() {
        let _ = writeln!(
            out,
            "  Volumes ({} discovered, {} selected, {} deduplicated physical target(s)):",
            plan.discovered_volume_count,
            plan.selected_volume_indices.len(),
            plan.deduplicated_physical_targets.len()
        );
        for v in &plan.discovered_volumes {
            let role = match v.role {
                VolumeRole::PhysicalPartition => "physical partition",
                VolumeRole::LvmPhysicalVolume => "LVM2 physical-volume container",
                VolumeRole::LvmLogicalVolume => "LVM logical volume",
            };
            let sel = if v.included { "selected" } else { "excluded" };
            let _ = writeln!(
                out,
                "    - Volume #{} [{}] | {} | fs={} | size={} bytes | name={}",
                v.volume_index, sel, role, v.filesystem, v.size_bytes, v.name
            );
        }
        for t in &plan.deduplicated_physical_targets {
            let _ = writeln!(
                out,
                "    * Physical target ({}) start=0x{:X} size={} bytes <- volumes {:?}",
                t.target_role, t.start_offset, t.size_bytes, t.source_volume_indices
            );
        }
    }

    let _ = writeln!(
        out,
        "  Enabled processors ({}):",
        plan.enabled_processors.len()
    );
    for p in &plan.enabled_processors {
        let _ = writeln!(out, "    + {} ({})", p.label, p.id);
    }
    let _ = writeln!(
        out,
        "  Skipped processors ({}):",
        plan.skipped_processors.len()
    );
    for p in &plan.skipped_processors {
        let _ = writeln!(out, "    - {} ({}): {}", p.label, p.id, p.reason);
    }
    let _ = writeln!(
        out,
        "  Unsupported capabilities ({}):",
        plan.unsupported_processors.len()
    );
    for p in &plan.unsupported_processors {
        let _ = writeln!(out, "    ! {} ({}): {}", p.label, p.id, p.reason);
    }
    let _ = writeln!(out, "  Known limitations:");
    for lim in &plan.known_limitations {
        let _ = writeln!(out, "    * {lim}");
    }
    out
}
