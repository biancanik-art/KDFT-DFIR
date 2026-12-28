#![forbid(unsafe_code)]

//! Enhanced native processing configuration and multi-stage execution.
//!
//! Exposes real forensic processors with presets, per-volume inclusion,
//! truthful cancellation, and multi-stage progress reporting.

use crate::unlock::{TransientUnlockManager, BITLOCKER_LOCKED_FILESYSTEM};
use anyhow::{anyhow, bail, Context, Result};
use kdft_case::progress::{JobProgressState, JobProgressTracker};
use kdft_case::{
    active_case_id,
    linux_cloud_artifacts::{parse_linux_cloud_artifacts, LinuxCloudArtifactFilter},
    list_image_volumes, parse_archive_artifacts, parse_document_artifacts,
    parse_embedded_mailboxes, parse_identity_artifacts,
    windows_artifacts::{
        parse_windows_artifacts_with_bitlocker_and_filter, parse_windows_artifacts_with_filter,
        WindowsArtifactFilter,
    },
    windows_registry_artifacts::{
        parse_windows_registry_artifacts_scoped,
        parse_windows_registry_artifacts_with_bitlocker_scoped, RegistryProcessingScope,
    },
    ProcessEvidenceOptions, ProcessingProfile,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Formal processing job lifecycle and terminal states across core and UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProcessingJobState {
    Queued,
    Running,
    CancelRequested,
    Canceled,
    Complete,
    CompleteWithWarnings,
    Partial,
    Failed,
    Interrupted,
}

impl ProcessingJobState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Running => "Running",
            Self::CancelRequested => "Cancel Requested",
            Self::Canceled => "Canceled",
            Self::Complete => "Complete",
            Self::CompleteWithWarnings => "Complete (with warnings)",
            Self::Partial => "Partial",
            Self::Failed => "Failed",
            Self::Interrupted => "Interrupted",
        }
    }

    pub fn from_status_str(status: &str) -> Self {
        match status.trim().to_lowercase().as_str() {
            "queued" => Self::Queued,
            "running" | "active" => Self::Running,
            "cancelrequested" | "cancel_requested" => Self::CancelRequested,
            "canceled" | "cancelled" => Self::Canceled,
            "complete" | "completed" | "success" => Self::Complete,
            "completewithwarnings"
            | "complete_with_warnings"
            | "completewithdiagnostics"
            | "complete_with_diagnostics" => Self::CompleteWithWarnings,
            "partial" | "truncated" => Self::Partial,
            "failed" | "error" => Self::Failed,
            "interrupted" => Self::Interrupted,
            _ => Self::Partial,
        }
    }
}

/// Persisted individual processor execution stage within a job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessorExecutionRecord {
    pub id: i64,
    pub job_id: i64,
    pub processor_name: String,
    pub stage_index: u32,
    pub status: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub items_discovered: usize,
    pub items_indexed: usize,
    pub diagnostics_json: Option<String>,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub candidates_completed: usize,
    #[serde(default)]
    pub candidates_partial: usize,
    #[serde(default)]
    pub candidates_failed: usize,
    #[serde(default)]
    pub candidates_skipped: usize,
    #[serde(default)]
    pub rows_produced: usize,
    #[serde(default)]
    pub bytes_read: u64,
    #[serde(default)]
    pub current_rate_per_sec: Option<f64>,
    #[serde(default)]
    pub last_terminal_progress_at: Option<String>,
    #[serde(default)]
    pub blocking_candidate_class: Option<String>,
    #[serde(default)]
    pub stall_status: String,
}

/// Persisted execution record of a processing job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessingJobRecord {
    pub id: i64,
    pub evidence_id: i64,
    pub evidence_name: String,
    pub job_type: String,
    pub status: ProcessingJobState,
    pub raw_status: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub error: Option<String>,
    pub stage_executions: Vec<ProcessorExecutionRecord>,
}

/// Verifiable coverage projection for each forensic processor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessorCoverageRecord {
    pub group_name: String,
    pub scope: String,
    pub status: String,
    pub count: usize,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ProcessingPreset {
    #[default]
    FullForensicAnalysis,
    IncidentResponseTriage,
    CollectedTriage,
    FilesystemMetadataOnly,
    Custom,
}

impl ProcessingPreset {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FullForensicAnalysis => "Full forensic analysis",
            Self::IncidentResponseTriage => "Incident-response triage",
            Self::CollectedTriage => "Collected Triage",
            Self::FilesystemMetadataOnly => "Filesystem metadata only",
            Self::Custom => "Custom",
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FullForensicAnalysis => "full_forensic",
            Self::IncidentResponseTriage => "ir_triage",
            Self::CollectedTriage => "collected_triage",
            Self::FilesystemMetadataOnly => "filesystem_metadata_only",
            Self::Custom => "custom",
        }
    }

    /// Examiner-facing scope disclosure. These descriptions deliberately
    /// avoid promising a duration: image layout, source counts, read latency,
    /// and damaged artifacts dominate wall-clock time.
    pub fn scope_summary(&self) -> &'static str {
        match self {
            Self::FullForensicAnalysis => {
                "All implemented artifact modules, including mail, documents, archives, and bounded 4 KiB content-head capture."
            }
            Self::IncidentResponseTriage => {
                "Targeted allocated-file inventory plus high-value Windows, Linux, and AWS IR artifacts. Skips deleted-space recovery, mail, documents, archives, and content-head capture."
            }
            Self::CollectedTriage => {
                "Fast read-only triage bundle mode for KAPE and Binalyze folders. Builds a bounded candidate manifest and runs native EVTX, Registry, browser, Prefetch, LNK/Jump List, Scheduled Task, SRUM, Identity, Linux, and AWS parsers while skipping full filesystem inventory, deleted-record carving, and raw-sector work."
            }
            Self::FilesystemMetadataOnly => {
                "Filesystem and deleted/recovery metadata only; no Registry, event-log, browser, document, archive, or content-head parsing."
            }
            Self::Custom => "Examiner-selected modules and limits.",
        }
    }

    pub fn timing_disclosure(&self) -> &'static str {
        "No pre-run ETA is fabricated. Elapsed and per-stage timers start immediately; ETA appears only when a measurable rate and a reliable remaining total exist."
    }

    pub fn apply(&self, groups: &mut ProcessorGroupSelection) {
        match self {
            Self::FilesystemMetadataOnly => {
                groups.filesystem_metadata = true;
                groups.deleted_recovery_metadata = true;
                groups.windows_registry = false;
                groups.registry_full_tree = false;
                groups.windows_event_logs = false;
                groups.browser_activity = false;
                groups.email = false;
                groups.lnk_jump_lists = false;
                groups.prefetch = false;
                groups.scheduled_tasks = false;
                groups.srum_network = false;
                groups.accounts_identity = false;
                groups.linux_system_artifacts = false;
                groups.aws_cloud_artifacts = false;
                groups.archives_containers = false;
                groups.office_documents = false;
                groups.sqlite_databases = false;
                groups.pictures_media = false;
                groups.hashing_content_capture = false;
            }
            Self::CollectedTriage => {
                groups.filesystem_metadata = false;
                groups.deleted_recovery_metadata = false;
                groups.windows_registry = true;
                groups.registry_full_tree = false;
                groups.windows_event_logs = true;
                groups.browser_activity = true;
                groups.email = false;
                groups.lnk_jump_lists = true;
                groups.prefetch = true;
                groups.scheduled_tasks = true;
                groups.srum_network = true;
                groups.accounts_identity = true;
                // Collected bundles may be Windows or Linux/AWS exports: every
                // implemented candidate-driven parser runs; families with no
                // candidates in this bundle complete with truthful zero counts.
                groups.linux_system_artifacts = true;
                groups.aws_cloud_artifacts = true;
                groups.archives_containers = false;
                groups.office_documents = false;
                groups.sqlite_databases = false;
                groups.pictures_media = false;
                groups.hashing_content_capture = false;
            }
            Self::IncidentResponseTriage => {
                groups.filesystem_metadata = true;
                groups.deleted_recovery_metadata = false;
                groups.windows_registry = true;
                groups.registry_full_tree = false;
                groups.windows_event_logs = true;
                groups.browser_activity = true;
                groups.email = false;
                groups.lnk_jump_lists = true;
                groups.prefetch = true;
                groups.scheduled_tasks = true;
                groups.srum_network = true;
                groups.accounts_identity = true;
                groups.linux_system_artifacts = true;
                groups.aws_cloud_artifacts = true;
                groups.archives_containers = false;
                groups.office_documents = false;
                groups.sqlite_databases = false;
                groups.pictures_media = false;
                groups.hashing_content_capture = false;
            }
            Self::FullForensicAnalysis => {
                groups.filesystem_metadata = true;
                groups.deleted_recovery_metadata = true;
                groups.windows_registry = true;
                groups.registry_full_tree = false;
                groups.windows_event_logs = true;
                groups.browser_activity = true;
                groups.email = true;
                groups.lnk_jump_lists = true;
                groups.prefetch = true;
                groups.scheduled_tasks = true;
                groups.srum_network = true;
                groups.accounts_identity = true;
                groups.linux_system_artifacts = true;
                groups.aws_cloud_artifacts = true;
                groups.archives_containers = true;
                groups.office_documents = true;
                // No engine stage exists for these two groups yet (coverage
                // reports them Unsupported); a preset must not claim them.
                groups.sqlite_databases = false;
                groups.pictures_media = false;
                groups.hashing_content_capture = true;
            }
            Self::Custom => {}
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessorGroupSelection {
    pub filesystem_metadata: bool,
    pub deleted_recovery_metadata: bool,
    pub windows_registry: bool,
    /// Explicit opt-in for materializing every allocated Registry key/value.
    /// Targeted Registry artifacts are decoded whenever `windows_registry` is
    /// enabled, regardless of this setting.
    #[serde(default)]
    pub registry_full_tree: bool,
    pub windows_event_logs: bool,
    pub browser_activity: bool,
    pub email: bool,
    pub lnk_jump_lists: bool,
    pub prefetch: bool,
    pub scheduled_tasks: bool,
    pub srum_network: bool,
    pub accounts_identity: bool,
    /// Parse Linux host, account, audit, authentication, and system-log sources.
    #[serde(default)]
    pub linux_system_artifacts: bool,
    /// Parse AWS CloudTrail, GuardDuty, VPC Flow Logs, and redacted profile metadata.
    #[serde(default)]
    pub aws_cloud_artifacts: bool,
    pub archives_containers: bool,
    pub office_documents: bool,
    pub sqlite_databases: bool,
    pub pictures_media: bool,
    pub hashing_content_capture: bool,
}

impl Default for ProcessorGroupSelection {
    fn default() -> Self {
        let mut groups = Self {
            filesystem_metadata: true,
            deleted_recovery_metadata: true,
            windows_registry: true,
            registry_full_tree: false,
            windows_event_logs: true,
            browser_activity: true,
            email: true,
            lnk_jump_lists: true,
            prefetch: true,
            scheduled_tasks: true,
            srum_network: true,
            accounts_identity: true,
            linux_system_artifacts: true,
            aws_cloud_artifacts: true,
            archives_containers: true,
            office_documents: true,
            sqlite_databases: false,
            pictures_media: false,
            hashing_content_capture: true,
        };
        ProcessingPreset::FullForensicAnalysis.apply(&mut groups);
        groups
    }
}

/// Canonical selection-field keys, in `ProcessorGroupSelection` declaration
/// order. This is the single Rust-owned processor contract shared by the
/// Desktop dialog, the CLI, and kdft-ui: interfaces may present these
/// differently, but identifiers and meaning must not diverge. Contract tests
/// in each crate fail when a field is added/removed/renamed here without
/// updating every interface.
pub const PROCESSOR_GROUP_KEYS: [&str; 19] = [
    "filesystem_metadata",
    "deleted_recovery_metadata",
    "windows_registry",
    "registry_full_tree",
    "windows_event_logs",
    "browser_activity",
    "email",
    "lnk_jump_lists",
    "prefetch",
    "scheduled_tasks",
    "srum_network",
    "accounts_identity",
    "linux_system_artifacts",
    "aws_cloud_artifacts",
    "archives_containers",
    "office_documents",
    "sqlite_databases",
    "pictures_media",
    "hashing_content_capture",
];

/// One row of the shared processor catalog: the selection key, the canonical
/// examiner label, the plan/stage identifier used in persisted execution
/// records, and whether an engine stage actually implements the group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessorCatalogEntry {
    pub key: &'static str,
    pub label: &'static str,
    pub plan_id: &'static str,
    /// Engine stage (`processor_executions.processor_name`) that runs this
    /// group, or "" when no stage exists.
    pub stage: &'static str,
    pub implemented: bool,
}

/// The shared processor catalog. `sqlite_databases` and `pictures_media` are
/// reserved selection fields with no engine stage: every interface must
/// disclose them as not implemented rather than offering them as runnable
/// processors (coverage records already report them Unsupported).
pub const PROCESSOR_CATALOG: [ProcessorCatalogEntry; 19] = [
    ProcessorCatalogEntry {
        key: "filesystem_metadata",
        label: "Filesystem & NTFS Metadata",
        plan_id: "filesystem_inventory",
        stage: "filesystem_inventory",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "deleted_recovery_metadata",
        label: "Deleted & Recovery Records",
        plan_id: "deleted_recovery_metadata",
        stage: "filesystem_inventory",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "windows_registry",
        label: "Windows Registry",
        plan_id: "windows_registry",
        stage: "windows_registry",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "registry_full_tree",
        label: "Registry Full Tree",
        plan_id: "registry_full_tree",
        stage: "windows_registry",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "windows_event_logs",
        label: "Windows Event Logs",
        plan_id: "windows_event_logs",
        stage: "windows_artifacts",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "browser_activity",
        label: "Web Browsers",
        plan_id: "browser_activity",
        stage: "browser_activity",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "email",
        label: "Email & Mailboxes",
        plan_id: "email",
        stage: "email",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "lnk_jump_lists",
        label: "LNK & Jump Lists",
        plan_id: "lnk_jump_lists",
        stage: "windows_artifacts",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "prefetch",
        label: "Prefetch & Execution",
        plan_id: "prefetch",
        stage: "windows_artifacts",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "scheduled_tasks",
        label: "Scheduled Tasks",
        plan_id: "scheduled_tasks",
        stage: "windows_artifacts",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "srum_network",
        label: "SRUM & Network",
        plan_id: "srum_network",
        stage: "windows_registry",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "accounts_identity",
        label: "Accounts & Identity",
        plan_id: "accounts_identity",
        stage: "accounts_identity",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "linux_system_artifacts",
        label: "Linux System & Logs",
        plan_id: "linux_system_artifacts",
        stage: "linux_cloud_artifacts",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "aws_cloud_artifacts",
        label: "AWS Cloud Artifacts",
        plan_id: "aws_cloud_artifacts",
        stage: "linux_cloud_artifacts",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "archives_containers",
        label: "Archives & Containers",
        plan_id: "archives_containers",
        stage: "archives",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "office_documents",
        label: "Documents & Office",
        plan_id: "office_documents",
        stage: "documents",
        implemented: true,
    },
    ProcessorCatalogEntry {
        key: "sqlite_databases",
        label: "SQLite Databases",
        plan_id: "sqlite_databases",
        stage: "",
        implemented: false,
    },
    ProcessorCatalogEntry {
        key: "pictures_media",
        label: "Pictures & Media Metadata",
        plan_id: "pictures_media",
        stage: "",
        implemented: false,
    },
    ProcessorCatalogEntry {
        key: "hashing_content_capture",
        label: "Content-Head Capture (4 KiB/file)",
        plan_id: "hashing_content_capture",
        stage: "filesystem_inventory",
        implemented: true,
    },
];

impl ProcessorGroupSelection {
    pub fn get_by_key(&self, key: &str) -> Option<bool> {
        Some(match key {
            "filesystem_metadata" => self.filesystem_metadata,
            "deleted_recovery_metadata" => self.deleted_recovery_metadata,
            "windows_registry" => self.windows_registry,
            "registry_full_tree" => self.registry_full_tree,
            "windows_event_logs" => self.windows_event_logs,
            "browser_activity" => self.browser_activity,
            "email" => self.email,
            "lnk_jump_lists" => self.lnk_jump_lists,
            "prefetch" => self.prefetch,
            "scheduled_tasks" => self.scheduled_tasks,
            "srum_network" => self.srum_network,
            "accounts_identity" => self.accounts_identity,
            "linux_system_artifacts" => self.linux_system_artifacts,
            "aws_cloud_artifacts" => self.aws_cloud_artifacts,
            "archives_containers" => self.archives_containers,
            "office_documents" => self.office_documents,
            "sqlite_databases" => self.sqlite_databases,
            "pictures_media" => self.pictures_media,
            "hashing_content_capture" => self.hashing_content_capture,
            _ => return None,
        })
    }

    pub fn set_by_key(&mut self, key: &str, value: bool) -> bool {
        match key {
            "filesystem_metadata" => self.filesystem_metadata = value,
            "deleted_recovery_metadata" => self.deleted_recovery_metadata = value,
            "windows_registry" => self.windows_registry = value,
            "registry_full_tree" => self.registry_full_tree = value,
            "windows_event_logs" => self.windows_event_logs = value,
            "browser_activity" => self.browser_activity = value,
            "email" => self.email = value,
            "lnk_jump_lists" => self.lnk_jump_lists = value,
            "prefetch" => self.prefetch = value,
            "scheduled_tasks" => self.scheduled_tasks = value,
            "srum_network" => self.srum_network = value,
            "accounts_identity" => self.accounts_identity = value,
            "linux_system_artifacts" => self.linux_system_artifacts = value,
            "aws_cloud_artifacts" => self.aws_cloud_artifacts = value,
            "archives_containers" => self.archives_containers = value,
            "office_documents" => self.office_documents = value,
            "sqlite_databases" => self.sqlite_databases = value,
            "pictures_media" => self.pictures_media = value,
            "hashing_content_capture" => self.hashing_content_capture = value,
            _ => return false,
        }
        true
    }

    /// Enabled selection keys in canonical catalog order.
    pub fn enabled_keys(&self) -> Vec<&'static str> {
        PROCESSOR_GROUP_KEYS
            .iter()
            .copied()
            .filter(|key| self.get_by_key(key) == Some(true))
            .collect()
    }
}

impl ProcessingPreset {
    /// Every preset in canonical order. Custom carries no applied defaults.
    pub fn all() -> [ProcessingPreset; 5] {
        [
            ProcessingPreset::FullForensicAnalysis,
            ProcessingPreset::IncidentResponseTriage,
            ProcessingPreset::CollectedTriage,
            ProcessingPreset::FilesystemMetadataOnly,
            ProcessingPreset::Custom,
        ]
    }

    /// Canonical preset-name parsing shared by every interface. Accepts the
    /// canonical `as_str()` names, hyphenated variants, and the historical
    /// short aliases older kdft-ui clients used (`full`, `ir`, `filesystem`).
    pub fn from_name(value: &str) -> Result<ProcessingPreset> {
        let normalized = value.trim().to_ascii_lowercase().replace('-', "_");
        match normalized.as_str() {
            "full" | "full_forensic" | "full_forensic_analysis" => {
                Ok(ProcessingPreset::FullForensicAnalysis)
            }
            "ir" | "triage" | "ir_triage" | "incident_response_triage" => {
                Ok(ProcessingPreset::IncidentResponseTriage)
            }
            "collected_triage" => Ok(ProcessingPreset::CollectedTriage),
            "filesystem" | "filesystem_only" | "filesystem_metadata_only" | "metadata_only" => {
                Ok(ProcessingPreset::FilesystemMetadataOnly)
            }
            "custom" => Ok(ProcessingPreset::Custom),
            other => bail!(
                "unsupported processing preset '{other}'; expected full_forensic, ir_triage, collected_triage, filesystem_metadata_only, or custom"
            ),
        }
    }

    /// The selection a preset applies on top of the struct defaults.
    pub fn applied_selection(&self) -> ProcessorGroupSelection {
        let mut groups = ProcessorGroupSelection::default();
        self.apply(&mut groups);
        groups
    }
}

/// The one preset-resolution rule shared by Desktop, CLI-compatible API
/// clients, and kdft-ui: an explicit selection is authoritative. When it
/// exactly matches the named preset's canonical selection the named preset
/// is retained (preset-gated engine behavior such as IR targeted collection
/// and collected-triage manifest discovery keeps working); otherwise the
/// effective preset is truthfully relabelled `Custom` instead of claiming a
/// named preset while running different processors. With no explicit
/// selection, the preset's canonical selection applies. `Custom` with no
/// explicit selection falls back to the full defaults.
pub fn resolve_preset_selection(
    preset: ProcessingPreset,
    explicit: Option<&ProcessorGroupSelection>,
) -> (ProcessingPreset, ProcessorGroupSelection) {
    if let Some(groups) = explicit {
        if preset != ProcessingPreset::Custom && *groups == preset.applied_selection() {
            (preset, groups.clone())
        } else {
            (ProcessingPreset::Custom, groups.clone())
        }
    } else if preset == ProcessingPreset::Custom {
        (preset, ProcessorGroupSelection::default())
    } else {
        (preset, preset.applied_selection())
    }
}

/// Examiner-facing role of one discovered volume. Derived only from the
/// structured reader output (`LiveVolume::lvm` and the detected filesystem
/// identifier), never from a display-name string.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeRole {
    #[default]
    PhysicalPartition,
    LvmPhysicalVolume,
    LvmLogicalVolume,
}

impl VolumeRole {
    pub fn label(&self) -> &'static str {
        match self {
            Self::PhysicalPartition => "Physical partition",
            Self::LvmPhysicalVolume => "LVM2 physical-volume container",
            Self::LvmLogicalVolume => "LVM logical volume",
        }
    }
}

/// Structured LVM identity carried from `kdft_case::LiveLvmInfo`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeLvmDetails {
    pub parent_partition_start_offset: u64,
    pub parent_partition_size_bytes: u64,
    pub volume_group_name: String,
    #[serde(default)]
    pub physical_volume_name: String,
    pub logical_volume_name: String,
    #[serde(default)]
    pub logical_volume_id: String,
    #[serde(default)]
    pub reader_supported: bool,
    #[serde(default)]
    pub warning: Option<String>,
}

impl From<&kdft_case::LiveLvmInfo> for VolumeLvmDetails {
    fn from(info: &kdft_case::LiveLvmInfo) -> Self {
        Self {
            parent_partition_start_offset: info.parent_partition_start_offset,
            parent_partition_size_bytes: info.parent_partition_size_bytes,
            volume_group_name: info.volume_group_name.clone(),
            physical_volume_name: info.physical_volume_name.clone(),
            logical_volume_name: info.logical_volume_name.clone(),
            logical_volume_id: info.logical_volume_id.clone(),
            reader_supported: info.reader_supported,
            warning: info.warning.clone(),
        }
    }
}

pub const LVM_LOGICAL_OFFSETS_UNAVAILABLE: &str = "Decoded-media and physical offsets are unavailable for this LVM logical volume: its bytes are LV-logical and exact LVM extent mapping has not been proven.";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeInclusion {
    pub volume_index: usize,
    pub name: String,
    pub filesystem: String,
    pub start_offset: u64,
    pub size_bytes: u64,
    pub is_bitlocker: bool,
    #[serde(default)]
    pub unlocked_for_session: bool,
    pub included: bool,
    #[serde(default)]
    pub browsable: bool,
    #[serde(default)]
    pub role: VolumeRole,
    #[serde(default)]
    pub partition_number_one_based: Option<usize>,
    #[serde(default)]
    pub lvm: Option<VolumeLvmDetails>,
}

impl VolumeInclusion {
    pub fn is_locked_bitlocker(&self) -> bool {
        self.is_bitlocker && !self.unlocked_for_session
    }

    /// Builds an inclusion row from structured reader output.
    pub fn from_live_volume(
        volume_index: usize,
        volume: &kdft_case::LiveVolume,
        is_bitlocker: bool,
        unlocked_for_session: bool,
        included: bool,
    ) -> Self {
        let lvm = volume.lvm.as_ref().map(VolumeLvmDetails::from);
        let role = if lvm.is_some() {
            VolumeRole::LvmLogicalVolume
        } else if volume.filesystem == "LVM2" {
            VolumeRole::LvmPhysicalVolume
        } else {
            VolumeRole::PhysicalPartition
        };
        Self {
            volume_index,
            name: volume.name.clone(),
            filesystem: volume.filesystem.clone(),
            start_offset: volume.start_offset,
            size_bytes: volume.size_bytes,
            is_bitlocker,
            unlocked_for_session,
            included,
            browsable: volume.browsable && (!is_bitlocker || unlocked_for_session),
            role,
            partition_number_one_based: volume.partition_number_one_based,
            lvm,
        }
    }

    fn partition_number_text(&self) -> String {
        self.partition_number_one_based
            .map(|number| format!("#{number}"))
            .unwrap_or_else(|| "none (whole image)".to_string())
    }

    /// One-line examiner label; the role is always stated explicitly.
    pub fn examiner_label(&self) -> String {
        match (self.role, self.lvm.as_ref()) {
            (VolumeRole::LvmLogicalVolume, Some(lvm)) => format!(
                "[{}] Volume #{} - VG {} / LV {} (parent partition {}, filesystem {}, logical size {} bytes)",
                self.role.label(),
                self.volume_index,
                lvm.volume_group_name,
                lvm.logical_volume_name,
                self.partition_number_text(),
                self.filesystem,
                self.size_bytes
            ),
            _ => format!(
                "[{}] Volume #{} - {} (partition {}, {}, {} bytes)",
                self.role.label(),
                self.volume_index,
                self.name,
                self.partition_number_text(),
                self.filesystem,
                self.size_bytes
            ),
        }
    }

    /// Additional examiner notes shown under the label.
    pub fn examiner_notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        match self.role {
            VolumeRole::LvmLogicalVolume => {
                if let Some(lvm) = &self.lvm {
                    notes.push(format!(
                        "Parent PV container: partition {} at decoded-media offset 0x{:X}, {} bytes; processing enters through this exact parent geometry.",
                        self.partition_number_text(),
                        lvm.parent_partition_start_offset,
                        lvm.parent_partition_size_bytes
                    ));
                    if !lvm.reader_supported {
                        notes.push("Filesystem reader for this logical volume is not supported.".to_string());
                    }
                    if let Some(warning) = &lvm.warning {
                        notes.push(format!("Reader warning: {warning}"));
                    }
                }
                notes.push(LVM_LOGICAL_OFFSETS_UNAVAILABLE.to_string());
            }
            VolumeRole::LvmPhysicalVolume => notes.push(format!(
                "LVM2 container at decoded-media offset 0x{:X}; its logical volumes are listed separately.",
                self.start_offset
            )),
            VolumeRole::PhysicalPartition => {}
        }
        notes
    }
}

/// Resolves each selected volume to the physical target KDFT will process and
/// drops repeated geometries, so several LVs on one PV (or an LV plus its PV)
/// produce exactly one physical target.
type ProcessingTargetGeometry = (Option<u32>, u64, u64, bool);
type ResolvedProcessingTarget<'a> = (&'a VolumeInclusion, ProcessingTargetGeometry);

fn unique_processing_targets<'a>(
    selected: &[&'a VolumeInclusion],
    discovered_volumes: &[kdft_case::LiveVolume],
) -> Vec<ResolvedProcessingTarget<'a>> {
    let mut seen = HashSet::new();
    selected
        .iter()
        .filter_map(|volume| {
            let geometry = resolve_processing_target_geometry(volume, discovered_volumes);
            seen.insert((geometry.0, geometry.1, geometry.2))
                .then_some((*volume, geometry))
        })
        .collect()
}

fn resolve_processing_target_geometry(
    selected: &VolumeInclusion,
    discovered_volumes: &[kdft_case::LiveVolume],
) -> ProcessingTargetGeometry {
    // Prefer the structured LVM identity captured at inspection time; fall
    // back to the re-discovered volume list for older configurations.
    if let Some(lvm) = &selected.lvm {
        let partition_table_index = selected
            .partition_number_one_based
            .and_then(|number| number.checked_sub(1))
            .map(|index| index as u32)
            .or(Some(selected.volume_index as u32));
        return (
            partition_table_index,
            lvm.parent_partition_start_offset,
            lvm.parent_partition_size_bytes,
            true,
        );
    }
    let discovered = discovered_volumes.get(selected.volume_index);
    let lvm = discovered.and_then(|volume| volume.lvm.as_ref());
    let partition_table_index = lvm
        .and_then(|_| discovered.and_then(|volume| volume.partition_number_one_based))
        .and_then(|number| number.checked_sub(1))
        .map(|index| index as u32)
        .or(Some(selected.volume_index as u32));
    (
        partition_table_index,
        lvm.map(|info| info.parent_partition_start_offset)
            .unwrap_or(selected.start_offset),
        lvm.map(|info| info.parent_partition_size_bytes)
            .unwrap_or(selected.size_bytes),
        lvm.is_some(),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeAnalysisConfig {
    pub case_path: PathBuf,
    pub evidence_id: i64,
    pub evidence_path: String,
    pub source_kind: String,
    pub preset: ProcessingPreset,
    pub volumes: Vec<VolumeInclusion>,
    pub processors: ProcessorGroupSelection,
    /// 0 means unlimited
    pub max_entries: usize,
}

#[derive(Debug, Clone)]
pub struct NativeAnalysisResult {
    pub job_id: i64,
    pub evidence_id: i64,
    pub entries_indexed: usize,
    pub attempt_entries_indexed: usize,
    pub replacement_committed: bool,
    pub canonical_generation_preserved: bool,
    pub retained_entry_count: usize,
    pub truncated: bool,
    pub partial: bool,
    pub cancelled: bool,
    pub completed_with_diagnostics: bool,
    pub terminal_state: JobProgressState,
    pub stage_summaries: Vec<String>,
}

impl NativeAnalysisResult {
    pub fn into_summary(self) -> crate::ProcessEvidenceSummary {
        crate::ProcessEvidenceSummary {
            job_id: self.job_id,
            evidence_id: self.evidence_id,
            entries_indexed: self.entries_indexed,
            attempt_entries_indexed: self.attempt_entries_indexed,
            replacement_committed: self.replacement_committed,
            canonical_generation_preserved: self.canonical_generation_preserved,
            retained_entry_count: self.retained_entry_count,
            truncated: self.truncated,
            partial_artifact_coverage: self.partial,
            completed_with_diagnostics: self.completed_with_diagnostics,
            status: format!("{:?}", self.terminal_state).to_lowercase(),
            bookmark_items_relinked: 0,
            truncation_reasons: Vec::new(),
            truncation_reasons_omitted: 0,
            case_generation: None,
            progress_summary_persisted: true,
            post_commit_warnings: self.stage_summaries,
            post_commit_warnings_omitted: 0,
        }
    }
}

impl From<NativeAnalysisResult> for crate::ProcessEvidenceSummary {
    fn from(r: NativeAnalysisResult) -> Self {
        r.into_summary()
    }
}

static ACTIVE_ANALYSIS_WORKERS: Mutex<Option<HashMap<(PathBuf, i64), i64>>> = Mutex::new(None);

fn active_analysis_workers_guard() -> MutexGuard<'static, Option<HashMap<(PathBuf, i64), i64>>> {
    // Preserve duplicate-job protection even if an earlier holder panicked. The
    // registry contains only process-local ownership markers, so retaining its
    // inner map is safer than silently treating every worker as absent.
    ACTIVE_ANALYSIS_WORKERS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn active_worker_job_id(case_path: &Path, evidence_id: i64) -> Option<i64> {
    let canonical = std::fs::canonicalize(case_path).unwrap_or_else(|_| case_path.to_path_buf());
    let lock = active_analysis_workers_guard();
    lock.as_ref()
        .and_then(|map| map.get(&(canonical, evidence_id)).copied())
}

pub fn is_active_worker_registered(case_path: &Path, evidence_id: i64) -> bool {
    let canonical = std::fs::canonicalize(case_path).unwrap_or_else(|_| case_path.to_path_buf());
    let lock = active_analysis_workers_guard();
    if let Some(map) = lock.as_ref() {
        map.contains_key(&(canonical, evidence_id))
    } else {
        false
    }
}

pub fn register_active_worker(case_path: &Path, evidence_id: i64, job_id: i64) -> Result<()> {
    let canonical = std::fs::canonicalize(case_path).unwrap_or_else(|_| case_path.to_path_buf());
    let mut lock = active_analysis_workers_guard();
    let map = lock.get_or_insert_with(HashMap::new);
    if let Some(&existing) = map.get(&(canonical.clone(), evidence_id)) {
        bail!(
            "Evidence #{evidence_id} already has an active forensic analysis worker in this process (Job #{existing})"
        );
    }
    map.insert((canonical, evidence_id), job_id);
    Ok(())
}

pub fn unregister_active_worker(case_path: &Path, evidence_id: i64) {
    let canonical = std::fs::canonicalize(case_path).unwrap_or_else(|_| case_path.to_path_buf());
    let mut lock = active_analysis_workers_guard();
    if let Some(map) = lock.as_mut() {
        map.remove(&(canonical, evidence_id));
    }
}

/// Reserves one in-process analysis slot before any durable job rows are created.
/// This closes the commit-then-register race between concurrent Start requests.
struct ActiveWorkerReservation {
    case_path: PathBuf,
    evidence_id: i64,
    release_on_drop: bool,
}

impl ActiveWorkerReservation {
    fn acquire(case_path: &Path, evidence_id: i64) -> Result<Self> {
        let canonical =
            std::fs::canonicalize(case_path).unwrap_or_else(|_| case_path.to_path_buf());
        let mut lock = active_analysis_workers_guard();
        let map = lock.get_or_insert_with(HashMap::new);
        if let Some(&existing) = map.get(&(canonical.clone(), evidence_id)) {
            if existing > 0 {
                bail!(
                    "Evidence #{evidence_id} already has an active forensic analysis job (Job #{existing}) in progress"
                );
            }
            bail!("Evidence #{evidence_id} already has forensic analysis startup in progress");
        }
        // Zero is a private in-memory sentinel. It is never persisted.
        map.insert((canonical.clone(), evidence_id), 0);
        Ok(Self {
            case_path: canonical,
            evidence_id,
            release_on_drop: true,
        })
    }

    fn promote(&self, job_id: i64) -> Result<()> {
        let mut lock = active_analysis_workers_guard();
        let map = lock
            .as_mut()
            .ok_or_else(|| anyhow!("Active analysis reservation registry is unavailable"))?;
        let slot = map
            .get_mut(&(self.case_path.clone(), self.evidence_id))
            .ok_or_else(|| anyhow!("Active analysis reservation was lost before job creation"))?;
        if *slot != 0 {
            bail!(
                "Active analysis reservation was replaced by Job #{} before Job #{job_id} could start",
                *slot
            );
        }
        *slot = job_id;
        Ok(())
    }

    fn hand_off(&mut self) {
        self.release_on_drop = false;
    }
}

impl Drop for ActiveWorkerReservation {
    fn drop(&mut self) {
        if self.release_on_drop {
            unregister_active_worker(&self.case_path, self.evidence_id);
        }
    }
}

/// Reconciles dangling 'running', 'active', or 'cancelrequested' jobs whose in-memory worker is no longer alive.
///
/// Checks exact `(case_path, evidence_id, job_id)` ownership (and startup
/// reservation sentinel `0`) so a genuinely live worker in this process is
/// never interrupted, while genuinely orphaned jobs from a prior process crash
/// or abrupt restart are safely marked `interrupted`.
pub fn reconcile_orphaned_jobs_in_case(case_path: &Path) -> Result<usize> {
    // If another live KDFT process (e.g., CLI or Desktop) currently holds the
    // OS-enforced cross-process job lock for this case, never misclassify its
    // live running job as orphaned. If that process crashed or was killed, the
    // OS kernel automatically releases the lock and reconciliation proceeds.
    if kdft_case::case_lock::CaseJobLock::is_actively_held(case_path) {
        return Ok(0);
    }

    let mut conn = kdft_case::open_existing_case(case_path)?;
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

    let mut stmt = tx.prepare(
        "SELECT id, evidence_id FROM evidence_jobs
         WHERE status IN ('running', 'active', 'cancelrequested')",
    )?;
    let rows: Vec<(i64, i64)> = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    drop(stmt);

    let mut count = 0;
    for (job_id, evidence_id) in rows {
        let live_job_id = active_worker_job_id(case_path, evidence_id);
        let is_live_worker = live_job_id == Some(job_id) || live_job_id == Some(0);
        if !is_live_worker {
            tx.execute(
                "UPDATE evidence_jobs
                 SET status = 'interrupted',
                     finished_at = COALESCE(finished_at, CURRENT_TIMESTAMP),
                     error = COALESCE(error, 'Job was interrupted by unexpected application restart')
                 WHERE id = ?1",
                [job_id],
            )?;
            tx.execute(
                "UPDATE processor_executions
                 SET status = 'interrupted',
                     completed_at = COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                     diagnostics_json = json_object('interrupted', true, 'reason', 'Engine restarted while stage was running')
                 WHERE job_id = ?1 AND status = 'running'",
                [job_id],
            )?;
            tx.execute(
                "UPDATE processor_executions
                 SET status = 'not_started',
                     completed_at = COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                     diagnostics_json = json_object('not_started', true, 'reason', 'Job ended before this queued stage began')
                 WHERE job_id = ?1 AND status = 'queued'",
                [job_id],
            )?;
            if live_job_id.is_none() {
                tx.execute(
                    "UPDATE processing_plans
                     SET status = 'interrupted'
                     WHERE evidence_id = ?1 AND status IN ('running', 'active')",
                    [evidence_id],
                )?;
            }
            count += 1;
        }
    }
    tx.commit()?;
    Ok(count)
}

#[allow(clippy::too_many_arguments)]
fn build_stage_telemetry(
    snapshot: &kdft_case::progress::JobProgressSnapshot,
    candidates_discovered: usize,
    candidates_completed: usize,
    candidates_partial: usize,
    candidates_failed: usize,
    candidates_skipped: usize,
    rows_produced: usize,
    default_candidate_class: &str,
) -> kdft_case::ProcessorExecutionTelemetry {
    let terminal = candidates_completed
        .saturating_add(candidates_partial)
        .saturating_add(candidates_failed)
        .saturating_add(candidates_skipped);
    let current_rate_per_sec = snapshot.rate_per_second.or_else(|| {
        if snapshot.stage_elapsed_ms > 0 && terminal > 0 {
            let rate = terminal as f64 / (snapshot.stage_elapsed_ms as f64 / 1_000.0);
            rate.is_finite().then_some(rate)
        } else {
            None
        }
    });
    let last_terminal_progress_at = snapshot.last_terminal_progress_utc.clone().or_else(|| {
        (terminal > 0)
            .then(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
    });
    let blocking_candidate_class = snapshot
        .blocking_candidate_class
        .clone()
        .or_else(|| Some(default_candidate_class.to_string()));
    kdft_case::ProcessorExecutionTelemetry {
        elapsed_ms: snapshot.stage_elapsed_ms,
        candidates_discovered,
        candidates_completed,
        candidates_partial,
        candidates_failed,
        candidates_skipped,
        rows_produced: rows_produced.max(snapshot.stage_rows_produced as usize),
        bytes_read: snapshot
            .stage_bytes_read
            .max(snapshot.stage_logical_bytes_recovered),
        current_rate_per_sec,
        last_terminal_progress_at,
        blocking_candidate_class,
        stall_status: snapshot.stall_status.as_str().to_string(),
    }
}

/// Centralized lifecycle coordinator guaranteeing truthful, durable terminal persistence.
pub struct JobLifecycleCoordinator {
    case_path: PathBuf,
    evidence_id: i64,
    master_job_id: i64,
    plan_id: i64,
    stage_executions: HashMap<String, i64>,
    current_running_stage: Option<String>,
    terminalized: bool,
}

impl JobLifecycleCoordinator {
    pub fn new(
        case_path: PathBuf,
        evidence_id: i64,
        master_job_id: i64,
        plan_id: i64,
        stage_executions: HashMap<String, i64>,
    ) -> Self {
        Self {
            case_path,
            evidence_id,
            master_job_id,
            plan_id,
            stage_executions,
            current_running_stage: None,
            terminalized: false,
        }
    }

    pub fn master_job_id(&self) -> i64 {
        self.master_job_id
    }

    pub fn plan_id(&self) -> i64 {
        self.plan_id
    }

    pub fn stage_execution_id(&self, processor_name: &str) -> Option<i64> {
        self.stage_executions.get(processor_name).copied()
    }

    pub fn start_stage(&mut self, processor_name: &str) -> Result<i64> {
        let exec_id = self
            .stage_executions
            .get(processor_name)
            .copied()
            .ok_or_else(|| {
                anyhow!("Processor '{processor_name}' was not recorded in the execution plan")
            })?;
        let conn = kdft_case::open_existing_case(&self.case_path)?;
        let rows = conn.execute(
            "UPDATE processor_executions
             SET status = 'running', started_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
             WHERE id = ?1 AND status = 'queued'",
            [exec_id],
        )?;
        if rows == 0 {
            bail!("Failed to transition processor '{processor_name}' (execution #{exec_id}) from queued to running");
        }
        self.current_running_stage = Some(processor_name.to_string());
        Ok(exec_id)
    }

    pub fn finish_stage(
        &mut self,
        processor_name: &str,
        status: &str,
        count: usize,
        diagnostics: &serde_json::Value,
    ) -> Result<()> {
        self.finish_stage_with_counts(processor_name, status, count, count, diagnostics)
    }

    pub fn finish_stage_with_counts(
        &mut self,
        processor_name: &str,
        status: &str,
        items_discovered: usize,
        terminal_items: usize,
        diagnostics: &serde_json::Value,
    ) -> Result<()> {
        let telemetry = kdft_case::ProcessorExecutionTelemetry {
            candidates_discovered: items_discovered,
            candidates_completed: terminal_items,
            rows_produced: terminal_items,
            stall_status: "healthy".to_string(),
            ..Default::default()
        };
        self.finish_stage_with_telemetry(processor_name, status, &telemetry, diagnostics)
    }

    /// Finalizes a processor stage with full persisted performance telemetry
    /// (elapsed duration, candidate terminal disposition counts, rows produced,
    /// bytes read, current rate, last terminal progress UTC, blocking class,
    /// and stall status).
    pub fn finish_stage_with_telemetry(
        &mut self,
        processor_name: &str,
        status: &str,
        telemetry: &kdft_case::ProcessorExecutionTelemetry,
        diagnostics: &serde_json::Value,
    ) -> Result<()> {
        // `partial` and `truncated` are job/result-level outcomes. The
        // processor_executions schema represents both as a successful stage
        // with explicit diagnostics, while the master job remains partial.
        let persisted_status = match status {
            "partial" | "truncated" => "completed_with_diagnostics",
            other => other,
        };
        let exec_id = self
            .stage_executions
            .get(processor_name)
            .copied()
            .ok_or_else(|| {
                anyhow!("Processor '{processor_name}' was not recorded in the execution plan")
            })?;
        let mut enriched_diag = diagnostics.clone();
        if let Some(obj) = enriched_diag.as_object_mut() {
            obj.insert(
                "telemetry".to_string(),
                serde_json::to_value(telemetry).unwrap_or_default(),
            );
        }
        let conn = kdft_case::open_existing_case(&self.case_path)?;
        kdft_case::update_processor_execution_telemetry(
            &conn,
            exec_id,
            persisted_status,
            telemetry,
            &enriched_diag,
        )?;
        if self.current_running_stage.as_deref() == Some(processor_name) {
            self.current_running_stage = None;
        }
        Ok(())
    }

    /// Persists an in-flight stage telemetry heartbeat so running or
    /// interrupted stages still expose bytes read, rows produced, blocking
    /// class, stall state, and last terminal progress time.
    pub fn record_stage_heartbeat(
        &self,
        processor_name: &str,
        snapshot: &kdft_case::progress::JobProgressSnapshot,
        default_candidate_class: &str,
    ) -> Result<()> {
        let Some(&exec_id) = self.stage_executions.get(processor_name) else {
            return Ok(());
        };
        let outcomes = snapshot.stage_outcome_counts;
        let discovered = snapshot
            .total_items
            .map(|v| v as usize)
            .unwrap_or_else(|| snapshot.processed_items as usize);
        let telemetry = build_stage_telemetry(
            snapshot,
            discovered,
            outcomes.completed as usize + outcomes.up_to_date as usize,
            outcomes.partial as usize,
            outcomes.failed as usize,
            outcomes.unsupported as usize
                + outcomes.cancelled as usize
                + snapshot.stage_skipped_count as usize,
            snapshot.stage_rows_produced as usize,
            default_candidate_class,
        );
        let conn = kdft_case::open_existing_case(&self.case_path)?;
        kdft_case::update_processor_execution_heartbeat(&conn, exec_id, &telemetry)
    }

    pub fn finalize(
        &mut self,
        terminal_state: JobProgressState,
        any_diagnostics: bool,
        original_error: Option<&anyhow::Error>,
    ) -> Result<String> {
        if self.terminalized {
            return Ok(String::new());
        }
        let mut conn = kdft_case::open_existing_case(&self.case_path)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;

        let (master_status, plan_status) = if original_error.is_some() {
            ("failed", "failed")
        } else if terminal_state == JobProgressState::Cancelled {
            ("cancelled", "cancelled")
        } else if terminal_state == JobProgressState::Truncated {
            ("partial", "completed_with_diagnostics")
        } else if any_diagnostics || terminal_state == JobProgressState::CompleteWithDiagnostics {
            ("completed_with_diagnostics", "completed_with_diagnostics")
        } else {
            ("completed", "completed")
        };

        // Terminate any currently running stage
        if let Some(running_stage) = &self.current_running_stage {
            if let Some(&exec_id) = self.stage_executions.get(running_stage) {
                let stage_term_status = if original_error.is_some() {
                    "failed"
                } else if terminal_state == JobProgressState::Cancelled {
                    "cancelled"
                } else {
                    "completed_with_diagnostics"
                };
                let diag = if let Some(err) = original_error {
                    serde_json::json!({ "error": err.to_string(), "interrupted": true })
                } else {
                    serde_json::json!({ "interrupted": true })
                };
                let rows = tx.execute(
                    "UPDATE processor_executions
                     SET status = ?1, completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), diagnostics_json = ?2
                     WHERE id = ?3 AND status = 'running'",
                    rusqlite::params![stage_term_status, diag.to_string(), exec_id],
                )?;
                if rows != 1 {
                    bail!(
                        "running processor '{running_stage}' (execution #{exec_id}) could not be terminalized: expected one row, updated {rows}"
                    );
                }
            }
        }

        // Cancel / mark not_started any remaining queued stages
        let queued_status = if terminal_state == JobProgressState::Cancelled {
            "cancelled"
        } else {
            "not_started"
        };
        tx.execute(
            "UPDATE processor_executions
             SET status = ?1, completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'), diagnostics_json = json_object('not_started', true)
             WHERE job_id = ?2 AND status = 'queued'",
            rusqlite::params![queued_status, self.master_job_id],
        )?;

        // Update processing_plans
        let plan_rows = tx.execute(
            "UPDATE processing_plans
             SET status = ?1
             WHERE plan_id = ?2",
            rusqlite::params![plan_status, self.plan_id],
        )?;
        if plan_rows != 1 {
            bail!(
                "processing plan #{} could not be terminalized: expected one row, updated {plan_rows}",
                self.plan_id
            );
        }

        // Update evidence_jobs
        let err_msg = original_error.map(|e| e.to_string());
        let job_rows = tx.execute(
            "UPDATE evidence_jobs
             SET status = ?1, finished_at = CURRENT_TIMESTAMP, error = ?2
             WHERE id = ?3",
            rusqlite::params![master_status, err_msg, self.master_job_id],
        )?;
        if job_rows != 1 {
            bail!(
                "master evidence job #{} could not be terminalized: expected one row, updated {job_rows}",
                self.master_job_id
            );
        }

        tx.commit()?;
        // Disarm the Drop recovery path only after the durable terminal
        // transaction has committed. If any statement or the commit fails,
        // Drop must still reconcile this job instead of leaving it active.
        self.terminalized = true;
        unregister_active_worker(&self.case_path, self.evidence_id);
        Ok(master_status.to_string())
    }
}

impl Drop for JobLifecycleCoordinator {
    fn drop(&mut self) {
        if !self.terminalized {
            if let Ok(mut conn) = kdft_case::open_existing_case(&self.case_path) {
                if let Ok(tx) =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                {
                    let _ = tx.execute(
                        "UPDATE processor_executions
                         SET status = 'interrupted', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                             diagnostics_json = json_object('interrupted', true, 'reason', 'Worker aborted unexpectedly')
                         WHERE job_id = ?1 AND status = 'running'",
                        [self.master_job_id],
                    );
                    let _ = tx.execute(
                        "UPDATE processor_executions
                         SET status = 'not_started', completed_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                             diagnostics_json = json_object('not_started', true, 'reason', 'Job ended before this queued stage began')
                         WHERE job_id = ?1 AND status = 'queued'",
                        [self.master_job_id],
                    );
                    let _ = tx.execute(
                        "UPDATE processing_plans
                         SET status = 'interrupted'
                         WHERE plan_id = ?1",
                        [self.plan_id],
                    );
                    let _ = tx.execute(
                        "UPDATE evidence_jobs
                         SET status = 'interrupted', finished_at = CURRENT_TIMESTAMP,
                             error = 'Processing aborted unexpectedly before finalization'
                         WHERE id = ?1 AND status IN ('running', 'active')",
                        [self.master_job_id],
                    );
                    let _ = tx.commit();
                }
            }
            unregister_active_worker(&self.case_path, self.evidence_id);
        }
    }
}

pub struct NativeProcessingService;

impl NativeProcessingService {
    /// Inspects evidence partitions and initializes an analysis configuration.
    ///
    /// Strictly read-only: opens the case database with `SQLITE_OPEN_READ_ONLY`
    /// and never modifies the case, creates a job, or touches the evidence.
    pub fn inspect_evidence(
        case_path: &Path,
        evidence_id: i64,
        unlock_mgr: Option<&TransientUnlockManager>,
    ) -> Result<NativeAnalysisConfig> {
        let conn = kdft_case::open_existing_case_read_only(case_path, 2_000)?;
        let (source_kind, source_path): (String, String) = conn
            .query_row(
                "SELECT source_kind, source_path FROM evidence_sources WHERE id = ?1",
                [evidence_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .with_context(|| format!("evidence {evidence_id} not found"))?;
        drop(conn);

        let mut volumes = Vec::new();
        if source_kind == "image" {
            let image_path = Path::new(&source_path);
            if !image_path.exists() {
                bail!(
                    "evidence image file does not exist: {}",
                    image_path.display()
                );
            }
            let vols = list_image_volumes(image_path).with_context(|| {
                format!(
                    "inspecting volumes for evidence {evidence_id} ({})",
                    image_path.display()
                )
            })?;
            for (idx, vol) in vols.into_iter().enumerate() {
                let is_bitlocker = vol.bitlocker.is_some()
                    || vol.filesystem.to_lowercase().contains("bitlocker")
                    || vol.filesystem == BITLOCKER_LOCKED_FILESYSTEM;
                let is_unlocked = unlock_mgr.is_some_and(|m| m.is_unlocked(evidence_id, idx));
                volumes.push(VolumeInclusion::from_live_volume(
                    idx,
                    &vol,
                    is_bitlocker,
                    is_unlocked,
                    !is_bitlocker || is_unlocked,
                ));
            }
        }

        let (preset, mut processors) = if source_kind == "collected_triage" {
            let mut groups = ProcessorGroupSelection::default();
            ProcessingPreset::CollectedTriage.apply(&mut groups);
            (ProcessingPreset::CollectedTriage, groups)
        } else {
            (
                ProcessingPreset::FullForensicAnalysis,
                ProcessorGroupSelection::default(),
            )
        };
        preset.apply(&mut processors);

        Ok(NativeAnalysisConfig {
            case_path: case_path.to_path_buf(),
            evidence_id,
            evidence_path: source_path,
            source_kind,
            preset,
            volumes,
            processors,
            max_entries: 0, // 0 = unlimited
        })
    }

    /// Safe examiner-initiated cancellation that guarantees a durable state
    /// transition and never destroys a prior committed canonical generation.
    ///
    /// - If a live worker is running for `job_id`, signals cooperative
    ///   cancellation on `tracker` and persists `status = 'cancelrequested'` so
    ///   the worker exits cleanly at its next safe boundary and commits
    ///   terminal `'cancelled'`.
    /// - If no live worker owns `job_id` in this process, atomically commits
    ///   durable terminal `'cancelled'` on the job, plan, and active/queued
    ///   stages so the job can never remain stuck as `'running'`.
    pub fn request_safe_cancel(
        case_path: &Path,
        job_id: i64,
        tracker: Option<&JobProgressTracker>,
    ) -> Result<ProcessingJobState> {
        if let Some(t) = tracker {
            t.request_cancellation();
        }
        let mut conn = kdft_case::open_existing_case(case_path)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let row: Option<(i64, String)> = match tx.query_row(
            "SELECT evidence_id, status FROM evidence_jobs WHERE id = ?1",
            [job_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(err) => return Err(err.into()),
        };
        let Some((evidence_id, current_status)) = row else {
            bail!("Cannot cancel Job #{job_id}: job record not found");
        };
        let parsed_state = ProcessingJobState::from_status_str(&current_status);
        if !matches!(
            parsed_state,
            ProcessingJobState::Queued
                | ProcessingJobState::Running
                | ProcessingJobState::CancelRequested
        ) {
            tx.commit()?;
            return Ok(parsed_state);
        }

        let live_worker = active_worker_job_id(case_path, evidence_id) == Some(job_id);
        if live_worker && tracker.is_some() {
            tx.execute(
                "UPDATE evidence_jobs
                 SET status = 'cancelrequested'
                 WHERE id = ?1 AND status IN ('running', 'active', 'queued')",
                [job_id],
            )?;
            tx.commit()?;
            return Ok(ProcessingJobState::CancelRequested);
        }

        // No live worker in this process: safely commit terminal 'cancelled'
        // without touching any previously committed filesystem_entries rows.
        tx.execute(
            "UPDATE processor_executions
             SET status = 'cancelled',
                 completed_at = COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                 diagnostics_json = json_object('cancelled', true, 'reason', 'Cancelled by examiner request')
             WHERE job_id = ?1 AND status IN ('running', 'queued')",
            [job_id],
        )?;
        tx.execute(
            "UPDATE processing_plans
             SET status = 'cancelled'
             WHERE evidence_id = ?1 AND status IN ('running', 'active')",
            [evidence_id],
        )?;
        tx.execute(
            "UPDATE evidence_jobs
             SET status = 'cancelled',
                 finished_at = COALESCE(finished_at, CURRENT_TIMESTAMP),
                 error = COALESCE(error, 'Cancelled by examiner request')
             WHERE id = ?1",
            [job_id],
        )?;
        tx.commit()?;
        Ok(ProcessingJobState::Canceled)
    }

    fn parse_browser_activity_for_evidence(
        case_path: &Path,
        evidence_id: i64,
        dynamic_bitlocker: Option<(usize, &crate::unlock::TransientBitLockerCredential)>,
        tracker: &JobProgressTracker,
    ) -> Result<(usize, usize, usize, usize, usize)> {
        let candidates = kdft_case::find_browser_profile_candidates(case_path, evidence_id)?;
        let discovered = candidates.len();
        tracker.record_queued_candidates(discovered as u64);
        if candidates.is_empty() {
            return Ok((0, 0, 0, 0, 0));
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|v| v.as_nanos())
            .unwrap_or(0);
        let temp_base = std::env::temp_dir().join(format!(
            "kdft-browser-staging-{}-{}",
            std::process::id(),
            unique
        ));
        let mut total_records = 0_usize;
        let mut completed_profiles = 0_usize;
        let mut failed_profiles = 0_usize;
        let mut skipped_profiles = 0_usize;
        for (idx, candidate) in candidates.iter().enumerate() {
            if kdft_case::progress::is_cancellation_requested_active() {
                skipped_profiles += candidates.len().saturating_sub(idx);
                break;
            }
            tracker.set_current_work(
                kdft_case::progress::JobProgressPhase::Parsing,
                "browser_profile",
                candidate.profile_path.clone(),
            );
            let staging_folder = temp_base.join(format!("profile-{}", idx));
            let _ = std::fs::create_dir_all(&staging_folder);
            let export_result = if let Some((bl_vol, cred)) = dynamic_bitlocker {
                if candidate.volume_index_zero_based == Some(bl_vol) {
                    let ctx = kdft_case::BitLockerProcessingContext {
                        volume_index: bl_vol,
                        credential: cred.as_case_credential(),
                    };
                    kdft_case::export_indexed_browser_profile_with_bitlocker(
                        case_path,
                        evidence_id,
                        &candidate.profile_path,
                        bl_vol,
                        &staging_folder,
                        ctx,
                    )
                } else {
                    kdft_case::export_indexed_browser_profile(
                        case_path,
                        evidence_id,
                        &candidate.profile_path,
                        candidate.volume_index_zero_based,
                        &staging_folder,
                    )
                }
            } else {
                kdft_case::export_indexed_browser_profile(
                    case_path,
                    evidence_id,
                    &candidate.profile_path,
                    candidate.volume_index_zero_based,
                    &staging_folder,
                )
            };

            match export_result {
                Ok(files_exported) if files_exported > 0 => {
                    if let Ok(read_dir) = std::fs::read_dir(&staging_folder) {
                        let bytes: u64 = read_dir
                            .flatten()
                            .filter_map(|e| e.metadata().ok().map(|m| m.len()))
                            .sum();
                        tracker.record_bytes_read(bytes);
                    }
                    let import_opts = kdft_case::ImportBrowserArtifactsIntoEvidenceOptions {
                        evidence_id,
                        history_path: staging_folder.clone(),
                        max_visits: 0,
                        source_profile_path: candidate.profile_path.clone(),
                        volume_index_zero_based: candidate.volume_index_zero_based,
                        legacy_evidence_name: None,
                    };
                    match kdft_case::import_browser_artifacts_into_evidence(case_path, import_opts)
                    {
                        Ok(res) => {
                            total_records += res.entries_indexed;
                            completed_profiles += 1;
                            tracker.record_candidate_terminal_outcome(
                                kdft_case::progress::ProgressTerminalOutcome::Completed,
                                Some("browser_profile"),
                                Some(candidate.profile_path.clone()),
                            );
                        }
                        Err(_) => {
                            failed_profiles += 1;
                            tracker.record_candidate_terminal_outcome(
                                kdft_case::progress::ProgressTerminalOutcome::Failed,
                                Some("browser_profile"),
                                Some(candidate.profile_path.clone()),
                            );
                        }
                    }
                }
                Ok(_) => {
                    skipped_profiles += 1;
                    tracker.record_candidate_terminal_outcome(
                        kdft_case::progress::ProgressTerminalOutcome::Unsupported,
                        Some("browser_profile"),
                        Some(candidate.profile_path.clone()),
                    );
                }
                Err(_) => {
                    failed_profiles += 1;
                    tracker.record_candidate_terminal_outcome(
                        kdft_case::progress::ProgressTerminalOutcome::Failed,
                        Some("browser_profile"),
                        Some(candidate.profile_path.clone()),
                    );
                }
            }
            let _ = std::fs::remove_dir_all(&staging_folder);
        }
        let _ = std::fs::remove_dir_all(&temp_base);
        Ok((
            discovered,
            completed_profiles,
            failed_profiles,
            skipped_profiles,
            total_records,
        ))
    }

    /// Executes multi-stage forensic analysis.
    pub fn execute_analysis(
        config: &NativeAnalysisConfig,
        tracker: &JobProgressTracker,
        unlock_mgr: Option<&TransientUnlockManager>,
    ) -> Result<NativeAnalysisResult> {
        tracker.set_evidence_id(config.evidence_id);
        let mut stage_summaries = Vec::new();

        let is_collected_triage = config.preset == ProcessingPreset::CollectedTriage
            || config.source_kind == "collected_triage";
        if is_collected_triage
            && !matches!(config.source_kind.as_str(), "collected_triage" | "folder")
        {
            bail!(
                "Collected Triage preset applies only to collected_triage or folder evidence (got '{}')",
                config.source_kind
            );
        }

        let selected_vols: Vec<_> = config.volumes.iter().filter(|v| v.included).collect();
        if config.source_kind == "image" && !config.volumes.is_empty() && selected_vols.is_empty() {
            bail!("No target volumes selected for image analysis");
        }

        // Restrict multiple BitLocker volumes in a single analysis run (Requirement 7)
        let bitlocker_targets: Vec<_> = selected_vols
            .iter()
            .filter(|v| {
                v.is_bitlocker
                    || v.filesystem.to_lowercase().contains("bitlocker")
                    || v.filesystem == BITLOCKER_LOCKED_FILESYSTEM
            })
            .collect();
        if bitlocker_targets.len() > 1 {
            bail!(
                "Multiple BitLocker target volumes were selected for a single analysis run (volumes: {:?}). To preserve credential isolation and forensic integrity, run analysis on one BitLocker volume per job.",
                bitlocker_targets.iter().map(|v| v.volume_index).collect::<Vec<_>>()
            );
        }

        // The transient unlock manager is the authority at execution time. The
        // configuration flag is only a UI snapshot and may be stale after a
        // relock, so it must never authorize processing by itself.
        for vol in &bitlocker_targets {
            let has_live_credential = unlock_mgr
                .and_then(|manager| manager.get_credential(config.evidence_id, vol.volume_index))
                .is_some();
            if !has_live_credential {
                bail!(
                    "Target volume #{} ({}) is BitLocker-encrypted and locked. Unlock the volume before starting analysis.",
                    vol.volume_index,
                    vol.name
                );
            }
        }

        let dynamic_bitlocker = selected_vols.iter().find_map(|v| {
            unlock_mgr.and_then(|m| {
                m.get_credential(config.evidence_id, v.volume_index)
                    .map(|c| (v.volume_index, c))
            })
        });

        // The examiner-facing list includes both the physical LVM2 container
        // and its expanded logical volumes. Processing still enters through
        // the physical partition and expands the selected PV read-only, so an
        // LV selection must resolve back to its exact parent geometry. Never
        // submit an LV's logical length as though it were a contiguous disk
        // partition: that would fail geometry validation and, worse, imply a
        // physical mapping that LVM has not proven.
        let discovered_volumes = if config.source_kind == "image" {
            list_image_volumes(Path::new(&config.evidence_path)).unwrap_or_default()
        } else {
            Vec::new()
        };
        let target_volumes: Vec<kdft_case::VolumeTarget> =
            unique_processing_targets(&selected_vols, &discovered_volumes)
                .into_iter()
                .map(|(v, geometry)| {
                    let is_bitlocker = v.is_bitlocker
                        || v.filesystem.to_lowercase().contains("bitlocker")
                        || v.filesystem == BITLOCKER_LOCKED_FILESYSTEM;
                    let is_unlocked = is_bitlocker
                        && unlock_mgr
                            .and_then(|manager| {
                                manager.get_credential(config.evidence_id, v.volume_index)
                            })
                            .is_some();
                    let (
                        partition_table_index,
                        partition_start_offset,
                        partition_length,
                        is_lvm_logical,
                    ) = geometry;

                    kdft_case::VolumeTarget {
                        evidence_id: config.evidence_id,
                        discovered_volume_id: format!("vol-{}", v.volume_index),
                        partition_table_index,
                        partition_start_offset,
                        partition_length,
                        partition_type: None,
                        partition_guid: None,
                        filesystem_kind: Some(if is_lvm_logical {
                            "LVM2".to_string()
                        } else {
                            v.filesystem.clone()
                        }),
                        filesystem_label: Some(v.name.clone()),
                        encryption_kind: if is_bitlocker {
                            "bitlocker".to_string()
                        } else {
                            "none".to_string()
                        },
                        encryption_state: if is_bitlocker {
                            if is_unlocked {
                                "unlocked_for_session".to_string()
                            } else {
                                "locked".to_string()
                            }
                        } else {
                            "unencrypted".to_string()
                        },
                        unlocked_for_session: is_unlocked,
                        discovery_generation: 1,
                    }
                })
                .collect();

        // Reserve in-process ownership first so same-process duplicates keep
        // their established diagnostic, then acquire the cross-process OS case
        // job lock before touching durable SQLite job state so a second KDFT
        // process fails fast with CaseBusyError rather than misclassifying a
        // live Desktop/CLI job as orphaned.
        let mut worker_reservation =
            ActiveWorkerReservation::acquire(&config.case_path, config.evidence_id)?;
        let _case_job_lock = kdft_case::case_lock::CaseJobLock::try_acquire(
            &config.case_path,
            config.evidence_id,
            "forensic_analysis",
        )?;

        // Create master forensic_analysis job record, plan, and all requested stage execution records in ONE immediate transaction.
        let (master_job_id, plan_id, stage_executions) = {
            let mut conn = kdft_case::open_existing_case(&config.case_path)?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let case_id = kdft_case::active_case_id(&tx)?;

            // 1. Prevent duplicate active jobs: atomically check for existing active jobs for this evidence source.
            let mut active_stmt = tx.prepare(
                "SELECT id, status FROM evidence_jobs
                 WHERE evidence_id = ?1 AND status IN ('running', 'active', 'cancelrequested')
                 ORDER BY id DESC",
            )?;
            let active_jobs: Vec<(i64, String)> = active_stmt
                .query_map([config.evidence_id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            drop(active_stmt);

            for (active_id, _st) in &active_jobs {
                if active_worker_job_id(&config.case_path, config.evidence_id)
                    .is_some_and(|job_id| job_id > 0)
                {
                    bail!(
                        "Evidence #{} already has an active forensic analysis job (Job #{active_id}) in progress",
                        config.evidence_id
                    );
                }
            }

            // If there are orphaned active jobs without an active worker in this process, reconcile them immediately.
            if !active_jobs.is_empty() {
                tx.execute(
                    "UPDATE evidence_jobs
                     SET status = 'interrupted',
                         finished_at = COALESCE(finished_at, CURRENT_TIMESTAMP),
                         error = COALESCE(error, 'Job was interrupted by unexpected application restart')
                     WHERE evidence_id = ?1 AND status IN ('running', 'active', 'cancelrequested')",
                    [config.evidence_id],
                )?;
                tx.execute(
                    "UPDATE processor_executions
                     SET status = 'interrupted',
                         completed_at = COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                         diagnostics_json = json_object('interrupted', true, 'reason', 'Engine restarted while stage was running')
                     WHERE job_id IN (SELECT id FROM evidence_jobs WHERE evidence_id = ?1) AND status = 'running'",
                    [config.evidence_id],
                )?;
                tx.execute(
                    "UPDATE processor_executions
                     SET status = 'not_started',
                         completed_at = COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
                         diagnostics_json = json_object('not_started', true, 'reason', 'Job ended before this queued stage began')
                     WHERE job_id IN (SELECT id FROM evidence_jobs WHERE evidence_id = ?1) AND status = 'queued'",
                    [config.evidence_id],
                )?;
            }

            // 2. Insert master evidence_jobs row in 'running' status.
            let job_id: i64 = tx.query_row(
                "INSERT INTO evidence_jobs (case_id, evidence_id, job_type, status, started_at)
                 VALUES (?1, ?2, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)
                 RETURNING id",
                rusqlite::params![case_id, config.evidence_id],
                |row| row.get(0),
            )?;

            // 3. Insert processing_plans row in 'running' status.
            let target_summary = serde_json::json!({
                "target_count": target_volumes.len(),
                "targets": target_volumes,
            });
            let requested_processors = serde_json::to_value(&config.processors).unwrap_or_default();
            let plan_id: i64 = tx.query_row(
                "INSERT INTO processing_plans (
                     case_id, evidence_id, plan_type, preset_name, status,
                     target_summary_json, requested_processors_json
                 ) VALUES (?1, ?2, 'forensic_analysis', ?3, 'running', ?4, ?5)
                 RETURNING plan_id",
                rusqlite::params![
                    case_id,
                    config.evidence_id,
                    config.preset.as_str(),
                    target_summary.to_string(),
                    requested_processors.to_string(),
                ],
                |row| row.get(0),
            )?;

            // 4. Record execution rows for all requested stages in 'queued' status.
            let mut requested_stages: Vec<(&'static str, usize)> = Vec::new();
            if is_collected_triage {
                requested_stages.push(("collected_triage_manifest", 1));
            } else {
                requested_stages.push(("filesystem_inventory", 1));
            }
            if config.processors.windows_registry || config.processors.srum_network {
                requested_stages.push(("windows_registry", 2));
            }
            if config.processors.windows_event_logs
                || config.processors.lnk_jump_lists
                || config.processors.prefetch
                || config.processors.srum_network
                || config.processors.scheduled_tasks
            {
                requested_stages.push(("windows_artifacts", 3));
            }
            if config.processors.browser_activity {
                requested_stages.push(("browser_activity", 4));
            }
            if config.processors.accounts_identity {
                requested_stages.push(("accounts_identity", 5));
            }
            if config.processors.office_documents {
                requested_stages.push(("documents", 6));
            }
            if config.processors.archives_containers {
                requested_stages.push(("archives", 7));
            }
            if config.processors.email {
                requested_stages.push(("email", 8));
            }
            if config.processors.linux_system_artifacts || config.processors.aws_cloud_artifacts {
                requested_stages.push(("linux_cloud_artifacts", 9));
            }

            let mut stage_map = HashMap::new();
            for (proc_name, stage_idx) in requested_stages {
                let exec_id: i64 = tx.query_row(
                    "INSERT INTO processor_executions (
                         job_id, processor_name, stage_index, status,
                         items_discovered, items_indexed, diagnostics_json, completed_at
                     ) VALUES (?1, ?2, ?3, 'queued', 0, 0, json_object('queued', true), NULL)
                     RETURNING id",
                    rusqlite::params![job_id, proc_name, stage_idx as i64],
                    |row| row.get(0),
                )?;
                stage_map.insert(proc_name.to_string(), exec_id);
            }

            tx.commit()?;
            (job_id, plan_id, stage_map)
        };

        tracker.set_job_id(master_job_id);
        let total_stages = stage_executions.len();
        let mut coordinator = JobLifecycleCoordinator::new(
            config.case_path.clone(),
            config.evidence_id,
            master_job_id,
            plan_id,
            stage_executions,
        );
        // If promotion ever fails, coordinator Drop terminalizes the durable
        // rows and reservation Drop releases the startup slot.
        worker_reservation.promote(master_job_id)?;
        worker_reservation.hand_off();

        // Wrap the entire multi-stage analysis pipeline in with_job_progress so
        // all downstream parsers and worker pools share the active job tracker.
        let pipeline_res = kdft_case::progress::with_job_progress(
            tracker,
            || -> Result<NativeAnalysisResult> {
                // Stage 1: Collected Triage Manifest OR Filesystem Walk
                let job_ctx = kdft_case::ForensicJobContext {
                    existing_job_id: Some(master_job_id),
                    retain_job_running: true,
                };
                let (base_res, triage_manifest) = if is_collected_triage {
                    coordinator.start_stage("collected_triage_manifest")?;
                    tracker.start_stage(
                        "Collected triage discovery & candidate manifest",
                        1,
                        Some(total_stages),
                        "triage candidates",
                        if config.max_entries > 0 {
                            Some(config.max_entries as u64)
                        } else {
                            None
                        },
                    );
                    tracker.set_candidate_class("triage_candidate");
                    let triage_res = kdft_case::process_collected_triage_evidence_with_job_context(
                        &config.case_path,
                        ProcessEvidenceOptions {
                            evidence_id: config.evidence_id,
                            max_entries: config.max_entries,
                        },
                        Some(job_ctx),
                    );
                    match triage_res {
                        Ok((r, manifest)) => {
                            let snap = tracker.snapshot();
                            let (telemetry, diag) = if let Some(ref m) = manifest {
                                let discovered = m.candidates.len();
                                let mut telemetry = build_stage_telemetry(
                                    &snap,
                                    discovered,
                                    m.selected_count,
                                    0,
                                    0,
                                    m.unsupported_count + m.skipped_count,
                                    r.entries_indexed,
                                    "triage_candidate",
                                );
                                telemetry.bytes_read =
                                    telemetry.bytes_read.max(m.magic_bytes_read_total);
                                (
                                    telemetry,
                                    serde_json::json!({
                                        "triage_bundle_layout": m.detection.layout.as_str(),
                                        "triage_bundle_confidence": m.detection.confidence.as_str(),
                                        "collected_host": m.detection.collected_host,
                                        "collected_host_source": m.detection.collected_host_source,
                                        "entries_visited": m.entries_visited,
                                        "directories_visited": m.directories_visited,
                                        "magic_probes_performed": m.magic_probes_performed,
                                        "magic_bytes_read_total": m.magic_bytes_read_total,
                                        "selected_candidates": m.selected_count,
                                        "unsupported_candidates": m.unsupported_count,
                                        "skipped_candidates": m.skipped_count,
                                        "duplicate_candidates": m.duplicate_candidate_count,
                                        "family_counts": m.family_counts,
                                        "truncated": r.truncated || m.truncated,
                                        "partial": r.partial_artifact_coverage,
                                    }),
                                )
                            } else {
                                let telemetry = build_stage_telemetry(
                                    &snap,
                                    r.entries_indexed,
                                    r.entries_indexed,
                                    0,
                                    0,
                                    0,
                                    r.entries_indexed,
                                    "triage_candidate",
                                );
                                (
                                    telemetry,
                                    serde_json::json!({
                                        "truncated": r.truncated,
                                        "partial": r.partial_artifact_coverage,
                                    }),
                                )
                            };
                            coordinator.finish_stage_with_telemetry(
                                "collected_triage_manifest",
                                &r.status,
                                &telemetry,
                                &diag,
                            )?;
                            if let Some(ref m) = manifest {
                                stage_summaries.push(format!(
                                    "Collected triage manifest ({}, confidence: {}, host: {}): {} selected, {} unsupported, {} skipped, {} duplicate candidates (status: {})",
                                    m.detection.layout.display_label(),
                                    m.detection.confidence.as_str(),
                                    m.detection.collected_host,
                                    m.selected_count,
                                    m.unsupported_count,
                                    m.skipped_count,
                                    m.duplicate_candidate_count,
                                    r.status
                                ));
                            } else {
                                stage_summaries.push(format!(
                                    "Collected triage manifest: {} entries staged (status: {})",
                                    r.entries_indexed, r.status
                                ));
                            }
                            (r, manifest)
                        }
                        Err(e) => {
                            tracker.record_error(None);
                            tracker.finish(JobProgressState::Failed);
                            let orig_err = e.context("Stage 1 collected triage manifest failed");
                            if let Err(fin_err) = coordinator.finalize(
                                JobProgressState::Failed,
                                true,
                                Some(&orig_err),
                            ) {
                                return Err(anyhow!(
                                    "{orig_err}; secondary persistence failure: {fin_err}"
                                ));
                            }
                            return Err(orig_err);
                        }
                    }
                } else {
                    coordinator.start_stage("filesystem_inventory")?;
                    tracker.start_stage(
                        if config.processors.hashing_content_capture {
                            "Filesystem inventory and content capture"
                        } else {
                            "Filesystem metadata inventory"
                        },
                        1,
                        Some(total_stages),
                        "entries",
                        if config.max_entries > 0 {
                            Some(config.max_entries as u64)
                        } else {
                            None
                        },
                    );

                    let profile = ProcessingProfile {
                        capture_content: config.processors.hashing_content_capture,
                        parse_emails: config.processors.email,
                        parse_browsers: config.processors.browser_activity,
                        targeted_triage: config.preset == ProcessingPreset::IncidentResponseTriage,
                    };

                    let bitlocker_ctx = dynamic_bitlocker.as_ref().map(|(vol_idx, cred)| {
                        kdft_case::BitLockerProcessingContext {
                            volume_index: *vol_idx,
                            credential: cred.as_case_credential(),
                        }
                    });

                    tracker.set_candidate_class("filesystem_entry");
                    tracker.set_auto_advance_database_entries(true);
                    let base_res = kdft_case::process_evidence_with_targets_and_job_context(
                        &config.case_path,
                        ProcessEvidenceOptions {
                            evidence_id: config.evidence_id,
                            max_entries: config.max_entries,
                        },
                        profile,
                        bitlocker_ctx,
                        if target_volumes.is_empty() {
                            None
                        } else {
                            Some(&target_volumes)
                        },
                        Some(job_ctx),
                    );
                    tracker.set_auto_advance_database_entries(false);

                    let base_res = match base_res {
                        Ok(r) => {
                            let snap = tracker.snapshot();
                            let telemetry = build_stage_telemetry(
                                &snap,
                                r.attempt_entries_indexed.max(r.entries_indexed),
                                r.entries_indexed,
                                usize::from(r.partial_artifact_coverage),
                                snap.stage_error_count as usize,
                                snap.stage_skipped_count as usize,
                                r.entries_indexed,
                                "filesystem_entry",
                            );
                            let diag = serde_json::json!({
                                "truncated": r.truncated,
                                "partial": r.partial_artifact_coverage,
                            });
                            coordinator.finish_stage_with_telemetry(
                                "filesystem_inventory",
                                &r.status,
                                &telemetry,
                                &diag,
                            )?;
                            r
                        }
                        Err(e) => {
                            tracker.record_error(None);
                            tracker.finish(JobProgressState::Failed);
                            let orig_err = e.context("Stage 1 filesystem processing failed");
                            if let Err(fin_err) = coordinator.finalize(
                                JobProgressState::Failed,
                                true,
                                Some(&orig_err),
                            ) {
                                return Err(anyhow!(
                                    "{orig_err}; secondary persistence failure: {fin_err}"
                                ));
                            }
                            return Err(orig_err);
                        }
                    };
                    stage_summaries.push(format!(
                        "Filesystem inventory: {} entries indexed (status: {})",
                        base_res.entries_indexed, base_res.status
                    ));
                    (base_res, None)
                };

                let is_cancelled =
                    base_res.status == "cancelled" || tracker.is_cancellation_requested();
                let is_truncated = base_res.truncated;

                if is_cancelled || is_truncated {
                    let terminal = if is_cancelled {
                        JobProgressState::Cancelled
                    } else {
                        JobProgressState::Truncated
                    };
                    tracker.finish(terminal);
                    coordinator.finalize(terminal, false, None)?;
                    return Ok(NativeAnalysisResult {
                        job_id: master_job_id,
                        evidence_id: config.evidence_id,
                        entries_indexed: base_res.entries_indexed,
                        attempt_entries_indexed: base_res.attempt_entries_indexed,
                        replacement_committed: base_res.replacement_committed,
                        canonical_generation_preserved: base_res.canonical_generation_preserved,
                        retained_entry_count: base_res.retained_entry_count,
                        truncated: is_truncated,
                        partial: true,
                        cancelled: is_cancelled,
                        completed_with_diagnostics: false,
                        terminal_state: terminal,
                        stage_summaries,
                    });
                }

                let mut any_stage_diagnostics =
                    base_res.completed_with_diagnostics || base_res.partial_artifact_coverage;
                let mut any_stage_failed = false;

                // Stage 2: Windows Registry & SRUM
                if (config.processors.windows_registry || config.processors.srum_network)
                    && !tracker.is_cancellation_requested()
                {
                    coordinator.start_stage("windows_registry")?;
                    tracker.start_stage(
                        "Windows Registry & SRUM System Resource Usage",
                        2,
                        Some(total_stages),
                        "hives",
                        None,
                    );
                    tracker.set_candidate_class("registry_hive_or_srum");
                    let registry_scope = if config.processors.registry_full_tree {
                        RegistryProcessingScope::FullTree
                    } else {
                        RegistryProcessingScope::TargetedArtifacts
                    };
                    let reg_res = if let Some((vol_idx, ref cred)) = dynamic_bitlocker {
                        let ctx = kdft_case::BitLockerProcessingContext {
                            volume_index: vol_idx,
                            credential: cred.as_case_credential(),
                        };
                        parse_windows_registry_artifacts_with_bitlocker_scoped(
                            &config.case_path,
                            config.evidence_id,
                            ctx,
                            registry_scope,
                        )
                    } else {
                        parse_windows_registry_artifacts_scoped(
                            &config.case_path,
                            config.evidence_id,
                            registry_scope,
                        )
                    };
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match reg_res {
                        Ok(res) => {
                            stage_summaries.push(if registry_scope
                                == RegistryProcessingScope::FullTree
                            {
                                format!(
                                    "Registry & SRUM: {} hives parsed, {} keys and {} values materialized, {} targeted artifacts indexed (status: {})",
                                    res.hives_parsed,
                                    res.generic_keys_indexed,
                                    res.generic_values_indexed,
                                    res.targeted_artifacts_indexed(),
                                    res.status
                                )
                            } else {
                                format!(
                                    "Registry & SRUM fast triage: {} hives parsed, {} targeted artifacts indexed; generic key/value tree not materialized (status: {})",
                                    res.hives_parsed,
                                    res.targeted_artifacts_indexed(),
                                    res.status
                                )
                            });
                            let stage_status = if res.status == "cancelled" {
                                "cancelled"
                            } else if res.hives_parsed == 0 && res.status == "failed" {
                                any_stage_failed = true;
                                "failed"
                            } else if res.partial_artifact_coverage || res.status == "partial" {
                                any_stage_diagnostics = true;
                                "partial"
                            } else if res.status == "truncated"
                                || res.status == "completed_with_diagnostics"
                            {
                                any_stage_diagnostics = true;
                                "completed_with_diagnostics"
                            } else {
                                "completed"
                            };
                            let rows_produced = res.generic_keys_indexed
                                + res.generic_values_indexed
                                + res.targeted_artifacts_indexed();
                            let telemetry = build_stage_telemetry(
                                &snap,
                                res.discovered_sources(),
                                res.hives_parsed + res.srum_sources_validated,
                                0,
                                res.hives_failed + res.srum_sources_failed,
                                res.hives_cancelled + res.srum_sources_cancelled,
                                rows_produced,
                                "registry_hive_or_srum",
                            );
                            (
                                stage_status,
                                telemetry,
                                serde_json::json!({
                                    "derived_registry_values": res.generic_values_indexed,
                                    "registry_scope": res.registry_scope,
                                    "targeted_artifacts_indexed": res.targeted_artifacts_indexed(),
                                    "sources_discovered": res.discovered_sources(),
                                    "terminal_sources": res.terminal_sources(),
                                    "hives_found": res.hives_found,
                                    "hives_parsed": res.hives_parsed,
                                    "hives_failed": res.hives_failed,
                                    "hives_cancelled": res.hives_cancelled,
                                    "srum_sources_seen": res.srum_sources_seen,
                                    "srum_sources_validated": res.srum_sources_validated,
                                    "srum_sources_failed": res.srum_sources_failed,
                                    "srum_sources_cancelled": res.srum_sources_cancelled,
                                    "status": res.status,
                                    "partial_artifact_coverage": res.partial_artifact_coverage,
                                }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            stage_summaries.push(format!("Registry & SRUM note: {e}"));
                            (
                                "failed",
                                build_stage_telemetry(
                                    &snap,
                                    0,
                                    0,
                                    0,
                                    1,
                                    0,
                                    0,
                                    "registry_hive_or_srum",
                                ),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry(
                        "windows_registry",
                        status,
                        &telemetry,
                        &diag,
                    )?;
                }

                // Stage 3: Windows Artifacts (Event logs, LNK, Prefetch, Tasks)
                if (config.processors.windows_event_logs
                    || config.processors.lnk_jump_lists
                    || config.processors.prefetch
                    || config.processors.scheduled_tasks)
                    && !tracker.is_cancellation_requested()
                {
                    coordinator.start_stage("windows_artifacts")?;
                    tracker.start_stage(
                        "Windows Artifacts & Event Logs",
                        3,
                        Some(total_stages),
                        "artifacts",
                        None,
                    );
                    tracker.set_candidate_class("windows_artifact_source");
                    let filter = WindowsArtifactFilter {
                        lnk_jump_lists: config.processors.lnk_jump_lists,
                        prefetch: config.processors.prefetch,
                        windows_event_logs: config.processors.windows_event_logs,
                        scheduled_tasks: config.processors.scheduled_tasks,
                    };
                    let win_res = if let Some((vol_idx, ref cred)) = dynamic_bitlocker {
                        let ctx = kdft_case::BitLockerProcessingContext {
                            volume_index: vol_idx,
                            credential: cred.as_case_credential(),
                        };
                        parse_windows_artifacts_with_bitlocker_and_filter(
                            &config.case_path,
                            config.evidence_id,
                            ctx,
                            filter,
                        )
                    } else {
                        parse_windows_artifacts_with_filter(
                            &config.case_path,
                            config.evidence_id,
                            filter,
                        )
                    };
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match win_res {
                        Ok(res) => {
                            stage_summaries.push(format!(
                                "Windows artifacts: {} derived entries",
                                res.derived_entries
                            ));
                            let stage_stat = if res.status == "cancelled" {
                                "cancelled"
                            } else if res.status == "failed"
                                || (res.parsed_sources == 0 && res.failed_sources > 0)
                            {
                                any_stage_failed = true;
                                "failed"
                            } else if res.failed_sources > 0
                                || res.partial_sources > 0
                                || res.reused_partial_sources > 0
                            {
                                any_stage_diagnostics = true;
                                "partial"
                            } else if res.status == "truncated"
                                || !res.supported_scope_complete
                                || res.diagnostic_count > 0
                            {
                                any_stage_diagnostics = true;
                                "completed_with_diagnostics"
                            } else {
                                "completed"
                            };
                            let completed = res
                                .parsed_sources
                                .saturating_sub(res.partial_sources)
                                .saturating_add(res.up_to_date_sources_skipped)
                                as usize;
                            let telemetry = build_stage_telemetry(
                                &snap,
                                res.supported_source_count as usize,
                                completed,
                                res.partial_sources as usize,
                                res.failed_sources as usize,
                                res.cancelled_sources as usize,
                                res.derived_entries as usize,
                                "windows_artifact_source",
                            );
                            (
                                stage_stat,
                                telemetry,
                                serde_json::json!({
                                    "derived_entries": res.derived_entries,
                                    "sources_discovered": res.supported_source_count,
                                    "terminal_sources": res.up_to_date_sources_skipped + res.parsed_sources + res.failed_sources + res.cancelled_sources,
                                    "up_to_date_sources": res.up_to_date_sources_skipped,
                                    "parsed_sources": res.parsed_sources,
                                    "failed_sources": res.failed_sources,
                                    "cancelled_sources": res.cancelled_sources,
                                    "partial_sources": res.partial_sources,
                                    "status": res.status,
                                }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            stage_summaries.push(format!("Windows artifacts note: {e}"));
                            (
                                "failed",
                                build_stage_telemetry(
                                    &snap,
                                    0,
                                    0,
                                    0,
                                    1,
                                    0,
                                    0,
                                    "windows_artifact_source",
                                ),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry(
                        "windows_artifacts",
                        status,
                        &telemetry,
                        &diag,
                    )?;
                }

                // Stage 4: Web Browser Activity
                if config.processors.browser_activity && !tracker.is_cancellation_requested() {
                    coordinator.start_stage("browser_activity")?;
                    tracker.start_stage(
                        "Web Browser Activity",
                        4,
                        Some(total_stages),
                        "profiles",
                        None,
                    );
                    tracker.set_candidate_class("browser_profile");
                    let b_res = Self::parse_browser_activity_for_evidence(
                        &config.case_path,
                        config.evidence_id,
                        dynamic_bitlocker.as_ref().map(|(v, c)| (*v, c)),
                        tracker,
                    );
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match b_res {
                        Ok((discovered, completed, failed, skipped, records_count)) => {
                            stage_summaries
                                .push(format!("Browser: {records_count} activity records indexed"));
                            let status = if failed > 0 && completed == 0 {
                                any_stage_failed = true;
                                "failed"
                            } else if failed > 0 {
                                any_stage_diagnostics = true;
                                "partial"
                            } else {
                                "completed"
                            };
                            (
                                status,
                                build_stage_telemetry(
                                    &snap,
                                    discovered,
                                    completed,
                                    0,
                                    failed,
                                    skipped,
                                    records_count,
                                    "browser_profile",
                                ),
                                serde_json::json!({
                                    "profiles_discovered": discovered,
                                    "profiles_completed": completed,
                                    "profiles_failed": failed,
                                    "profiles_skipped": skipped,
                                    "records_indexed": records_count,
                                }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            stage_summaries.push(format!("Browser note: {e}"));
                            (
                                "failed",
                                build_stage_telemetry(&snap, 0, 0, 0, 1, 0, 0, "browser_profile"),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry(
                        "browser_activity",
                        status,
                        &telemetry,
                        &diag,
                    )?;
                }

                // Stage 5: Accounts and Identity
                if config.processors.accounts_identity && !tracker.is_cancellation_requested() {
                    coordinator.start_stage("accounts_identity")?;
                    tracker.start_stage(
                        "Accounts and Identity",
                        5,
                        Some(total_stages),
                        "accounts",
                        None,
                    );
                    tracker.set_candidate_class("identity_hive");
                    let id_res = parse_identity_artifacts(&config.case_path, config.evidence_id);
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match id_res {
                        Ok(res) => {
                            let rows = res.local_accounts_indexed + res.user_profiles_indexed;
                            stage_summaries.push(format!(
                                "Identity: {} local accounts, {} profiles",
                                res.local_accounts_indexed, res.user_profiles_indexed
                            ));
                            (
                                "completed",
                                build_stage_telemetry(
                                    &snap,
                                    rows,
                                    rows,
                                    0,
                                    0,
                                    0,
                                    rows,
                                    "identity_hive",
                                ),
                                serde_json::json!({
                                    "local_accounts": res.local_accounts_indexed,
                                    "user_profiles": res.user_profiles_indexed,
                                }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            (
                                "failed",
                                build_stage_telemetry(&snap, 0, 0, 0, 1, 0, 0, "identity_hive"),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry(
                        "accounts_identity",
                        status,
                        &telemetry,
                        &diag,
                    )?;
                }

                // Stage 6: Documents and Office
                if config.processors.office_documents && !tracker.is_cancellation_requested() {
                    coordinator.start_stage("documents")?;
                    tracker.start_stage(
                        "Office & Document Metadata",
                        6,
                        Some(total_stages),
                        "documents",
                        None,
                    );
                    tracker.set_candidate_class("document_file");
                    let doc_res = parse_document_artifacts(&config.case_path, config.evidence_id);
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match doc_res {
                        Ok(res) => {
                            stage_summaries.push(format!(
                                "Documents: {} parsed, {} segments",
                                res.documents_parsed, res.segments_indexed
                            ));
                            (
                                "completed",
                                build_stage_telemetry(
                                    &snap,
                                    res.documents_parsed,
                                    res.documents_parsed,
                                    0,
                                    0,
                                    0,
                                    res.segments_indexed,
                                    "document_file",
                                ),
                                serde_json::json!({
                                    "documents_parsed": res.documents_parsed,
                                    "segments_indexed": res.segments_indexed,
                                }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            (
                                "failed",
                                build_stage_telemetry(&snap, 0, 0, 0, 1, 0, 0, "document_file"),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry(
                        "documents",
                        status,
                        &telemetry,
                        &diag,
                    )?;
                }

                // Stage 7: Archives and Containers
                if config.processors.archives_containers && !tracker.is_cancellation_requested() {
                    coordinator.start_stage("archives")?;
                    tracker.start_stage(
                        "Archives and Containers",
                        7,
                        Some(total_stages),
                        "archives",
                        None,
                    );
                    tracker.set_candidate_class("archive_container");
                    let arc_res = parse_archive_artifacts(&config.case_path, config.evidence_id);
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match arc_res {
                        Ok(res) => {
                            stage_summaries
                                .push(format!("Archives: {} members indexed", res.members_indexed));
                            (
                                "completed",
                                build_stage_telemetry(
                                    &snap,
                                    res.members_indexed,
                                    res.members_indexed,
                                    0,
                                    0,
                                    0,
                                    res.members_indexed,
                                    "archive_container",
                                ),
                                serde_json::json!({ "members_indexed": res.members_indexed }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            (
                                "failed",
                                build_stage_telemetry(&snap, 0, 0, 0, 1, 0, 0, "archive_container"),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator
                        .finish_stage_with_telemetry("archives", status, &telemetry, &diag)?;
                }

                // Stage 8: Embedded Mailboxes
                if config.processors.email && !tracker.is_cancellation_requested() {
                    coordinator.start_stage("email")?;
                    tracker.start_stage(
                        "Embedded Mailboxes",
                        8,
                        Some(total_stages),
                        "mailboxes",
                        None,
                    );
                    tracker.set_candidate_class("mailbox_container");
                    let eml_res =
                        parse_embedded_mailboxes(&config.case_path, config.evidence_id, 0);
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match eml_res {
                        Ok(res) => {
                            stage_summaries.push(format!(
                                "Mailboxes: {} entries indexed",
                                res.entries_indexed
                            ));
                            (
                                "completed",
                                build_stage_telemetry(
                                    &snap,
                                    res.entries_indexed,
                                    res.entries_indexed,
                                    0,
                                    0,
                                    0,
                                    res.entries_indexed,
                                    "mailbox_container",
                                ),
                                serde_json::json!({ "entries_indexed": res.entries_indexed }),
                            )
                        }
                        Err(e) => {
                            any_stage_failed = true;
                            (
                                "failed",
                                build_stage_telemetry(&snap, 0, 0, 0, 1, 0, 0, "mailbox_container"),
                                serde_json::json!({ "error": e.to_string() }),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry("email", status, &telemetry, &diag)?;
                }

                // Stage 9: native Linux and AWS triage artifacts. One bounded
                // source pass serves both independently selectable families.
                if (config.processors.linux_system_artifacts
                    || config.processors.aws_cloud_artifacts)
                    && !tracker.is_cancellation_requested()
                {
                    coordinator.start_stage("linux_cloud_artifacts")?;
                    tracker.start_stage(
                        "Linux and AWS Artifacts",
                        9,
                        Some(total_stages),
                        "sources",
                        None,
                    );
                    tracker.set_candidate_class("linux_cloud_source");
                    let parse_result = parse_linux_cloud_artifacts(
                        &config.case_path,
                        config.evidence_id,
                        LinuxCloudArtifactFilter {
                            linux_system_artifacts: config.processors.linux_system_artifacts,
                            aws_cloud_artifacts: config.processors.aws_cloud_artifacts,
                        },
                    );
                    let snap = tracker.snapshot();
                    let (status, telemetry, diag) = match parse_result {
                        Ok(result) => {
                            let status = if result.status == "cancelled"
                                || tracker.is_cancellation_requested()
                            {
                                "cancelled"
                            } else if result.sources_failed > 0 || result.truncated {
                                any_stage_diagnostics = true;
                                "partial"
                            } else if result.sources_unsupported > 0 {
                                any_stage_diagnostics = true;
                                "completed_with_diagnostics"
                            } else {
                                "completed"
                            };
                            stage_summaries.push(format!(
                                "Linux/AWS: {} Linux and {} AWS parsed records from {} source(s) ({} unsupported, {} diagnostic records, {} failed)",
                                result.linux_records_indexed,
                                result.aws_records_indexed,
                                result.sources_parsed,
                                result.sources_unsupported,
                                result.diagnostic_records_indexed,
                                result.sources_failed
                            ));
                            let telemetry = build_stage_telemetry(
                                &snap,
                                result.sources_seen,
                                result.sources_parsed,
                                0,
                                result.sources_failed,
                                result.sources_unsupported + result.sources_cancelled,
                                result.records_indexed,
                                "linux_cloud_source",
                            );
                            (status, telemetry, serde_json::json!(result))
                        }
                        Err(error) => {
                            any_stage_failed = true;
                            (
                                "failed",
                                build_stage_telemetry(
                                    &snap,
                                    0,
                                    0,
                                    0,
                                    1,
                                    0,
                                    0,
                                    "linux_cloud_source",
                                ),
                                serde_json::json!({"error": error.to_string()}),
                            )
                        }
                    };
                    coordinator.finish_stage_with_telemetry(
                        "linux_cloud_artifacts",
                        status,
                        &telemetry,
                        &diag,
                    )?;
                }

                // Stamp collected-host & triage-bundle provenance onto all
                // derived parser rows so every EVTX, Registry, Prefetch, LNK,
                // Jump List, Scheduled Task, SRUM, Browser, and Identity row
                // retains the collected host and relative source path.
                if let Some(ref manifest) = triage_manifest {
                    if !tracker.is_cancellation_requested() {
                        if let Err(err) =
                            kdft_case::collected_triage::stamp_collected_triage_provenance(
                                &config.case_path,
                                config.evidence_id,
                                manifest,
                            )
                        {
                            any_stage_diagnostics = true;
                            stage_summaries
                                .push(format!("Collected triage provenance stamping note: {err}"));
                        }
                    }
                }

                let terminal = if tracker.is_cancellation_requested() {
                    JobProgressState::Cancelled
                } else if any_stage_failed {
                    if base_res.entries_indexed == 0 && stage_summaries.len() <= 1 {
                        JobProgressState::Failed
                    } else {
                        JobProgressState::Truncated
                    }
                } else if any_stage_diagnostics {
                    JobProgressState::CompleteWithDiagnostics
                } else {
                    JobProgressState::Complete
                };

                tracker.finish(terminal);
                coordinator.finalize(terminal, any_stage_diagnostics, None)?;

                Ok(NativeAnalysisResult {
                    job_id: master_job_id,
                    evidence_id: config.evidence_id,
                    entries_indexed: base_res.entries_indexed,
                    attempt_entries_indexed: base_res.attempt_entries_indexed,
                    replacement_committed: base_res.replacement_committed,
                    canonical_generation_preserved: base_res.canonical_generation_preserved,
                    retained_entry_count: base_res.retained_entry_count,
                    truncated: false,
                    partial: terminal != JobProgressState::Complete,
                    cancelled: tracker.is_cancellation_requested(),
                    completed_with_diagnostics: base_res.completed_with_diagnostics
                        || any_stage_diagnostics,
                    terminal_state: terminal,
                    stage_summaries,
                })
            },
        );

        match pipeline_res {
            Ok(res) => Ok(res),
            Err(err) => {
                tracker.finish(JobProgressState::Failed);
                if let Err(fin_err) =
                    coordinator.finalize(JobProgressState::Failed, true, Some(&err))
                {
                    return Err(anyhow!(
                        "{err}; secondary lifecycle persistence failure: {fin_err}"
                    ));
                }
                Err(err)
            }
        }
    }

    /// Lists recorded processor execution stages for a specific job from `processor_executions`.
    /// Backward-compatible with older case schemas that predate the extended telemetry columns.
    pub fn list_processor_executions_for_job(
        conn: &rusqlite::Connection,
        job_id: i64,
    ) -> Result<Vec<ProcessorExecutionRecord>> {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT id, job_id, processor_name, stage_index, status, started_at, completed_at,
                    items_discovered, items_indexed, diagnostics_json,
                    elapsed_ms, candidates_completed, candidates_partial, candidates_failed,
                    candidates_skipped, rows_produced, bytes_read, current_rate_per_sec,
                    last_terminal_progress_at, blocking_candidate_class, stall_status
             FROM processor_executions
             WHERE job_id = ?1
             ORDER BY stage_index ASC, id ASC",
        ) {
            let rows = stmt.query_map([job_id], |row| {
                Ok(ProcessorExecutionRecord {
                    id: row.get(0)?,
                    job_id: row.get(1)?,
                    processor_name: row.get(2)?,
                    stage_index: row.get(3)?,
                    status: row.get(4)?,
                    started_at: row.get(5)?,
                    completed_at: row.get(6)?,
                    items_discovered: row.get::<_, i64>(7).map(|v| v.max(0) as usize).unwrap_or(0),
                    items_indexed: row.get::<_, i64>(8).map(|v| v.max(0) as usize).unwrap_or(0),
                    diagnostics_json: row.get(9)?,
                    elapsed_ms: row.get::<_, i64>(10).map(|v| v.max(0) as u64).unwrap_or(0),
                    candidates_completed: row
                        .get::<_, i64>(11)
                        .map(|v| v.max(0) as usize)
                        .unwrap_or(0),
                    candidates_partial: row
                        .get::<_, i64>(12)
                        .map(|v| v.max(0) as usize)
                        .unwrap_or(0),
                    candidates_failed: row
                        .get::<_, i64>(13)
                        .map(|v| v.max(0) as usize)
                        .unwrap_or(0),
                    candidates_skipped: row
                        .get::<_, i64>(14)
                        .map(|v| v.max(0) as usize)
                        .unwrap_or(0),
                    rows_produced: row
                        .get::<_, i64>(15)
                        .map(|v| v.max(0) as usize)
                        .unwrap_or(0),
                    bytes_read: row.get::<_, i64>(16).map(|v| v.max(0) as u64).unwrap_or(0),
                    current_rate_per_sec: row.get(17)?,
                    last_terminal_progress_at: row.get(18)?,
                    blocking_candidate_class: row.get(19)?,
                    stall_status: row
                        .get::<_, Option<String>>(20)?
                        .unwrap_or_else(|| "healthy".to_string()),
                })
            })?;
            let mut list = Vec::new();
            for entry in rows.flatten() {
                list.push(entry);
            }
            return Ok(list);
        }

        let mut stmt = match conn.prepare(
            "SELECT id, job_id, processor_name, stage_index, status, started_at, completed_at, items_discovered, items_indexed, diagnostics_json
             FROM processor_executions
             WHERE job_id = ?1
             ORDER BY stage_index ASC, id ASC",
        ) {
            Ok(stmt) => stmt,
            Err(_) => return Ok(Vec::new()),
        };
        let rows = stmt.query_map([job_id], |row| {
            let items_indexed = row.get::<_, i64>(8).map(|v| v.max(0) as usize).unwrap_or(0);
            Ok(ProcessorExecutionRecord {
                id: row.get(0)?,
                job_id: row.get(1)?,
                processor_name: row.get(2)?,
                stage_index: row.get(3)?,
                status: row.get(4)?,
                started_at: row.get(5)?,
                completed_at: row.get(6)?,
                items_discovered: row.get::<_, i64>(7).map(|v| v.max(0) as usize).unwrap_or(0),
                items_indexed,
                diagnostics_json: row.get(9)?,
                elapsed_ms: 0,
                candidates_completed: items_indexed,
                candidates_partial: 0,
                candidates_failed: 0,
                candidates_skipped: 0,
                rows_produced: items_indexed,
                bytes_read: 0,
                current_rate_per_sec: None,
                last_terminal_progress_at: None,
                blocking_candidate_class: None,
                stall_status: "healthy".to_string(),
            })
        })?;
        let mut list = Vec::new();
        for entry in rows.flatten() {
            list.push(entry);
        }
        Ok(list)
    }

    /// Lists persisted processing jobs from the case SQLite database.
    pub fn list_jobs(case_path: &Path) -> Result<Vec<ProcessingJobRecord>> {
        let conn = rusqlite::Connection::open(case_path)?;
        let mut stmt = conn.prepare(
            "SELECT j.id, j.evidence_id, COALESCE(e.display_name, 'Evidence #' || j.evidence_id),
                    j.job_type, j.status, j.started_at, j.finished_at, j.error
             FROM evidence_jobs j
             LEFT JOIN evidence_sources e ON e.id = j.evidence_id
             ORDER BY j.id DESC
             LIMIT 50",
        )?;
        let rows = stmt.query_map([], |row| {
            let id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let evidence_name: String = row.get(2)?;
            let job_type: String = row.get(3)?;
            let raw_status: String = row.get(4)?;
            let started_at: Option<String> = row.get(5)?;
            let finished_at: Option<String> = row.get(6)?;
            let error: Option<String> = row.get(7)?;
            let status = ProcessingJobState::from_status_str(&raw_status);
            Ok(ProcessingJobRecord {
                id,
                evidence_id,
                evidence_name,
                job_type,
                status,
                raw_status,
                started_at,
                finished_at,
                error,
                stage_executions: Vec::new(),
            })
        })?;
        let mut records = Vec::new();
        for mut rec in rows.flatten() {
            rec.stage_executions =
                Self::list_processor_executions_for_job(&conn, rec.id).unwrap_or_default();
            records.push(rec);
        }
        Ok(records)
    }

    /// Reconciles dangling active/running jobs and stages left by an abrupt process termination.
    pub fn reconcile_orphaned_jobs_in_case(case_path: &Path) -> Result<usize> {
        // Keep the desktop entry point and the public free function on one
        // implementation. The shared implementation checks the in-process
        // worker registry before classifying a durable running row as an
        // orphan; bypassing that check can interrupt a live job when a case
        // view is refreshed or reopened in the same application process.
        reconcile_orphaned_jobs_in_case(case_path)
    }

    /// Evaluates verifiable coverage records for all artifact processors based on database contents.
    pub fn get_coverage_records(
        case_path: &Path,
        evidence_id: Option<i64>,
    ) -> Result<Vec<ProcessorCoverageRecord>> {
        let conn = rusqlite::Connection::open(case_path)?;
        // Coverage uses the same persisted, partial expression indexes as the
        // Artifacts catalog. Build only the two grouping indexes required by
        // this projection. This direct compatibility path also supports older
        // KDFT databases that predate schema_migrations.
        conn.execute_batch(
            "PRAGMA temp_store = FILE;
             CREATE INDEX IF NOT EXISTS ix_filesystem_entries_artifact_catalog
             ON filesystem_entries(
                 case_id,
                 evidence_id,
                 COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized'),
                 COALESCE(json_extract(metadata_json, '$.category_sub'), ''),
                 logical_path,
                 id
             )
             WHERE (entry_kind != 'directory'
                    OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                       IN ('registry_hive', 'registry_key'))
               AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
               AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                   NOT IN ('filesystem_parser_error', 'filesystem_parser_summary');
             CREATE INDEX IF NOT EXISTS ix_filesystem_entries_artifact_catalog_all
             ON filesystem_entries(
                 case_id,
                 COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized'),
                 COALESCE(json_extract(metadata_json, '$.category_sub'), ''),
                 logical_path,
                 id
             )
             WHERE (entry_kind != 'directory'
                    OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                       IN ('registry_hive', 'registry_key'))
               AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
               AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                   NOT IN ('filesystem_parser_error', 'filesystem_parser_summary');",
        )
        .context("preparing bounded processor-coverage catalog indexes")?;
        let case_id = active_case_id(&conn)?;
        let mut records = Vec::new();

        // Check whether processor_executions exists
        let has_proc_execs = conn
            .prepare("SELECT 1 FROM processor_executions LIMIT 0")
            .is_ok();
        let mut execution_map: std::collections::HashMap<
            String,
            (String, usize, usize, serde_json::Value),
        > = std::collections::HashMap::new();
        if has_proc_execs {
            let mut stmt = conn.prepare(
                "SELECT processor_name, status, items_indexed, items_discovered,
                        diagnostics_json
                 FROM processor_executions
                 WHERE (?1 IS NULL OR job_id IN (SELECT id FROM evidence_jobs WHERE evidence_id = ?1))
                 ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([evidence_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2).map(|v| v.max(0) as usize).unwrap_or(0),
                    row.get::<_, i64>(3).map(|v| v.max(0) as usize).unwrap_or(0),
                    row.get::<_, Option<String>>(4)?
                        .and_then(|value| serde_json::from_str(&value).ok())
                        .unwrap_or_else(|| serde_json::json!({})),
                ))
            })?;
            for (name, status, indexed, disc, diagnostics) in rows.flatten() {
                execution_map.insert(name, (status, indexed, disc, diagnostics));
            }
        }

        // Helper to resolve processor coverage status
        let resolve_coverage = |group_name: &str,
                                scope: &str,
                                proc_key: Option<&str>,
                                row_count: usize|
         -> ProcessorCoverageRecord {
            if let Some(key) = proc_key {
                let exec_entry = execution_map.get(key).or_else(|| {
                    if key == "filesystem_walk" {
                        execution_map
                            .get("filesystem_inventory")
                            .or_else(|| execution_map.get("collected_triage_manifest"))
                    } else {
                        None
                    }
                });
                if let Some((status, indexed, disc, _diagnostics)) = exec_entry {
                    let (disp_status, msg) = match status.as_str() {
                        "completed" => (
                            "Complete".to_string(),
                            Some(format!(
                                "Execution complete: {indexed} of {disc} candidate sources reached a terminal outcome; {row_count} output rows are available."
                            )),
                        ),
                        "completed_with_diagnostics" => (
                            "Complete (with warnings)".to_string(),
                            Some(format!(
                                "Execution completed with diagnostics: {indexed} of {disc} candidate sources reached a terminal outcome; {row_count} output rows are available."
                            )),
                        ),
                        "partial" => (
                            "Partial".to_string(),
                            Some("Processor stopped or was truncated before finishing all candidates.".to_string()),
                        ),
                        "canceled" | "cancelled" => (
                            "Canceled".to_string(),
                            Some(format!(
                                "Latest processor execution was canceled by the examiner; {row_count} persisted output rows are currently available and may include an earlier committed generation."
                            )),
                        ),
                        "failed" => (
                            "Failed".to_string(),
                            Some(format!(
                                "Latest processor execution failed; {row_count} persisted output rows are currently available and may include an earlier committed generation."
                            )),
                        ),
                        "running" => (
                            "Active".to_string(),
                            Some(format!(
                                "Processor is executing: {indexed} of {disc} candidate sources are terminal; {row_count} output rows are currently available."
                            )),
                        ),
                        "queued" => (
                            "Queued".to_string(),
                            Some(format!(
                                "Processor has not started; {row_count} output rows from earlier executions remain available."
                            )),
                        ),
                        "not_started" => (
                            "Not started".to_string(),
                            Some(format!(
                                "Processor did not start; {row_count} output rows from earlier executions remain available."
                            )),
                        ),
                        "interrupted" => (
                            "Interrupted".to_string(),
                            Some(format!(
                                "Latest processor execution was interrupted; {row_count} persisted output rows are currently available and may include an earlier committed generation."
                            )),
                        ),
                        other => (other.to_string(), None),
                    };
                    return ProcessorCoverageRecord {
                        group_name: group_name.to_string(),
                        scope: scope.to_string(),
                        status: disp_status,
                        count: row_count,
                        message: msg,
                    };
                }
            }
            ProcessorCoverageRecord {
                group_name: group_name.to_string(),
                scope: scope.to_string(),
                status: projected_output_status(row_count),
                count: row_count,
                message: projected_output_message(row_count),
            }
        };

        // One indexed category aggregation replaces the previous sequence of
        // JSON predicates and path wildcards, each of which scanned the whole
        // filesystem_entries table on large cases.
        let catalog_sql = if evidence_id.is_some() {
            "SELECT COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized'),
                    COALESCE(json_extract(metadata_json, '$.category_sub'), ''),
                    COUNT(*)
               FROM filesystem_entries
              WHERE case_id = ?1 AND evidence_id = ?2
                AND (entry_kind != 'directory'
                     OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                        IN ('registry_hive', 'registry_key'))
                AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
                AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                    NOT IN ('filesystem_parser_error', 'filesystem_parser_summary')
              GROUP BY 1, 2"
        } else {
            "SELECT COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized'),
                    COALESCE(json_extract(metadata_json, '$.category_sub'), ''),
                    COUNT(*)
               FROM filesystem_entries
              WHERE case_id = ?1
                AND (entry_kind != 'directory'
                     OR COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                        IN ('registry_hive', 'registry_key'))
                AND COALESCE(json_extract(metadata_json, '$.category_hidden'), 0) <> 1
                AND COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                    NOT IN ('filesystem_parser_error', 'filesystem_parser_summary')
              GROUP BY 1, 2"
        };
        let mut catalog_stmt = conn.prepare(catalog_sql)?;
        let mut catalog_counts = std::collections::HashMap::<(String, String), usize>::new();
        if let Some(evidence_id) = evidence_id {
            let rows = catalog_stmt.query_map(rusqlite::params![case_id, evidence_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?.max(0) as usize,
                ))
            })?;
            for row in rows {
                let (main, sub, count) = row?;
                catalog_counts.insert((main, sub), count);
            }
        } else {
            let rows = catalog_stmt.query_map([case_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?.max(0) as usize,
                ))
            })?;
            for row in rows {
                let (main, sub, count) = row?;
                catalog_counts.insert((main, sub), count);
            }
        }
        drop(catalog_stmt);

        let count_main = |main: &str| -> usize {
            catalog_counts
                .iter()
                .filter(|((candidate, _), _)| candidate == main)
                .map(|(_, count)| *count)
                .sum()
        };
        let count_sub = |main: &str, sub: &str| -> usize {
            catalog_counts
                .get(&(main.to_string(), sub.to_string()))
                .copied()
                .unwrap_or(0)
        };
        let diagnostic_count = |processor: &str, fields: &[&str]| -> usize {
            execution_map
                .get(processor)
                .map(|(_, _, _, diagnostics)| {
                    fields
                        .iter()
                        .filter_map(|field| diagnostics.get(*field))
                        .filter_map(serde_json::Value::as_u64)
                        .filter_map(|value| usize::try_from(value).ok())
                        .max()
                        .unwrap_or(0)
                })
                .unwrap_or(0)
        };

        let fs_count: usize = if let Some(evidence_id) = evidence_id {
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE case_id = ?1 AND evidence_id = ?2",
                rusqlite::params![case_id, evidence_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE case_id = ?1",
                [case_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0)
            .max(0) as usize
        };
        records.push(resolve_coverage(
            "Filesystem & NTFS Metadata",
            "All allocated and indexed files",
            Some("filesystem_walk"),
            fs_count,
        ));

        let del_count = count_sub("Recovery", "Deleted files");
        records.push(resolve_coverage(
            "Deleted & Recovery Records",
            "Carved and flagged deleted MFT entries",
            Some("filesystem_walk"),
            del_count,
        ));

        // Targeted Registry findings are intentionally categorized by their
        // forensic meaning (execution, identity, networking, and so on), not
        // forced into a Registry-only tree.  The persisted processor
        // diagnostics therefore provide the authoritative output-row count.
        let reg_count = count_main("Windows Registry").max(diagnostic_count(
            "windows_registry",
            &["targeted_artifacts_indexed", "derived_registry_values"],
        ));
        records.push(resolve_coverage(
            "Windows Registry",
            "System, SAM, Software, NTUSER hives",
            Some("windows_registry"),
            reg_count,
        ));

        let evtx_count = count_sub("Operating System", "Windows EVTX records");
        records.push(resolve_coverage(
            "Windows Event Logs",
            "Winevt/Logs EVTX records",
            Some("windows_artifacts"),
            evtx_count,
        ));

        let web_count = count_main("Web Activity");
        records.push(resolve_coverage(
            "Web Browsers",
            "Chrome, Edge, Firefox history & cache",
            Some("browser_activity"),
            web_count,
        ));

        let pf_count = count_sub("Program Execution", "Execution artifacts");
        records.push(resolve_coverage(
            "Prefetch & Execution",
            "Windows Prefetch (*.pf)",
            Some("windows_artifacts"),
            pf_count,
        ));

        let lnk_count = count_sub("Program Execution", "Shortcuts and jump lists");
        records.push(resolve_coverage(
            "LNK & Jump Lists",
            "Shell shortcuts and AutomaticDestinations",
            Some("windows_artifacts"),
            lnk_count,
        ));

        // The document category is a source-file catalog. Parsed document
        // output is stored as searchable text segments on those source rows,
        // so counting catalog files would misstate parser output coverage.
        let doc_count = diagnostic_count("documents", &["segments_indexed"]);
        records.push(resolve_coverage(
            "Documents & Office",
            "Parsed Office, PDF, and text segments",
            Some("documents"),
            doc_count,
        ));

        let id_count = count_main("Accounts and Identity");
        records.push(resolve_coverage(
            "Accounts & Identity",
            "User profiles, security identifiers",
            Some("accounts_identity"),
            id_count,
        ));

        // Exclude explicit unsupported-source diagnostic records from the
        // parsed Linux artifact count so diagnostic rows are never reported as
        // successfully parsed Linux artifacts.
        let linux_diagnostic_rows = count_sub("Linux Artifacts", "Unsupported Binary Logs");
        let linux_parsed_rows = count_main("Linux Artifacts").saturating_sub(linux_diagnostic_rows);
        let linux_count = linux_parsed_rows.max(diagnostic_count(
            "linux_cloud_artifacts",
            &["linux_records_indexed"],
        ));
        records.push(resolve_coverage(
            "Linux System & Logs",
            "Linux accounts, host configuration, audit, authentication, and system logs",
            Some("linux_cloud_artifacts"),
            linux_count,
        ));

        let aws_count = count_main("AWS Cloud Artifacts").max(diagnostic_count(
            "linux_cloud_artifacts",
            &["aws_records_indexed"],
        ));
        records.push(resolve_coverage(
            "AWS Cloud Artifacts",
            "CloudTrail, GuardDuty, VPC Flow Logs, and value-withheld AWS profiles",
            Some("linux_cloud_artifacts"),
            aws_count,
        ));

        records.push(ProcessorCoverageRecord {
            group_name: "SQLite Databases".to_string(),
            scope: "Arbitrary SQLite schema recovery".to_string(),
            status: "Unsupported".to_string(),
            count: 0,
            message: Some("SQLite database parser is not implemented in this build.".to_string()),
        });

        records.push(ProcessorCoverageRecord {
            group_name: "Pictures & Media Metadata".to_string(),
            scope: "EXIF and media stream analysis".to_string(),
            status: "Unsupported".to_string(),
            count: 0,
            message: Some(
                "Picture/media metadata parser is not implemented in this build.".to_string(),
            ),
        });

        Ok(records)
    }
}

fn projected_output_status(count: usize) -> String {
    if count == 0 {
        "Not run".to_string()
    } else {
        "Not proven".to_string()
    }
}

fn projected_output_message(count: usize) -> Option<String> {
    (count > 0).then(|| {
        "Rows are present in the case database, but row presence alone does not prove that the requested processor completed its full candidate scope. A terminal parser execution or coverage record is required."
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lvm_logical_selection_resolves_to_parent_partition_geometry() {
        let selected = VolumeInclusion {
            volume_index: 2,
            name: "rootvg/rootlv".to_string(),
            filesystem: "EXT".to_string(),
            start_offset: 1_048_576,
            size_bytes: 8_388_608,
            is_bitlocker: false,
            unlocked_for_session: false,
            included: true,
            ..Default::default()
        };
        let discovered = vec![
            kdft_case::LiveVolume {
                index: 0,
                volume_index_zero_based: 0,
                partition_number_one_based: Some(1),
                name: "001-boot".to_string(),
                filesystem: "EXT".to_string(),
                start_offset: 1_048_576,
                size_bytes: 134_217_728,
                browsable: true,
                bitlocker: None,
                lvm: None,
            },
            kdft_case::LiveVolume {
                index: 1,
                volume_index_zero_based: 1,
                partition_number_one_based: Some(2),
                name: "002-lvm2".to_string(),
                filesystem: "LVM2".to_string(),
                start_offset: 135_266_304,
                size_bytes: 20_000_000_000,
                browsable: false,
                bitlocker: None,
                lvm: None,
            },
            kdft_case::LiveVolume {
                index: 2,
                volume_index_zero_based: 2,
                partition_number_one_based: Some(2),
                name: "002-lvm-rootvg-rootlv".to_string(),
                filesystem: "EXT".to_string(),
                start_offset: 135_266_304,
                size_bytes: 8_388_608,
                browsable: true,
                bitlocker: None,
                lvm: Some(kdft_case::LiveLvmInfo {
                    parent_partition_start_offset: 135_266_304,
                    parent_partition_size_bytes: 20_000_000_000,
                    volume_group_name: "rootvg".to_string(),
                    physical_volume_name: "pv0".to_string(),
                    logical_volume_name: "rootlv".to_string(),
                    logical_volume_id: "lv-root".to_string(),
                    reader_supported: true,
                    warning: None,
                }),
            },
        ];

        assert_eq!(
            resolve_processing_target_geometry(&selected, &discovered),
            (Some(1), 135_266_304, 20_000_000_000, true)
        );
    }

    fn lvm_fixture_volumes() -> Vec<kdft_case::LiveVolume> {
        let lv = |index: usize, lv_name: &str, size: u64| kdft_case::LiveVolume {
            index,
            volume_index_zero_based: index,
            partition_number_one_based: Some(2),
            // Deliberately misleading display name: roles and LVM fields must
            // come from structured data, never from this string.
            name: "001-boot-not-lvm".to_string(),
            filesystem: "BTRFS".to_string(),
            start_offset: 135_266_304,
            size_bytes: size,
            browsable: true,
            bitlocker: None,
            lvm: Some(kdft_case::LiveLvmInfo {
                parent_partition_start_offset: 135_266_304,
                parent_partition_size_bytes: 20_000_000_000,
                volume_group_name: "system".to_string(),
                physical_volume_name: "pv0".to_string(),
                logical_volume_name: lv_name.to_string(),
                logical_volume_id: format!("id-{lv_name}"),
                reader_supported: true,
                warning: None,
            }),
        };
        vec![
            kdft_case::LiveVolume {
                index: 0,
                volume_index_zero_based: 0,
                partition_number_one_based: Some(1),
                name: "lvm-root".to_string(),
                filesystem: "EXT".to_string(),
                start_offset: 1_048_576,
                size_bytes: 134_217_728,
                browsable: true,
                bitlocker: None,
                lvm: None,
            },
            kdft_case::LiveVolume {
                index: 1,
                volume_index_zero_based: 1,
                partition_number_one_based: Some(2),
                name: "002".to_string(),
                filesystem: "LVM2".to_string(),
                start_offset: 135_266_304,
                size_bytes: 20_000_000_000,
                browsable: false,
                bitlocker: None,
                lvm: None,
            },
            lv(2, "root", 8_388_608),
            lv(3, "home", 4_194_304),
        ]
    }

    #[test]
    fn volume_roles_and_lvm_fields_come_from_structured_reader_output() {
        let live = lvm_fixture_volumes();
        let rows: Vec<_> = live
            .iter()
            .enumerate()
            .map(|(i, v)| VolumeInclusion::from_live_volume(i, v, false, false, true))
            .collect();
        assert_eq!(rows[0].role, VolumeRole::PhysicalPartition);
        assert!(
            rows[0].lvm.is_none(),
            "display name 'lvm-root' must not imply LVM"
        );
        assert_eq!(rows[1].role, VolumeRole::LvmPhysicalVolume);
        assert_eq!(rows[2].role, VolumeRole::LvmLogicalVolume);
        let lvm = rows[2].lvm.as_ref().expect("structured LVM details");
        assert_eq!(lvm.volume_group_name, "system");
        assert_eq!(lvm.logical_volume_name, "root");
        assert_eq!(lvm.parent_partition_start_offset, 135_266_304);
        assert_eq!(rows[2].partition_number_one_based, Some(2));

        assert!(rows[0]
            .examiner_label()
            .starts_with("[Physical partition] Volume #0"));
        assert!(rows[0].examiner_notes().is_empty());
        assert!(rows[1]
            .examiner_label()
            .starts_with("[LVM2 physical-volume container] Volume #1"));
        let label = rows[2].examiner_label();
        assert_eq!(
            label,
            "[LVM logical volume] Volume #2 - VG system / LV root (parent partition #2, filesystem BTRFS, logical size 8388608 bytes)"
        );
        assert!(!label.contains("001-boot-not-lvm"));
        let notes = rows[2].examiner_notes();
        assert!(notes.iter().any(|n| n.contains("partition #2")
            && n.contains("0x8100000")
            && n.contains("20000000000 bytes")));
        assert!(notes.iter().any(|n| n == LVM_LOGICAL_OFFSETS_UNAVAILABLE));
    }

    #[test]
    fn legacy_volume_inclusion_json_deserializes_with_defaults_and_round_trips() {
        let legacy = r#"{"volume_index":1,"name":"p1","filesystem":"NTFS","start_offset":1048576,
            "size_bytes":4096,"is_bitlocker":false,"included":true}"#;
        let parsed: VolumeInclusion = serde_json::from_str(legacy).expect("legacy JSON");
        assert_eq!(parsed.role, VolumeRole::PhysicalPartition);
        assert_eq!(parsed.partition_number_one_based, None);
        assert!(parsed.lvm.is_none());
        assert!(!parsed.unlocked_for_session);
        assert!(!parsed.browsable);

        let live = lvm_fixture_volumes();
        let lv = VolumeInclusion::from_live_volume(3, &live[3], false, false, true);
        assert!(lv.browsable);
        let json = serde_json::to_value(&lv).expect("serialize");
        assert_eq!(json["role"], "lvm_logical_volume");
        assert_eq!(json["browsable"], true);
        assert_eq!(json["lvm"]["volume_group_name"], "system");
        let back: VolumeInclusion = serde_json::from_value(json).expect("round trip");
        assert_eq!(back.role, VolumeRole::LvmLogicalVolume);
        assert!(back.browsable);
        assert_eq!(back.lvm, lv.lvm);
        assert_eq!(back.partition_number_one_based, Some(2));
    }

    #[test]
    fn inspect_evidence_is_strictly_read_only_and_reports_missing_sources() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let root =
            std::env::temp_dir().join(format!("kdft-inspect-ro-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&root).expect("create temp dir");

        // Nonexistent case must fail without creating an empty SQLite file.
        let missing_case = root.join("does-not-exist.kdft");
        let err = NativeProcessingService::inspect_evidence(&missing_case, 1, None)
            .expect_err("missing case must fail");
        assert!(err.to_string().contains("case does not exist"), "{err:#}");
        assert!(
            !missing_case.exists(),
            "read-only inspect_evidence must not create missing case file"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn structured_lv_selection_maps_to_parent_without_rediscovery() {
        let live = lvm_fixture_volumes();
        let lv = VolumeInclusion::from_live_volume(2, &live[2], false, false, true);
        // No discovered list (e.g. evidence temporarily unavailable): the
        // structured parent geometry is still authoritative.
        assert_eq!(
            resolve_processing_target_geometry(&lv, &[]),
            (Some(1), 135_266_304, 20_000_000_000, true)
        );
        let physical = VolumeInclusion::from_live_volume(0, &live[0], false, false, true);
        assert_eq!(
            resolve_processing_target_geometry(&physical, &live),
            (Some(0), 1_048_576, 134_217_728, false)
        );
    }

    #[test]
    fn duplicate_lv_selections_under_one_pv_yield_one_physical_target() {
        let live = lvm_fixture_volumes();
        let rows: Vec<_> = live
            .iter()
            .enumerate()
            .map(|(i, v)| VolumeInclusion::from_live_volume(i, v, false, false, true))
            .collect();
        // Both LVs, the same LV twice, and the physical partition.
        let selected = vec![&rows[2], &rows[3], &rows[2], &rows[0]];
        let targets = unique_processing_targets(&selected, &live);
        assert_eq!(targets.len(), 2, "{targets:?}");
        assert_eq!(targets[0].0.volume_index, 2);
        assert_eq!(targets[0].1, (Some(1), 135_266_304, 20_000_000_000, true));
        assert_eq!(targets[1].0.volume_index, 0);
        assert_eq!(targets[1].1, (Some(0), 1_048_576, 134_217_728, false));
    }

    #[test]
    fn presets_configure_processor_groups_truthfully() {
        let mut groups = ProcessorGroupSelection::default();
        ProcessingPreset::FilesystemMetadataOnly.apply(&mut groups);
        assert!(groups.filesystem_metadata);
        assert!(!groups.windows_registry);
        assert!(!groups.hashing_content_capture);

        ProcessingPreset::FullForensicAnalysis.apply(&mut groups);
        assert!(groups.filesystem_metadata);
        assert!(groups.windows_registry);
        assert!(groups.hashing_content_capture);
        assert!(ProcessingPreset::IncidentResponseTriage
            .scope_summary()
            .contains("Skips deleted-space recovery, mail, documents, archives"));
        assert!(ProcessingPreset::FullForensicAnalysis
            .timing_disclosure()
            .contains("No pre-run ETA"));
    }

    #[test]
    fn full_preset_does_not_claim_unimplemented_processors_or_capture_size() {
        // SQLite/pictures have no engine stage (coverage reports them
        // Unsupported), so no preset may present them as selected work.
        let mut groups = ProcessorGroupSelection::default();
        ProcessingPreset::FullForensicAnalysis.apply(&mut groups);
        assert!(!groups.sqlite_databases);
        assert!(!groups.pictures_media);
        // The engine's content-head bound is CONTENT_INDEX_BYTES (4 KiB);
        // examiner text must not overclaim a larger capture.
        let scope = ProcessingPreset::FullForensicAnalysis.scope_summary();
        assert!(scope.contains("4 KiB"), "{scope}");
        assert!(!scope.contains("64 KiB"), "{scope}");
    }

    #[test]
    fn processor_catalog_keys_match_selection_fields_and_presets() {
        // The catalog is the shared contract: its keys must be exactly the
        // ProcessorGroupSelection fields, in order, with working accessors.
        assert_eq!(PROCESSOR_CATALOG.len(), PROCESSOR_GROUP_KEYS.len());
        let mut selection = ProcessorGroupSelection {
            filesystem_metadata: false,
            deleted_recovery_metadata: false,
            windows_registry: false,
            registry_full_tree: false,
            windows_event_logs: false,
            browser_activity: false,
            email: false,
            lnk_jump_lists: false,
            prefetch: false,
            scheduled_tasks: false,
            srum_network: false,
            accounts_identity: false,
            linux_system_artifacts: false,
            aws_cloud_artifacts: false,
            archives_containers: false,
            office_documents: false,
            sqlite_databases: false,
            pictures_media: false,
            hashing_content_capture: false,
        };
        for (entry, key) in PROCESSOR_CATALOG.iter().zip(PROCESSOR_GROUP_KEYS) {
            assert_eq!(entry.key, key);
            assert!(!entry.label.is_empty());
            assert!(!entry.plan_id.is_empty());
            if entry.implemented {
                assert!(!entry.stage.is_empty(), "{} must name its stage", entry.key);
            } else {
                assert_eq!(entry.stage, "", "{} has no stage", entry.key);
            }
            assert_eq!(selection.get_by_key(entry.key), Some(false));
            assert!(selection.set_by_key(entry.key, true));
            assert_eq!(selection.get_by_key(entry.key), Some(true));
            assert!(selection.set_by_key(entry.key, false));
        }
        assert_eq!(selection.get_by_key("no_such_processor"), None);
        assert!(!selection.set_by_key("no_such_processor", true));
        assert_eq!(selection.enabled_keys(), Vec::<&str>::new());

        // Only the two reserved, unimplemented groups may lack a stage.
        let unimplemented: Vec<&str> = PROCESSOR_CATALOG
            .iter()
            .filter(|e| !e.implemented)
            .map(|e| e.key)
            .collect();
        assert_eq!(unimplemented, vec!["sqlite_databases", "pictures_media"]);

        // Every preset's enabled implemented set is pinned: changing a
        // preset without updating this contract (and every interface) fails.
        let expected: [(ProcessingPreset, &[&str]); 4] = [
            (
                ProcessingPreset::FullForensicAnalysis,
                &[
                    "filesystem_metadata",
                    "deleted_recovery_metadata",
                    "windows_registry",
                    "windows_event_logs",
                    "browser_activity",
                    "email",
                    "lnk_jump_lists",
                    "prefetch",
                    "scheduled_tasks",
                    "srum_network",
                    "accounts_identity",
                    "linux_system_artifacts",
                    "aws_cloud_artifacts",
                    "archives_containers",
                    "office_documents",
                    "hashing_content_capture",
                ],
            ),
            (
                ProcessingPreset::IncidentResponseTriage,
                &[
                    "filesystem_metadata",
                    "windows_registry",
                    "windows_event_logs",
                    "browser_activity",
                    "lnk_jump_lists",
                    "prefetch",
                    "scheduled_tasks",
                    "srum_network",
                    "accounts_identity",
                    "linux_system_artifacts",
                    "aws_cloud_artifacts",
                ],
            ),
            (
                ProcessingPreset::CollectedTriage,
                &[
                    "windows_registry",
                    "windows_event_logs",
                    "browser_activity",
                    "lnk_jump_lists",
                    "prefetch",
                    "scheduled_tasks",
                    "srum_network",
                    "accounts_identity",
                    "linux_system_artifacts",
                    "aws_cloud_artifacts",
                ],
            ),
            (
                ProcessingPreset::FilesystemMetadataOnly,
                &["filesystem_metadata", "deleted_recovery_metadata"],
            ),
        ];
        for (preset, keys) in expected {
            let applied = preset.applied_selection();
            assert_eq!(applied.enabled_keys(), keys, "preset {}", preset.as_str());
            assert!(!applied.sqlite_databases && !applied.pictures_media);
        }

        // Canonical name round-trip plus historical aliases.
        for preset in ProcessingPreset::all() {
            assert_eq!(
                ProcessingPreset::from_name(preset.as_str()).unwrap(),
                preset
            );
        }
        assert_eq!(
            ProcessingPreset::from_name("ir-triage").unwrap(),
            ProcessingPreset::IncidentResponseTriage
        );
        assert_eq!(
            ProcessingPreset::from_name("full").unwrap(),
            ProcessingPreset::FullForensicAnalysis
        );
        assert!(ProcessingPreset::from_name("bogus").is_err());

        // Shared resolution: matching explicit keeps the named preset,
        // differing explicit truthfully becomes Custom, none applies preset.
        let ir = ProcessingPreset::IncidentResponseTriage;
        let ir_applied = ir.applied_selection();
        assert_eq!(
            resolve_preset_selection(ir, Some(&ir_applied)),
            (ir, ir_applied.clone())
        );
        let mut altered = ir_applied.clone();
        altered.email = true;
        assert_eq!(
            resolve_preset_selection(ir, Some(&altered)),
            (ProcessingPreset::Custom, altered)
        );
        assert_eq!(resolve_preset_selection(ir, None), (ir, ir_applied));
        assert_eq!(
            resolve_preset_selection(ProcessingPreset::Custom, None),
            (
                ProcessingPreset::Custom,
                ProcessingPreset::FullForensicAnalysis.applied_selection()
            )
        );
    }

    #[test]
    fn cancelled_native_analysis_summary_preserves_canonical_inventory_counts() {
        let summary = NativeAnalysisResult {
            job_id: 8,
            evidence_id: 3,
            entries_indexed: 0,
            attempt_entries_indexed: 321_238,
            replacement_committed: false,
            canonical_generation_preserved: true,
            retained_entry_count: 403_321,
            truncated: false,
            partial: true,
            cancelled: true,
            completed_with_diagnostics: false,
            terminal_state: JobProgressState::Cancelled,
            stage_summaries: vec!["Filesystem inventory cancelled".to_string()],
        }
        .into_summary();

        assert_eq!(summary.entries_indexed, 0);
        assert_eq!(summary.attempt_entries_indexed, 321_238);
        assert!(!summary.replacement_committed);
        assert!(summary.canonical_generation_preserved);
        assert_eq!(summary.retained_entry_count, 403_321);
        assert_eq!(summary.status, "cancelled");
    }

    #[test]
    fn output_rows_alone_never_claim_complete_processor_coverage() {
        let unique = format!(
            "kdft-coverage-projection-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Coverage Projection Case".to_string(),
                examiner_name: Some("Examiner".to_string()),
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create coverage fixture case");
        let conn = rusqlite::Connection::open(&case_path).expect("create coverage fixture");
        conn.execute_batch(
            "INSERT INTO evidence_sources(
                 id, case_id, display_name, source_kind, source_path
             ) VALUES (7, 1, 'Coverage Evidence', 'image', 'C:/mock/coverage.E01');
             INSERT INTO filesystem_entries(
                 id, case_id, evidence_id, logical_path, name, entry_kind,
                 is_deleted, metadata_json
             ) VALUES
                 (1, 1, 7, '/Windows/System32/config/SYSTEM', 'SYSTEM', 'file', 0,
                  '{\"category_main\":\"Windows Registry\",\"category_sub\":\"Hives\",\"artifact_kind\":\"registry_hive\"}'),
                 (2, 1, 7, '/Windows/Prefetch/EXAMPLE.PF', 'EXAMPLE.PF', 'record', 0,
                  '{\"category_main\":\"Program Execution\",\"category_sub\":\"Execution artifacts\",\"artifact_kind\":\"windows_prefetch_record\"}'),
                 (3, 1, 7, '/Recovery/deleted.bin', 'deleted.bin', 'record', 1,
                  '{\"category_main\":\"Recovery\",\"category_sub\":\"Deleted files\",\"artifact_kind\":\"deleted_file_record\"}');",
        )
        .expect("populate coverage fixture");
        drop(conn);

        let records = NativeProcessingService::get_coverage_records(&case_path, Some(7))
            .expect("read coverage projection");
        assert!(records.iter().all(|record| record.status != "Complete"));
        assert!(records
            .iter()
            .filter(|record| record.count > 0)
            .all(|record| record.status == "Not proven"));
        assert!(records
            .iter()
            .filter(|record| record.count > 0)
            .all(|record| record
                .message
                .as_deref()
                .is_some_and(|message| { message.contains("row presence alone does not prove") })));

        std::fs::remove_file(case_path).expect("remove coverage fixture");
    }

    #[test]
    fn locked_bitlocker_volume_analysis_fails_closed_before_execution() {
        let unique = format!(
            "kdft-locked-bitlocker-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let tracker = JobProgressTracker::new("test-locked", "analysis", None);
        let unlock_mgr = TransientUnlockManager::default();

        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id: 42,
            evidence_path: "C:/mock/image.E01".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![
                VolumeInclusion {
                    volume_index: 0,
                    name: "EFI".to_string(),
                    filesystem: "FAT32".to_string(),
                    start_offset: 1048576,
                    size_bytes: 104857600,
                    is_bitlocker: false,
                    unlocked_for_session: false,
                    included: false,
                    ..Default::default()
                },
                VolumeInclusion {
                    volume_index: 2,
                    name: "Windows".to_string(),
                    filesystem: BITLOCKER_LOCKED_FILESYSTEM.to_string(),
                    start_offset: 209715200,
                    size_bytes: 200000000000,
                    is_bitlocker: true,
                    unlocked_for_session: false,
                    included: true,
                    ..Default::default()
                },
            ],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let result =
            NativeProcessingService::execute_analysis(&config, &tracker, Some(&unlock_mgr));
        assert!(
            result.is_err(),
            "analysis of a locked bitlocker volume must fail closed"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("BitLocker-encrypted and locked"),
            "expected locked error, got: {err_msg}"
        );
    }

    #[test]
    fn unlocked_session_bitlocker_target_passes_backend_preflight() {
        let unique = format!(
            "kdft-unlocked-bitlocker-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let tracker = JobProgressTracker::new("test-unlocked", "analysis", None);
        let unlock_mgr = TransientUnlockManager::default();
        unlock_mgr.store_unverified_session(
            42,
            2,
            "BitLocker".to_string(),
            crate::unlock::TransientBitLockerCredential::password("test-only-password".to_string()),
        );

        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id: 42,
            evidence_path: "C:/mock/image.E01".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![VolumeInclusion {
                volume_index: 2,
                name: "Windows OS".to_string(),
                filesystem: "BitLocker".to_string(),
                start_offset: 209715200,
                size_bytes: 200000000000,
                is_bitlocker: true,
                unlocked_for_session: true,
                included: true,
                ..Default::default()
            }],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        // When execute_analysis runs, it MUST pass the BitLocker preflight check.
        // Because the mock case database does not exist on disk, it will proceed past preflight
        // and fail on database opening, NOT on "BitLocker-encrypted and locked".
        let result =
            NativeProcessingService::execute_analysis(&config, &tracker, Some(&unlock_mgr));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            !err_msg.contains("BitLocker-encrypted and locked"),
            "Unlocked BitLocker volume MUST pass preflight, but got locked error: {err_msg}"
        );
    }

    #[test]
    fn stale_unlocked_snapshot_cannot_bypass_backend_preflight() {
        let unique = format!(
            "kdft-stale-unlocked-bitlocker-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let tracker = JobProgressTracker::new("test-stale-unlocked", "analysis", None);
        let unlock_mgr = TransientUnlockManager::default();

        let config = NativeAnalysisConfig {
            case_path,
            evidence_id: 42,
            evidence_path: "C:/mock/image.E01".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![VolumeInclusion {
                volume_index: 2,
                name: "Windows OS".to_string(),
                filesystem: "BitLocker".to_string(),
                start_offset: 209715200,
                size_bytes: 200000000000,
                is_bitlocker: true,
                // This was true when the dialog was opened, but the live
                // manager no longer has a session (for example after relock).
                unlocked_for_session: true,
                included: true,
                ..Default::default()
            }],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let error = NativeProcessingService::execute_analysis(&config, &tracker, Some(&unlock_mgr))
            .expect_err("a stale UI unlock snapshot must fail closed");
        assert!(error.to_string().contains("BitLocker-encrypted and locked"));
    }

    #[test]
    fn multiple_bitlocker_volumes_fail_closed_with_restriction() {
        let unique = format!(
            "kdft-multi-bitlocker-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let tracker = JobProgressTracker::new("test-multi-bl", "analysis", None);
        let unlock_mgr = TransientUnlockManager::default();

        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id: 42,
            evidence_path: "C:/mock/image.E01".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![
                VolumeInclusion {
                    volume_index: 2,
                    name: "Windows C:".to_string(),
                    filesystem: "BitLocker".to_string(),
                    start_offset: 209715200,
                    size_bytes: 100000000000,
                    is_bitlocker: true,
                    unlocked_for_session: true,
                    included: true,
                    ..Default::default()
                },
                VolumeInclusion {
                    volume_index: 3,
                    name: "Data D:".to_string(),
                    filesystem: "BitLocker".to_string(),
                    start_offset: 309715200,
                    size_bytes: 100000000000,
                    is_bitlocker: true,
                    unlocked_for_session: true,
                    included: true,
                    ..Default::default()
                },
            ],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let result =
            NativeProcessingService::execute_analysis(&config, &tracker, Some(&unlock_mgr));
        assert!(
            result.is_err(),
            "multiple BitLocker volumes in single job must fail closed"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Multiple BitLocker target volumes were selected"),
            "expected multi-bitlocker restriction error, got: {err_msg}"
        );
    }

    #[test]
    fn unselected_volumes_are_rejected_when_empty() {
        let unique = format!(
            "kdft-empty-targets-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let tracker = JobProgressTracker::new("test-empty", "analysis", None);
        let unlock_mgr = TransientUnlockManager::default();

        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id: 42,
            evidence_path: "C:/mock/image.E01".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![VolumeInclusion {
                volume_index: 0,
                name: "EFI".to_string(),
                filesystem: "FAT32".to_string(),
                start_offset: 1048576,
                size_bytes: 104857600,
                is_bitlocker: false,
                unlocked_for_session: false,
                included: false,
                ..Default::default()
            }],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let result =
            NativeProcessingService::execute_analysis(&config, &tracker, Some(&unlock_mgr));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("No target volumes selected"));
    }

    #[test]
    fn processing_pipeline_tables_persist_plans_and_processor_executions() {
        let unique = format!(
            "kdft-pipeline-schema-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let _case_id = kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Pipeline Test Case".to_string(),
                examiner_name: Some("Examiner".to_string()),
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create test case");

        let conn = rusqlite::Connection::open(&case_path).expect("open test case");

        // Verify tables exist
        let plan_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM processing_plans", [], |r| r.get(0))
            .expect("query processing_plans");
        assert_eq!(plan_count, 0);

        let target_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM processing_job_targets", [], |r| {
                r.get(0)
            })
            .expect("query processing_job_targets");
        assert_eq!(target_count, 0);

        let exec_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM processor_executions", [], |r| {
                r.get(0)
            })
            .expect("query processor_executions");
        assert_eq!(exec_count, 0);

        // Insert mock evidence source and job for foreign key validity
        conn.execute(
            "INSERT INTO evidence_sources(id, case_id, display_name, source_kind, source_path)
             VALUES (10, 1, 'Test Evidence', 'file', 'C:/mock/test.txt')",
            [],
        )
        .expect("insert mock evidence source");

        conn.execute(
            "INSERT INTO evidence_jobs(id, case_id, evidence_id, job_type, status, parameters_json)
             VALUES (50, 1, 10, 'analysis', 'running', '{}')",
            [],
        )
        .expect("insert mock job");

        // Test inserting plan
        let plan_id = kdft_case::record_processing_plan(
            &conn,
            1,
            10,
            "forensic_analysis",
            "full_forensic",
            &serde_json::json!({"targets": [2]}),
            &serde_json::json!({"windows_registry": true}),
        )
        .expect("record plan");
        assert!(plan_id > 0);

        kdft_case::update_processing_plan_status(&conn, plan_id, "completed")
            .expect("update plan status");

        let status: String = conn
            .query_row(
                "SELECT status FROM processing_plans WHERE plan_id = ?1",
                [plan_id],
                |r| r.get(0),
            )
            .expect("query status");
        assert_eq!(status, "completed");

        let exec_id = kdft_case::record_processor_execution(
            &conn,
            50,
            "windows_registry",
            2,
            "completed",
            12,
            12,
            &serde_json::json!({"hives": 2}),
        )
        .expect("record processor execution");
        assert!(exec_id > 0);

        let exec_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM processor_executions WHERE job_id = 50",
                [],
                |r| r.get(0),
            )
            .expect("query processor_executions count");
        assert_eq!(exec_count, 1);

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn get_coverage_records_and_list_jobs_reflect_processor_executions() {
        let unique = format!(
            "kdft-coverage-execs-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let _case_id = kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Coverage Exec Case".to_string(),
                examiner_name: Some("Examiner".to_string()),
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create test case");

        let conn = rusqlite::Connection::open(&case_path).expect("open test case");
        conn.execute(
            "INSERT INTO evidence_sources(id, case_id, display_name, source_kind, source_path)
             VALUES (10, 1, 'Target Disk', 'image', 'C:/mock/image.E01')",
            [],
        )
        .expect("insert mock evidence source");

        conn.execute(
            "INSERT INTO evidence_jobs(id, case_id, evidence_id, job_type, status, parameters_json)
             VALUES (50, 1, 10, 'analysis', 'complete', '{}')",
            [],
        )
        .expect("insert mock job");

        kdft_case::record_processor_execution(
            &conn,
            50,
            "windows_registry",
            2,
            "completed",
            42,
            42,
            &serde_json::json!({"hives": 3, "targeted_artifacts_indexed": 73}),
        )
        .expect("record windows_registry execution");

        kdft_case::record_processor_execution(
            &conn,
            50,
            "browser_activity",
            4,
            "completed",
            128,
            128,
            &serde_json::json!({"profiles": 1}),
        )
        .expect("record browser_activity execution");

        drop(conn);

        let cov = NativeProcessingService::get_coverage_records(&case_path, Some(10))
            .expect("get coverage records");
        let reg_cov = cov
            .iter()
            .find(|c| c.group_name == "Windows Registry")
            .expect("reg cov");
        assert_eq!(reg_cov.status, "Complete");
        assert_eq!(reg_cov.count, 73);
        assert!(reg_cov
            .message
            .as_deref()
            .is_some_and(|message| message.contains("42 of 42 candidate sources")
                && message.contains("73 output rows")));

        let web_cov = cov
            .iter()
            .find(|c| c.group_name == "Web Browsers")
            .expect("web cov");
        assert_eq!(web_cov.status, "Complete");
        assert_eq!(web_cov.count, 0);

        let jobs = NativeProcessingService::list_jobs(&case_path).expect("list jobs");
        assert_eq!(jobs.len(), 1);
        let job = &jobs[0];
        assert_eq!(job.id, 50);
        assert_eq!(job.stage_executions.len(), 2);
        assert_eq!(job.stage_executions[0].processor_name, "windows_registry");
        assert_eq!(job.stage_executions[0].items_indexed, 42);
        assert_eq!(job.stage_executions[1].processor_name, "browser_activity");
        assert_eq!(job.stage_executions[1].items_indexed, 128);

        let _ = std::fs::remove_file(case_path);
    }

    fn create_test_case_and_evidence(prefix: &str) -> (PathBuf, i64) {
        let unique = format!(
            "kdft-{prefix}-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock")
                .as_nanos()
        );
        let case_path = std::env::temp_dir().join(unique);
        let _ = kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: format!("Case {prefix}"),
                examiner_name: Some("Examiner".to_string()),
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create test case");

        let conn = rusqlite::Connection::open(&case_path).expect("open test case");
        conn.execute(
            "INSERT INTO evidence_sources(id, case_id, display_name, source_kind, source_path)
             VALUES (10, 1, 'Mock Evidence', 'image', 'C:/mock/synthetic.raw')",
            [],
        )
        .expect("insert mock evidence");
        (case_path, 10)
    }

    #[test]
    fn test_g_atomic_job_start_failure_rolls_back() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-g");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "CREATE TRIGGER abort_plan_insert BEFORE INSERT ON processing_plans
             BEGIN
                 SELECT RAISE(ABORT, 'injected atomic plan failure');
             END;",
            [],
        )
        .expect("install failure trigger");
        drop(conn);

        let tracker = JobProgressTracker::new("test-g", "analysis", None);
        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id,
            evidence_path: "C:/mock/synthetic.raw".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![VolumeInclusion {
                volume_index: 0,
                name: "OS".to_string(),
                filesystem: "NTFS".to_string(),
                start_offset: 1048576,
                size_bytes: 100000000,
                is_bitlocker: false,
                unlocked_for_session: false,
                included: true,
                ..Default::default()
            }],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let result = NativeProcessingService::execute_analysis(&config, &tracker, None);
        assert!(
            result.is_err(),
            "job start must fail when plan insertion fails"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("injected atomic plan failure"),
            "expected injected error, got: {err_msg}"
        );

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let running_jobs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM evidence_jobs WHERE status = 'running'",
                [],
                |r| r.get(0),
            )
            .expect("query running jobs");
        assert_eq!(
            running_jobs, 0,
            "no master job row must remain in running status"
        );

        let total_jobs: i64 = conn
            .query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))
            .expect("query total jobs");
        assert_eq!(
            total_jobs, 0,
            "master job row must be rolled back completely"
        );

        let total_plans: i64 = conn
            .query_row("SELECT COUNT(*) FROM processing_plans", [], |r| r.get(0))
            .expect("query total plans");
        assert_eq!(total_plans, 0, "plans table must have 0 rows");

        let total_execs: i64 = conn
            .query_row("SELECT COUNT(*) FROM processor_executions", [], |r| {
                r.get(0)
            })
            .expect("query total executions");
        assert_eq!(total_execs, 0, "executions table must have 0 rows");

        assert!(!is_active_worker_registered(&case_path, evidence_id));

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_h_stage_execution_persistence_failure() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-h");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (100, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (200, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        ).expect("insert plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (300, 100, 'windows_registry', 2, 'running', 0, 0, '{}', NULL)",
            [],
        ).expect("insert stage");

        conn.execute(
            "CREATE TRIGGER fail_exec_update BEFORE UPDATE ON processor_executions
             BEGIN
                 SELECT RAISE(ABORT, 'injected disk write failure on processor_executions');
             END;",
            [],
        )
        .expect("create trigger");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 100).expect("register worker");

        let mut stage_map = HashMap::new();
        stage_map.insert("windows_registry".to_string(), 300);
        let mut coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 100, 200, stage_map);

        let finish_res =
            coordinator.finish_stage("windows_registry", "completed", 50, &serde_json::json!({}));
        assert!(
            finish_res.is_err(),
            "persistence failure must be returned as Err"
        );

        drop(coordinator);

        assert!(!is_active_worker_registered(&case_path, evidence_id));

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let job_status: String = conn
            .query_row("SELECT status FROM evidence_jobs WHERE id = 100", [], |r| {
                r.get(0)
            })
            .expect("query status");
        assert_eq!(
            job_status, "interrupted",
            "master job must transition to terminal interrupted status on unhandled drop"
        );

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_h2_failed_finalize_keeps_drop_recovery_armed() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-h2");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (110, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (210, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        )
        .expect("insert plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (310, 110, 'windows_registry', 2, 'queued', 0, 0, '{}', NULL)",
            [],
        )
        .expect("insert stage");
        conn.execute(
            "CREATE TRIGGER fail_plan_finalize BEFORE UPDATE ON processing_plans
             BEGIN
                 SELECT RAISE(ABORT, 'injected plan finalization failure');
             END;",
            [],
        )
        .expect("create failure trigger");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 110).expect("register worker");
        let mut stage_map = HashMap::new();
        stage_map.insert("windows_registry".to_string(), 310);
        let mut coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 110, 210, stage_map);
        coordinator
            .start_stage("windows_registry")
            .expect("start stage");

        let finalize_result = coordinator.finalize(JobProgressState::Complete, false, None);
        assert!(
            finalize_result.is_err(),
            "injected finalization write failure must be returned"
        );
        assert!(
            is_active_worker_registered(&case_path, evidence_id),
            "failed finalization must keep ownership registered until recovery"
        );

        let conn = rusqlite::Connection::open(&case_path).expect("reopen case");
        conn.execute("DROP TRIGGER fail_plan_finalize", [])
            .expect("remove injected failure before Drop recovery");
        drop(conn);

        drop(coordinator);

        assert!(
            !is_active_worker_registered(&case_path, evidence_id),
            "Drop recovery must release worker ownership"
        );
        let conn = rusqlite::Connection::open(&case_path).expect("inspect recovered case");
        let job_status: String = conn
            .query_row("SELECT status FROM evidence_jobs WHERE id = 110", [], |r| {
                r.get(0)
            })
            .expect("query recovered job");
        assert_eq!(job_status, "interrupted");
        let stage_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 310",
                [],
                |r| r.get(0),
            )
            .expect("query recovered stage");
        assert_eq!(stage_status, "interrupted");

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_h3_missing_execution_row_is_a_persistence_failure() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-h3");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (120, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (220, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        )
        .expect("insert plan");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 120).expect("register worker");
        let mut stage_map = HashMap::new();
        stage_map.insert("windows_registry".to_string(), 999_999);
        let mut coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 120, 220, stage_map);

        let finish_result =
            coordinator.finish_stage("windows_registry", "completed", 1, &serde_json::json!({}));
        assert!(
            finish_result.is_err(),
            "an update that matched no execution row must fail closed"
        );

        drop(coordinator);
        let conn = rusqlite::Connection::open(&case_path).expect("inspect recovered case");
        let job_status: String = conn
            .query_row("SELECT status FROM evidence_jobs WHERE id = 120", [], |r| {
                r.get(0)
            })
            .expect("query recovered job");
        assert_eq!(job_status, "interrupted");

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_h4_missing_plan_row_prevents_false_terminal_success() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-h4");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (130, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 130).expect("register worker");
        let mut coordinator = JobLifecycleCoordinator::new(
            case_path.clone(),
            evidence_id,
            130,
            999_999,
            HashMap::new(),
        );

        let finalize_result = coordinator.finalize(JobProgressState::Complete, false, None);
        assert!(
            finalize_result.is_err(),
            "a missing processing plan must not be reported as durable completion"
        );
        assert!(
            is_active_worker_registered(&case_path, evidence_id),
            "failed finalization must keep Drop recovery armed"
        );

        drop(coordinator);
        let conn = rusqlite::Connection::open(&case_path).expect("inspect recovered case");
        let job_status: String = conn
            .query_row("SELECT status FROM evidence_jobs WHERE id = 130", [], |r| {
                r.get(0)
            })
            .expect("query recovered job");
        assert_eq!(job_status, "interrupted");

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_i_stage_1_failure_with_and_without_execution_row() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-i");
        let tracker = JobProgressTracker::new("test-i", "analysis", None);
        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id,
            evidence_path: "C:/mock/nonexistent_image_12345.raw".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![VolumeInclusion {
                volume_index: 0,
                name: "OS".to_string(),
                filesystem: "NTFS".to_string(),
                start_offset: 1048576,
                size_bytes: 100000000,
                is_bitlocker: false,
                unlocked_for_session: false,
                included: true,
                ..Default::default()
            }],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let result = NativeProcessingService::execute_analysis(&config, &tracker, None);
        assert!(
            result.is_err(),
            "analysis must fail when stage 1 filesystem walk fails"
        );

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let (master_status, master_err, finished_at): (String, Option<String>, Option<String>) =
            conn.query_row(
                "SELECT status, error, finished_at FROM evidence_jobs ORDER BY id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("query master job");
        assert_eq!(
            master_status, "failed",
            "master job must terminate as 'failed'"
        );
        assert!(master_err.is_some_and(|e| e.contains("Stage 1 filesystem processing failed")));
        assert!(
            finished_at.is_some(),
            "master job must have finished_at timestamp"
        );

        let stage1_status: String = conn.query_row(
            "SELECT status FROM processor_executions WHERE processor_name = 'filesystem_inventory'",
            [],
            |r| r.get(0),
        ).expect("query stage 1");
        assert_eq!(stage1_status, "failed");

        let queued_remain: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM processor_executions WHERE status = 'queued'",
                [],
                |r| r.get(0),
            )
            .expect("query queued count");
        assert_eq!(queued_remain, 0, "no queued stages may remain");

        let not_started_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM processor_executions WHERE status = 'not_started'",
                [],
                |r| r.get(0),
            )
            .expect("query not_started count");
        assert!(
            not_started_count > 0,
            "subsequent stages must be marked 'not_started'"
        );

        assert!(!is_active_worker_registered(&case_path, evidence_id));

        let mut empty_coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 999, 888, HashMap::new());
        let start_res = empty_coordinator.start_stage("filesystem_inventory");
        assert!(
            start_res.is_err(),
            "starting unrecorded stage must return Err"
        );
        assert!(start_res
            .unwrap_err()
            .to_string()
            .contains("was not recorded in the execution plan"));

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_j_later_stage_partial_failure() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-j");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (500, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (600, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        ).expect("insert plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (701, 500, 'filesystem_inventory', 1, 'queued', 0, 0, '{}', NULL),
                    (702, 500, 'windows_registry', 2, 'queued', 0, 0, '{}', NULL)",
            [],
        ).expect("insert stages");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 500).expect("register worker");

        let mut stage_map = HashMap::new();
        stage_map.insert("filesystem_inventory".to_string(), 701);
        stage_map.insert("windows_registry".to_string(), 702);
        let mut coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 500, 600, stage_map);

        coordinator
            .start_stage("filesystem_inventory")
            .expect("start stage 1");
        coordinator
            .finish_stage(
                "filesystem_inventory",
                "completed",
                1000,
                &serde_json::json!({}),
            )
            .expect("finish stage 1");

        coordinator
            .start_stage("windows_registry")
            .expect("start stage 2");
        let diag = serde_json::json!({ "error": "corrupt SYSTEM hive header", "partial": true });
        coordinator
            .finish_stage("windows_registry", "completed_with_diagnostics", 15, &diag)
            .expect("finish stage 2");

        let status = coordinator
            .finalize(JobProgressState::CompleteWithDiagnostics, true, None)
            .expect("finalize");
        assert_eq!(status, "completed_with_diagnostics");

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let (master_status, plan_status): (String, String) = conn.query_row(
            "SELECT j.status, p.status FROM evidence_jobs j JOIN processing_plans p ON p.plan_id = 600 WHERE j.id = 500",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).expect("query statuses");

        assert_eq!(
            master_status, "completed_with_diagnostics",
            "master must be completed_with_diagnostics, NEVER completed"
        );
        assert_eq!(
            plan_status, "completed_with_diagnostics",
            "plan must be completed_with_diagnostics, NEVER completed"
        );

        conn.execute(
            "UPDATE evidence_jobs SET status = 'running' WHERE id = 500",
            [],
        )
        .expect("reset");
        let mut coordinator_trunc =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 500, 600, HashMap::new());
        let trunc_status = coordinator_trunc
            .finalize(JobProgressState::Truncated, false, None)
            .expect("finalize trunc");
        assert_eq!(trunc_status, "partial");
        let job_status: String = conn
            .query_row("SELECT status FROM evidence_jobs WHERE id = 500", [], |r| {
                r.get(0)
            })
            .expect("query");
        assert_eq!(job_status, "partial");

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn stage_execution_persists_discovered_and_terminal_counts_separately() {
        let (case_path, evidence_id) = create_test_case_and_evidence("stage-source-counts");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (750, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (751, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        )
        .expect("insert plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (752, 750, 'windows_artifacts', 3, 'queued', 0, 0, '{}', NULL)",
            [],
        )
        .expect("insert execution");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 750).expect("register worker");
        let mut stage_map = HashMap::new();
        stage_map.insert("windows_artifacts".to_string(), 752);
        let mut coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 750, 751, stage_map);
        coordinator
            .start_stage("windows_artifacts")
            .expect("start stage");
        coordinator
            .finish_stage_with_counts(
                "windows_artifacts",
                "partial",
                959,
                122,
                &serde_json::json!({"sources_discovered": 959, "terminal_sources": 122}),
            )
            .expect("finish stage");

        let conn = rusqlite::Connection::open(&case_path).expect("reopen case");
        let persisted: (String, i64, i64) = conn
            .query_row(
                "SELECT status, items_discovered, items_indexed FROM processor_executions WHERE id = 752",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .expect("read source counts");
        assert_eq!(
            persisted,
            ("completed_with_diagnostics".to_string(), 959, 122)
        );
        drop(conn);

        coordinator
            .finalize(JobProgressState::Truncated, true, None)
            .expect("finalize job");
        drop(coordinator);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_k_cancellation_matrix() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-k");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (800, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (900, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        ).expect("insert plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (951, 800, 'filesystem_inventory', 1, 'queued', 0, 0, '{}', NULL),
                    (952, 800, 'windows_registry', 2, 'queued', 0, 0, '{}', NULL),
                    (953, 800, 'windows_artifacts', 3, 'queued', 0, 0, '{}', NULL)",
            [],
        ).expect("insert stages");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 800).expect("register worker");

        let mut stage_map = HashMap::new();
        stage_map.insert("filesystem_inventory".to_string(), 951);
        stage_map.insert("windows_registry".to_string(), 952);
        stage_map.insert("windows_artifacts".to_string(), 953);
        let mut coordinator =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 800, 900, stage_map);

        coordinator
            .start_stage("filesystem_inventory")
            .expect("start stage 1");
        coordinator
            .finish_stage(
                "filesystem_inventory",
                "completed",
                500,
                &serde_json::json!({}),
            )
            .expect("finish stage 1");

        coordinator
            .start_stage("windows_registry")
            .expect("start stage 2");

        let cancel_res = coordinator
            .finalize(JobProgressState::Cancelled, false, None)
            .expect("finalize cancel");
        assert_eq!(cancel_res, "cancelled");

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let (job_status, plan_status): (String, String) = conn.query_row(
            "SELECT j.status, p.status FROM evidence_jobs j JOIN processing_plans p ON p.plan_id = 900 WHERE j.id = 800",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ).expect("query status");
        assert_eq!(job_status, "cancelled");
        assert_eq!(plan_status, "cancelled");

        let stage2_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 952",
                [],
                |r| r.get(0),
            )
            .expect("query stage 2");
        assert_eq!(stage2_status, "cancelled");

        let stage3_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 953",
                [],
                |r| r.get(0),
            )
            .expect("query stage 3");
        assert_eq!(stage3_status, "cancelled");

        let non_terminal_count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM processor_executions WHERE job_id = 800 AND status IN ('running', 'queued')",
            [],
            |r| r.get(0),
        ).expect("query non-terminal count");
        assert_eq!(
            non_terminal_count, 0,
            "cancellation must leave zero running or queued processor execution records"
        );

        assert!(!is_active_worker_registered(&case_path, evidence_id));

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_l_duplicate_start_prevention() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-l");
        register_active_worker(&case_path, evidence_id, 777).expect("register active worker");
        assert!(is_active_worker_registered(&case_path, evidence_id));

        let dup_reg = register_active_worker(&case_path, evidence_id, 778);
        assert!(
            dup_reg.is_err(),
            "concurrent registration for same evidence must fail"
        );
        assert!(dup_reg
            .unwrap_err()
            .to_string()
            .contains("already has an active forensic analysis worker"));

        let tracker = JobProgressTracker::new("test-l", "analysis", None);
        let config = NativeAnalysisConfig {
            case_path: case_path.clone(),
            evidence_id,
            evidence_path: "C:/mock/synthetic.raw".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::FullForensicAnalysis,
            volumes: vec![VolumeInclusion {
                volume_index: 0,
                name: "OS".to_string(),
                filesystem: "NTFS".to_string(),
                start_offset: 1048576,
                size_bytes: 100000000,
                is_bitlocker: false,
                unlocked_for_session: false,
                included: true,
                ..Default::default()
            }],
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (777, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert job");
        drop(conn);

        let exec_res = NativeProcessingService::execute_analysis(&config, &tracker, None);
        assert!(
            exec_res.is_err(),
            "execute_analysis must reject duplicate active job"
        );
        let msg = exec_res.unwrap_err().to_string();
        assert!(msg.contains("already has an active forensic analysis job"));

        unregister_active_worker(&case_path, evidence_id);
        assert!(!is_active_worker_registered(&case_path, evidence_id));

        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_l2_startup_reservation_closes_commit_then_register_race() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-l2");

        let mut first = ActiveWorkerReservation::acquire(&case_path, evidence_id)
            .expect("first start reserves evidence before database writes");
        assert_eq!(active_worker_job_id(&case_path, evidence_id), Some(0));

        let second = ActiveWorkerReservation::acquire(&case_path, evidence_id);
        let second_error = match second {
            Ok(_) => panic!("a concurrent startup must fail immediately"),
            Err(error) => error,
        };
        assert!(second_error.to_string().contains("startup in progress"));

        first
            .promote(4242)
            .expect("promote reservation to job owner");
        assert_eq!(active_worker_job_id(&case_path, evidence_id), Some(4242));
        first.hand_off();
        drop(first);
        assert_eq!(
            active_worker_job_id(&case_path, evidence_id),
            Some(4242),
            "handoff must retain ownership for JobLifecycleCoordinator"
        );

        unregister_active_worker(&case_path, evidence_id);
        assert!(!is_active_worker_registered(&case_path, evidence_id));
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_m_orphan_recovery() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-m");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (4001, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert orphan job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (5001, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        ).expect("insert orphan plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (6001, 4001, 'filesystem_inventory', 1, 'running', 0, 0, '{}', NULL),
                    (6002, 4001, 'windows_registry', 2, 'queued', 0, 0, '{}', NULL)",
            [],
        ).expect("insert orphan stages");
        drop(conn);

        assert!(!is_active_worker_registered(&case_path, evidence_id));

        let reconciled = reconcile_orphaned_jobs_in_case(&case_path).expect("reconcile");
        assert_eq!(reconciled, 1, "exactly 1 orphaned job should be reconciled");

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let (job_status, job_err, finished_at): (String, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT status, error, finished_at FROM evidence_jobs WHERE id = 4001",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("query job");
        assert_eq!(job_status, "interrupted");
        assert!(
            job_err.is_some_and(|e| e.contains("interrupted by unexpected application restart"))
        );
        assert!(finished_at.is_some());

        let plan_status: String = conn
            .query_row(
                "SELECT status FROM processing_plans WHERE plan_id = 5001",
                [],
                |r| r.get(0),
            )
            .expect("query plan");
        assert_eq!(plan_status, "interrupted");

        let stage1_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 6001",
                [],
                |r| r.get(0),
            )
            .expect("query stage 1");
        assert_eq!(stage1_status, "interrupted");

        let stage2_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 6002",
                [],
                |r| r.get(0),
            )
            .expect("query stage 2");
        assert_eq!(stage2_status, "not_started");

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    #[test]
    fn test_m2_desktop_reconciliation_never_interrupts_a_live_registered_worker() {
        let (case_path, evidence_id) = create_test_case_and_evidence("test-m2");
        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (4101, 1, ?1, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            [evidence_id],
        )
        .expect("insert active job");
        conn.execute(
            "INSERT INTO processing_plans (plan_id, case_id, evidence_id, plan_type, preset_name, status, target_summary_json, requested_processors_json)
             VALUES (5101, 1, ?1, 'forensic_analysis', 'full_forensic', 'running', '{}', '{}')",
            [evidence_id],
        )
        .expect("insert active plan");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json, completed_at)
             VALUES (6101, 4101, 'filesystem_inventory', 1, 'running', 0, 0, '{}', NULL)",
            [],
        )
        .expect("insert active stage");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 4101).expect("register live worker");
        let reconciled = NativeProcessingService::reconcile_orphaned_jobs_in_case(&case_path)
            .expect("reconcile while worker is live");
        assert_eq!(reconciled, 0, "a live registered worker is not an orphan");

        let conn = rusqlite::Connection::open(&case_path).expect("inspect live case");
        let job_status: String = conn
            .query_row(
                "SELECT status FROM evidence_jobs WHERE id = 4101",
                [],
                |r| r.get(0),
            )
            .expect("query active job");
        let stage_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 6101",
                [],
                |r| r.get(0),
            )
            .expect("query active stage");
        let plan_status: String = conn
            .query_row(
                "SELECT status FROM processing_plans WHERE plan_id = 5101",
                [],
                |r| r.get(0),
            )
            .expect("query active plan");
        assert_eq!(job_status, "running");
        assert_eq!(stage_status, "running");
        assert_eq!(plan_status, "running");
        drop(conn);

        unregister_active_worker(&case_path, evidence_id);
        let reconciled = NativeProcessingService::reconcile_orphaned_jobs_in_case(&case_path)
            .expect("reconcile after worker disappears");
        assert_eq!(reconciled, 1, "the abandoned job is now an orphan");

        let conn = rusqlite::Connection::open(&case_path).expect("inspect reconciled case");
        let job_status: String = conn
            .query_row(
                "SELECT status FROM evidence_jobs WHERE id = 4101",
                [],
                |r| r.get(0),
            )
            .expect("query interrupted job");
        let stage_status: String = conn
            .query_row(
                "SELECT status FROM processor_executions WHERE id = 6101",
                [],
                |r| r.get(0),
            )
            .expect("query interrupted stage");
        let plan_status: String = conn
            .query_row(
                "SELECT status FROM processing_plans WHERE plan_id = 5101",
                [],
                |r| r.get(0),
            )
            .expect("query interrupted plan");
        assert_eq!(job_status, "interrupted");
        assert_eq!(stage_status, "interrupted");
        assert_eq!(plan_status, "interrupted");

        drop(conn);
        let _ = std::fs::remove_file(case_path);
    }

    fn write_fixture_file(root: &Path, rel: &str, bytes: &[u8]) {
        let target = root.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("create fixture parent");
        }
        std::fs::write(&target, bytes).expect("write fixture");
    }

    fn triage_valid_evtx_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 4096];
        bytes[0..8].copy_from_slice(b"ElfFile\0");
        bytes[32..36].copy_from_slice(&128_u32.to_le_bytes());
        bytes[36..38].copy_from_slice(&1_u16.to_le_bytes());
        bytes[38..40].copy_from_slice(&3_u16.to_le_bytes());
        bytes[40..42].copy_from_slice(&4096_u16.to_le_bytes());
        bytes
    }

    fn triage_valid_prefetch_bytes(exe_name: &str) -> Vec<u8> {
        let mut bytes = vec![0_u8; 304];
        bytes[0..4].copy_from_slice(&26_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(b"SCCA");
        bytes[12..16].copy_from_slice(&304_u32.to_le_bytes());
        for (idx, unit) in exe_name.encode_utf16().enumerate() {
            let off = 16 + idx * 2;
            bytes[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn triage_valid_lnk_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 128];
        bytes[0..4].copy_from_slice(&0x4C_u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        bytes[20..24].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[52..56].copy_from_slice(&1024_u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&1_u32.to_le_bytes());
        bytes
    }

    fn triage_valid_srum_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 512];
        bytes[4..8].copy_from_slice(&[0xEF, 0xCD, 0xAB, 0x89]);
        bytes
    }

    fn triage_valid_task_xml(cmd: &str) -> Vec<u8> {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>CORP\Admin</Author></RegistrationInfo>
  <Actions Context="Author"><Exec><Command>{cmd}</Command></Exec></Actions>
</Task>"#
        )
        .into_bytes()
    }

    fn create_triage_chromium_history_db(path: &Path, url: &str, title: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create history parent");
        }
        let conn = rusqlite::Connection::open(path).expect("create sqlite history");
        conn.execute_batch(
            "CREATE TABLE urls(
                id INTEGER PRIMARY KEY,
                url LONGVARCHAR,
                title LONGVARCHAR,
                visit_count INTEGER DEFAULT 0 NOT NULL,
                typed_count INTEGER DEFAULT 0 NOT NULL,
                last_visit_time INTEGER NOT NULL,
                hidden INTEGER DEFAULT 0 NOT NULL
             );
             CREATE TABLE visits(
                id INTEGER PRIMARY KEY,
                url INTEGER NOT NULL,
                visit_time INTEGER NOT NULL,
                from_visit INTEGER,
                transition INTEGER DEFAULT 0 NOT NULL,
                segment_id INTEGER,
                visit_duration INTEGER DEFAULT 0 NOT NULL
             );
             CREATE TABLE keyword_search_terms(
                keyword_id INTEGER NOT NULL,
                url_id INTEGER NOT NULL,
                term LONGVARCHAR NOT NULL,
                normalized_term LONGVARCHAR NOT NULL
             );
             CREATE TABLE downloads(
                id INTEGER PRIMARY KEY,
                current_path LONGVARCHAR,
                target_path LONGVARCHAR,
                start_time INTEGER,
                end_time INTEGER,
                received_bytes INTEGER,
                total_bytes INTEGER,
                state INTEGER,
                danger_type INTEGER,
                interrupt_reason INTEGER,
                referrer LONGVARCHAR,
                tab_url LONGVARCHAR,
                mime_type LONGVARCHAR
             );",
        )
        .expect("create history tables");
        conn.execute(
            "INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden)
             VALUES (1, ?1, ?2, 2, 1, 13300000020000000, 0)",
            rusqlite::params![url, title],
        )
        .expect("insert url");
        conn.execute(
            "INSERT INTO visits(id, url, visit_time, from_visit, transition, segment_id, visit_duration)
             VALUES (1, 1, 13300000020000000, 0, 805306368, 0, 1000000)",
            [],
        )
        .expect("insert visit");
    }

    fn build_synthetic_kape_bundle(root: &Path) {
        write_fixture_file(
            root,
            "2026-04-01T080000_ConsoleLog.txt",
            b"KAPE version 1.3.0.2\r\nComputer name: WKSTN-KAPE-01\r\n",
        );
        write_fixture_file(
            root,
            "2026-04-01T080000_CopyLog.csv",
            b"SourceFile,DestinationFile\r\n",
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/System32/winevt/Logs/Security.evtx",
            &triage_valid_evtx_bytes(),
        );
        // Malformed EVTX to verify parser partial failure handling
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/System32/winevt/Logs/Broken.evtx",
            b"ElfFile\0CORRUPTED_TRUNCATED_EVTX",
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/Prefetch/CMD.EXE-12345678.pf",
            &triage_valid_prefetch_bytes("CMD.EXE"),
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Users/Alice/AppData/Roaming/Microsoft/Windows/Recent/report.lnk",
            &triage_valid_lnk_bytes(),
        );
        // Malformed LNK to exercise partial failure without losing valid LNK/Prefetch
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Users/Alice/AppData/Roaming/Microsoft/Windows/Recent/corrupt.lnk",
            b"\x4C\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46TRUNC",
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/System32/Tasks/NightlyUpdater",
            &triage_valid_task_xml(r"C:\ProgramData\updater.exe"),
        );
        create_triage_chromium_history_db(
            &root.join(
                "WKSTN-KAPE-01/C/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/History",
            ),
            "https://intranet.example.test/incident",
            "Incident Portal",
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/System32/sru/SRUDB.dat",
            &triage_valid_srum_bytes(),
        );
        // Malformed Registry hive + companion transaction log
        let mut corrupt_hive = vec![0_u8; 512];
        corrupt_hive[0..4].copy_from_slice(b"regf");
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/System32/config/SOFTWARE",
            &corrupt_hive,
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Windows/System32/config/SOFTWARE.LOG1",
            b"hvLE00000000",
        );
        // Unsupported artifacts recorded truthfully
        write_fixture_file(root, "WKSTN-KAPE-01/C/$MFT", b"FILE0000");
        write_fixture_file(root, "WKSTN-KAPE-01/C/Windows/Logs/trace.etl", b"ETW!");
        // Unrelated noise files that must NOT be indexed in Collected Triage mode
        let noise = vec![b'N'; 2048];
        for i in 0..120 {
            write_fixture_file(
                root,
                &format!("WKSTN-KAPE-01/C/Program Files/Noise/file_{i:03}.dat"),
                &noise,
            );
        }
    }

    fn build_synthetic_binalyze_bundle(root: &Path) {
        write_fixture_file(
            root,
            "Endpoint.json",
            br#"{"caseName":"AIR-2026-42","hostname":"SRV-BINALYZE-02","os":"Windows Server"}"#,
        );
        write_fixture_file(
            root,
            "Triage/EventLogs/Security.evtx",
            &triage_valid_evtx_bytes(),
        );
        write_fixture_file(
            root,
            "Triage/Prefetch/PING.EXE-11223344.pf",
            &triage_valid_prefetch_bytes("PING.EXE"),
        );
        write_fixture_file(
            root,
            "Triage/ScheduledTasks/HealthCheck",
            &triage_valid_task_xml(r"C:\Windows\System32\ping.exe"),
        );
        create_triage_chromium_history_db(
            &root.join("Triage/Browsers/Chrome/Default/History"),
            "https://air.example.test/case-42",
            "AIR Case 42",
        );
        write_fixture_file(root, "Triage/SRUM/SRUDB.dat", &triage_valid_srum_bytes());
        write_fixture_file(
            root,
            "Triage/Unsupported/WebCacheV01.dat",
            &triage_valid_srum_bytes(),
        );
    }

    #[test]
    fn collected_triage_preset_skips_inventory_carving_and_raw_work() {
        let mut groups = ProcessorGroupSelection::default();
        ProcessingPreset::CollectedTriage.apply(&mut groups);
        assert_eq!(
            ProcessingPreset::CollectedTriage.label(),
            "Collected Triage"
        );
        assert_eq!(
            ProcessingPreset::CollectedTriage.as_str(),
            "collected_triage"
        );
        assert!(!groups.filesystem_metadata);
        assert!(!groups.deleted_recovery_metadata);
        assert!(!groups.hashing_content_capture);
        assert!(!groups.email);
        assert!(!groups.archives_containers);
        assert!(!groups.office_documents);
        assert!(!groups.registry_full_tree);
        assert!(groups.windows_registry);
        assert!(groups.windows_event_logs);
        assert!(groups.browser_activity);
        assert!(groups.lnk_jump_lists);
        assert!(groups.prefetch);
        assert!(groups.scheduled_tasks);
        assert!(groups.srum_network);
        assert!(groups.accounts_identity);
    }

    #[test]
    fn collected_triage_kape_bundle_end_to_end_partial_failures_and_csv_exports() {
        let root = std::env::temp_dir().join(format!(
            "kdft-collected-triage-kape-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let bundle_dir = root.join("kape_bundle");
        let neighbor_dir = root.join("neighbor_outside");
        let case_path = root.join("kape_triage.kdft");
        let export_dir = root.join("csv_exports");

        build_synthetic_kape_bundle(&bundle_dir);
        write_fixture_file(
            &neighbor_dir,
            "Windows/Prefetch/NEIGHBOR.EXE-AABBCCDD.pf",
            &triage_valid_prefetch_bytes("NEIGHBOR.EXE"),
        );

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "KAPE Triage Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: bundle_dir.clone(),
                kind: kdft_case::EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach collected_triage evidence");

        let config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect collected_triage evidence");
        assert_eq!(config.source_kind, "collected_triage");
        assert_eq!(config.preset, ProcessingPreset::CollectedTriage);

        let tracker = JobProgressTracker::new("triage-kape-test", "analysis", None);
        let started = std::time::Instant::now();
        let result = NativeProcessingService::execute_analysis(&config, &tracker, None)
            .expect("execute collected triage analysis");
        let elapsed = started.elapsed();
        eprintln!(
            "[TIMING] KAPE synthetic bundle (120 noise + 11 artifacts) processed in {:?}",
            elapsed
        );

        assert!(!result.cancelled);
        assert!(result
            .stage_summaries
            .iter()
            .any(|s| s.contains("Collected triage manifest") && s.contains("WKSTN-KAPE-01")));

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let stages =
            NativeProcessingService::list_processor_executions_for_job(&conn, result.job_id)
                .expect("list stages");
        assert!(
            stages
                .iter()
                .any(|s| s.processor_name == "collected_triage_manifest"),
            "stage 1 must be collected_triage_manifest, not filesystem_inventory"
        );
        assert!(
            !stages
                .iter()
                .any(|s| s.processor_name == "filesystem_inventory"),
            "Collected Triage must skip full filesystem_inventory"
        );
        let stage1 = stages
            .iter()
            .find(|s| s.processor_name == "collected_triage_manifest")
            .expect("manifest stage");
        assert!(stage1.items_discovered >= 10);
        assert_eq!(stage1.items_indexed, stage1.items_discovered);

        // Noise files and neighbor files must never be indexed.
        let noise_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE logical_path LIKE '%Noise%' OR logical_path LIKE '%NEIGHBOR%'",
                [],
                |r| r.get(0),
            )
            .expect("count noise");
        assert_eq!(
            noise_count, 0,
            "unrelated noise and neighbor files must not be indexed"
        );

        // Valid artifacts parsed despite malformed Broken.evtx / corrupt.lnk / corrupt SOFTWARE hive.
        let derived_kinds: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                     FROM filesystem_entries
                     WHERE evidence_id = ?1 AND json_valid(metadata_json) = 1",
                )
                .expect("prepare kinds");
            stmt.query_map([evidence_id], |r| r.get(0))
                .expect("query kinds")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect kinds")
        };
        assert!(
            derived_kinds
                .iter()
                .any(|k| k == "collected_triage_manifest"),
            "manifest row missing: {derived_kinds:?}"
        );
        assert!(
            derived_kinds
                .iter()
                .any(|k| k == "triage_unsupported_candidate"),
            "unsupported candidates missing: {derived_kinds:?}"
        );
        assert!(
            derived_kinds.iter().any(|k| k.contains("prefetch")),
            "Prefetch derived row missing: {derived_kinds:?}"
        );
        assert!(
            derived_kinds
                .iter()
                .any(|k| k.contains("shell_link") || k.contains("lnk")),
            "LNK derived row missing: {derived_kinds:?}"
        );
        assert!(
            derived_kinds.iter().any(|k| k.contains("scheduled_task")),
            "Scheduled Task derived row missing: {derived_kinds:?}"
        );
        assert!(
            derived_kinds.iter().any(|k| k.starts_with("browser_")),
            "Browser derived row missing: {derived_kinds:?}"
        );

        // Every row carries collected_host provenance!
        let missing_host: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries
                 WHERE evidence_id = ?1
                   AND json_valid(metadata_json) = 1
                   AND COALESCE(json_extract(metadata_json, '$.collected_host'), '') != 'WKSTN-KAPE-01'",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("check collected_host");
        assert_eq!(
            missing_host, 0,
            "every KDFT entry for collected_triage evidence must preserve collected_host"
        );
        drop(conn);

        // Parser-specific CSV exports preserve collected_host and relative paths.
        let csv_bundle = crate::NativeCollectedTriageExportService::export_bundle_csvs(
            &case_path,
            evidence_id,
            &export_dir,
        )
        .expect("export collected triage CSV bundle");
        assert!(csv_bundle.manifest_rows >= 10);
        assert!(csv_bundle.windows_artifacts_rows >= 3);
        assert!(csv_bundle.browser_activity_rows >= 1);
        assert!(csv_bundle.provenance_index_rows >= 10);

        let manifest_csv =
            std::fs::read_to_string(&csv_bundle.manifest_csv).expect("read manifest csv");
        assert!(manifest_csv.contains("WKSTN-KAPE-01"));
        assert!(manifest_csv.contains("WKSTN-KAPE-01/C/$MFT"));
        assert!(manifest_csv.contains("SOFTWARE.LOG1"));

        let win_csv = std::fs::read_to_string(&csv_bundle.windows_artifacts_csv)
            .expect("read windows_artifacts csv");
        assert!(win_csv.contains("WKSTN-KAPE-01"));

        let browser_csv =
            std::fs::read_to_string(&csv_bundle.browser_activity_csv).expect("read browser csv");
        assert!(browser_csv.contains("WKSTN-KAPE-01"));
        assert!(browser_csv.contains("https://intranet.example.test/incident"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collected_triage_binalyze_bundle_and_idempotent_restart() {
        let root = std::env::temp_dir().join(format!(
            "kdft-collected-triage-binalyze-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let bundle_dir = root.join("binalyze_case");
        let case_path = root.join("binalyze_triage.kdft");
        build_synthetic_binalyze_bundle(&bundle_dir);

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Binalyze Triage Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: bundle_dir.clone(),
                kind: kdft_case::EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach binalyze evidence");

        let config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect binalyze evidence");
        let tracker1 = JobProgressTracker::new("triage-binalyze-1", "analysis", None);
        let started = std::time::Instant::now();
        let run1 = NativeProcessingService::execute_analysis(&config, &tracker1, None)
            .expect("first binalyze run");
        eprintln!(
            "[TIMING] Binalyze synthetic bundle processed in {:?}",
            started.elapsed()
        );
        assert!(!run1.cancelled);

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let count_after_run1: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1 AND logical_path LIKE '/Collected Triage/%'",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count triage records run 1");
        drop(conn);
        assert_eq!(count_after_run1, 2); // 1 manifest + 1 unsupported WebCacheV01.dat

        // Restart / re-run must be idempotent without duplicating manifest/unsupported rows.
        let tracker2 = JobProgressTracker::new("triage-binalyze-2", "analysis", None);
        let run2 = NativeProcessingService::execute_analysis(&config, &tracker2, None)
            .expect("second binalyze run (restart)");
        assert!(!run2.cancelled);

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let count_after_run2: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1 AND logical_path LIKE '/Collected Triage/%'",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count triage records run 2");
        assert_eq!(
            count_after_run2, count_after_run1,
            "restarting Collected Triage must not duplicate manifest or unsupported rows"
        );
        let host: String = conn
            .query_row(
                "SELECT json_extract(metadata_json, '$.collected_host')
                 FROM filesystem_entries
                 WHERE evidence_id = ?1 AND logical_path = '/Collected Triage/Manifest.record'",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("read collected_host");
        assert_eq!(host, "SRV-BINALYZE-02");
        drop(conn);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collected_triage_linux_bundle_parses_linux_and_aws_without_duplication() {
        let root = std::env::temp_dir().join(format!(
            "kdft-collected-triage-linux-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let bundle_dir = root.join("export");
        std::fs::create_dir_all(&bundle_dir).expect("create bundle root");
        write_fixture_file(
            &bundle_dir,
            "acquisition.json",
            br#"{"hostname":"synthetic-linux-01","acquisition":"synthetic"}"#,
        );
        write_fixture_file(
            &bundle_dir,
            "etc/systemd/system/agent.service",
            b"[Unit]\nDescription=Synthetic Agent\n[Service]\nExecStart=/usr/bin/agent --token SYNTH_LINUX_SECRET\n",
        );
        write_fixture_file(
            &bundle_dir,
            "etc/cron.d/cleanup",
            b"0 2 * * * root /usr/bin/cleanup\n",
        );
        write_fixture_file(&bundle_dir, "etc/ld.so.preload", b"/tmp/synthetic.so\n");
        write_fixture_file(
            &bundle_dir,
            "etc/passwd",
            b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        );
        write_fixture_file(
            &bundle_dir,
            "var/log/auth.log",
            b"2026-04-01T12:00:00Z synthetic-linux-01 sshd[100]: Accepted publickey for alice from 203.0.113.9 port 22 ssh2\n",
        );
        write_fixture_file(
            &bundle_dir,
            "home/alice/.bash_history",
            b"#1785240000\nsystemctl status agent\n",
        );
        write_fixture_file(
            &bundle_dir,
            "home/alice/.ssh/authorized_keys",
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthetic alice@synthetic\n",
        );
        write_fixture_file(
            &bundle_dir,
            "home/alice/.aws/credentials",
            b"[default]\naws_access_key_id=SYNTH_AWS_KEY\naws_secret_access_key=SYNTH_AWS_SECRET\nregion=eu-west-1\n",
        );
        write_fixture_file(
            &bundle_dir,
            "var/lib/docker/containers/0123456789abcdef/config.v2.json",
            br#"{"ID":"0123456789abcdef","Created":"2026-04-01T14:20:00Z","Name":"/agent","Path":"agent","State":{"Running":true,"Pid":42},"Config":{"Image":"agent:1","Env":["AGENT_TOKEN=SYNTH_DOCKER_SECRET"]}}"#,
        );
        write_fixture_file(
            &bundle_dir,
            "var/log/notes.txt",
            b"unrelated noise must not be indexed",
        );

        let case_path = root.join("linux_triage.kdft");
        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Linux Collected Triage Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: bundle_dir.clone(),
                kind: kdft_case::EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach linux collected evidence");

        let config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect linux collected evidence");
        assert_eq!(config.source_kind, "collected_triage");
        assert_eq!(config.preset, ProcessingPreset::CollectedTriage);
        assert!(
            config.processors.linux_system_artifacts,
            "canonical collected_triage preset must enable Linux artifacts"
        );
        assert!(
            config.processors.aws_cloud_artifacts,
            "canonical collected_triage preset must enable AWS artifacts"
        );

        let count_linux_kinds = |conn: &rusqlite::Connection| -> Vec<String> {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT COALESCE(json_extract(metadata_json, '$.artifact_kind'), '')
                     FROM filesystem_entries
                     WHERE evidence_id = ?1 AND json_valid(metadata_json) = 1
                     ORDER BY 1",
                )
                .expect("prepare kinds");
            stmt.query_map([evidence_id], |r| r.get(0))
                .expect("query kinds")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect kinds")
        };
        let derived_count = |conn: &rusqlite::Connection| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1 AND COALESCE(json_extract(metadata_json, '$.linux_cloud_derived'), 0) = 1",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count linux derived")
        };

        let tracker1 = JobProgressTracker::new("triage-linux-1", "analysis", None);
        let run1 = NativeProcessingService::execute_analysis(&config, &tracker1, None)
            .expect("first linux collected run");
        assert!(!run1.cancelled);

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let kinds = count_linux_kinds(&conn);
        for expected in [
            "linux_service_unit",
            "linux_scheduled_task",
            "linux_persistence_entry",
            "linux_container_record",
            "linux_auth_event",
            "linux_shell_history",
            "linux_account",
            "aws_profile",
        ] {
            assert!(
                kinds.iter().any(|k| k == expected),
                "missing {expected} in collected linux kinds {kinds:?}"
            );
        }
        assert!(
            !kinds.iter().any(|k| k == "filesystem_entry"),
            "collected mode must not inventory unrelated files: {kinds:?}"
        );
        let host: String = conn
            .query_row(
                "SELECT json_extract(metadata_json, '$.collected_host')
                 FROM filesystem_entries
                 WHERE evidence_id = ?1 AND json_extract(metadata_json, '$.artifact_kind') = 'linux_service_unit'
                 LIMIT 1",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("linux record must carry collected_host provenance");
        assert_eq!(host, "synthetic-linux-01");
        // No absolute bundle path may leak into derived metadata.
        let leaked_abs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1 AND metadata_json LIKE ?2",
                rusqlite::params![evidence_id, format!("%{}%", bundle_dir.display())],
                |r| r.get(0),
            )
            .expect("count absolute leaks");
        assert_eq!(leaked_abs, 0, "absolute host path leaked into artifacts");
        // Synthetic secrets never persist in normalized rows.
        for secret in [
            "SYNTH_LINUX_SECRET",
            "SYNTH_AWS_KEY",
            "SYNTH_AWS_SECRET",
            "SYNTH_DOCKER_SECRET",
        ] {
            let leaked: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1 AND metadata_json LIKE ?2",
                    rusqlite::params![evidence_id, format!("%{secret}%")],
                    |r| r.get(0),
                )
                .expect("count secret leaks");
            assert_eq!(leaked, 0, "secret {secret} leaked into case rows");
        }
        let count1 = derived_count(&conn);
        assert!(count1 >= 8, "expected linux/aws derived rows, got {count1}");
        let derived_ids_before: Vec<(String, i64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT logical_path, id FROM filesystem_entries
                     WHERE evidence_id = ?1
                       AND COALESCE(json_extract(metadata_json, '$.linux_cloud_derived'), 0) = 1
                     ORDER BY logical_path",
                )
                .expect("prepare derived identity snapshot");
            stmt.query_map([evidence_id], |row| Ok((row.get(0)?, row.get(1)?)))
                .expect("query derived identity snapshot")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect derived identity snapshot")
        };
        // Noise file was never indexed as a candidate entry.
        let noise: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1 AND logical_path LIKE '%notes.txt%'",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count noise");
        assert_eq!(noise, 0);
        drop(conn);

        // Idempotent rerun: derived counts unchanged, no duplicates.
        let tracker2 = JobProgressTracker::new("triage-linux-2", "analysis", None);
        let run2 = NativeProcessingService::execute_analysis(&config, &tracker2, None)
            .expect("second linux collected run");
        assert!(!run2.cancelled);
        let conn = rusqlite::Connection::open(&case_path).expect("reopen case");
        assert_eq!(
            derived_count(&conn),
            count1,
            "rerunning Linux collected triage must be idempotent"
        );
        let derived_ids_after: Vec<(String, i64)> = {
            let mut stmt = conn
                .prepare(
                    "SELECT logical_path, id FROM filesystem_entries
                     WHERE evidence_id = ?1
                       AND COALESCE(json_extract(metadata_json, '$.linux_cloud_derived'), 0) = 1
                     ORDER BY logical_path",
                )
                .expect("prepare rerun identity snapshot");
            stmt.query_map([evidence_id], |row| Ok((row.get(0)?, row.get(1)?)))
                .expect("query rerun identity snapshot")
                .collect::<Result<Vec<_>, _>>()
                .expect("collect rerun identity snapshot")
        };
        assert_eq!(
            derived_ids_after, derived_ids_before,
            "rerunning collected triage must preserve stable entry ids for bookmarks"
        );
        drop(conn);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collected_triage_cancellation_preserves_prior_committed_generation() {
        let root = std::env::temp_dir().join(format!(
            "kdft-collected-triage-cancel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let bundle_dir = root.join("binalyze_cancel");
        let case_path = root.join("cancel.kdft");
        build_synthetic_binalyze_bundle(&bundle_dir);

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Cancel Triage Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: bundle_dir.clone(),
                kind: kdft_case::EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach evidence");

        let config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect");
        let tracker1 = JobProgressTracker::new("triage-cancel-run1", "analysis", None);
        let run1 = NativeProcessingService::execute_analysis(&config, &tracker1, None)
            .expect("initial complete run");
        assert!(!run1.cancelled);

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let committed_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count committed rows");
        drop(conn);
        assert!(committed_rows > 0);

        // Pre-cancelled second run must roll back cleanly and preserve all prior committed rows.
        let tracker2 = JobProgressTracker::new("triage-cancel-run2", "analysis", None);
        tracker2.request_cancellation();
        let run2 = NativeProcessingService::execute_analysis(&config, &tracker2, None)
            .expect("cancelled run returns terminal Cancelled result");
        assert!(run2.cancelled);
        assert_eq!(run2.terminal_state, JobProgressState::Cancelled);

        let conn = rusqlite::Connection::open(&case_path).expect("open case");
        let rows_after_cancel: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count rows after cancel");
        assert_eq!(
            rows_after_cancel, committed_rows,
            "cancelled Collected Triage run must preserve prior committed generation"
        );
        drop(conn);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collected_triage_rejects_image_evidence_explicitly() {
        let config = NativeAnalysisConfig {
            case_path: PathBuf::from("nonexistent.kdft"),
            evidence_id: 1,
            evidence_path: "disk.raw".to_string(),
            source_kind: "image".to_string(),
            preset: ProcessingPreset::CollectedTriage,
            volumes: Vec::new(),
            processors: ProcessorGroupSelection::default(),
            max_entries: 0,
        };
        let tracker = JobProgressTracker::new("triage-reject-image", "analysis", None);
        let err = NativeProcessingService::execute_analysis(&config, &tracker, None)
            .expect_err("Collected Triage preset must reject raw image evidence");
        assert!(err.to_string().contains(
            "Collected Triage preset applies only to collected_triage or folder evidence"
        ));
    }

    fn build_benchmark_multi_preset_corpus(root: &Path) {
        build_synthetic_kape_bundle(root);
        write_fixture_file(
            root,
            "etc/passwd",
            b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Users/Alice/Documents/incident-notes.txt",
            b"Deterministic benchmark document contents for Full Forensic content indexing.\n",
        );
        write_fixture_file(
            root,
            "WKSTN-KAPE-01/C/Users/Alice/Mail/alert.eml",
            b"From: soc@example.test\r\nTo: ir@example.test\r\nSubject: Benchmark Alert\r\nDate: Wed, 01 Apr 2026 08:00:00 +0000\r\n\r\nBody text.\r\n",
        );
    }

    #[test]
    fn benchmark_fixtures_ir_triage_collected_triage_and_full_forensic_persist_telemetry_and_exports(
    ) {
        let root = std::env::temp_dir().join(format!(
            "kdft-perf-benchmarks-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let corpus = root.join("corpus");
        build_benchmark_multi_preset_corpus(&corpus);

        let run_preset = |label: &str,
                          kind: kdft_case::EvidenceKind,
                          preset: ProcessingPreset|
         -> (PathBuf, i64, crate::JobPerformanceSummary) {
            let case_path = root.join(format!("{label}.kdft"));
            kdft_case::create_case(
                &case_path,
                kdft_case::CreateCaseOptions {
                    name: format!("Benchmark {label}"),
                    examiner_name: None,
                    case_number: None,
                    case_type: None,
                    description: None,
                    default_export_folder: None,
                    temporary_folder: None,
                    index_folder: None,
                },
            )
            .expect("create benchmark case");
            let evidence_id = kdft_case::add_evidence(
                &case_path,
                kdft_case::AddEvidenceOptions {
                    path: corpus.clone(),
                    kind,
                    read_file_system_requested: true,
                    notes: None,
                },
            )
            .expect("attach benchmark corpus");

            let mut config =
                NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
                    .expect("inspect benchmark evidence");
            config.preset = preset;
            preset.apply(&mut config.processors);

            let tracker = JobProgressTracker::new(format!("bench-{label}"), "analysis", None);
            let res = NativeProcessingService::execute_analysis(&config, &tracker, None)
                .expect("execute benchmark preset");
            assert!(!res.cancelled);

            let summary = crate::NativePerformanceExportService::summarize_job_performance(
                &case_path,
                Some(res.job_id),
            )
            .expect("summarize performance");

            let json_path = root.join(format!("{label}-perf.json"));
            let csv_path = root.join(format!("{label}-perf.csv"));
            let json_exp = crate::NativePerformanceExportService::export_job_performance_json(
                &case_path,
                Some(res.job_id),
                &json_path,
            )
            .expect("export perf json");
            let csv_exp = crate::NativePerformanceExportService::export_job_performance_csv(
                &case_path,
                Some(res.job_id),
                &csv_path,
            )
            .expect("export perf csv");
            assert_eq!(json_exp.stages_exported, summary.stages.len());
            assert_eq!(csv_exp.stages_exported, summary.stages.len());

            let csv_text = std::fs::read_to_string(&csv_path).expect("read perf csv");
            assert!(csv_text.contains("elapsed_ms,candidates_discovered,candidates_completed,candidates_partial,candidates_failed,candidates_skipped,rows_produced,bytes_read,current_rate_per_sec,last_terminal_progress_at,blocking_candidate_class,stall_status"));
            let json_val: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&json_path).expect("read perf json"))
                    .expect("parse perf json");
            assert_eq!(json_val["schema"], crate::PERFORMANCE_SUMMARY_SCHEMA);
            assert_eq!(json_val["preset_name"], preset.as_str());

            eprintln!(
                "[BENCHMARK {label}] preset={} stages={} discovered={} completed={} partial={} failed={} skipped={} rows={} bytes_read={}",
                preset.as_str(),
                summary.stages.len(),
                summary.total_candidates_discovered,
                summary.total_candidates_completed,
                summary.total_candidates_partial,
                summary.total_candidates_failed,
                summary.total_candidates_skipped,
                summary.total_rows_produced,
                summary.total_bytes_read
            );

            (case_path, res.job_id, summary)
        };

        let (_, _, ir_summary) = run_preset(
            "ir_triage",
            kdft_case::EvidenceKind::Folder,
            ProcessingPreset::IncidentResponseTriage,
        );
        let (_, _, collected_summary) = run_preset(
            "collected_triage",
            kdft_case::EvidenceKind::CollectedTriage,
            ProcessingPreset::CollectedTriage,
        );
        let (_, _, full_summary) = run_preset(
            "full_forensic",
            kdft_case::EvidenceKind::Folder,
            ProcessingPreset::FullForensicAnalysis,
        );

        let collected_s1 = collected_summary
            .stages
            .iter()
            .find(|s| s.processor_name == "collected_triage_manifest")
            .expect("collected_triage_manifest stage");
        let full_s1 = full_summary
            .stages
            .iter()
            .find(|s| s.processor_name == "filesystem_inventory")
            .expect("full filesystem_inventory stage");
        let ir_s1 = ir_summary
            .stages
            .iter()
            .find(|s| s.processor_name == "filesystem_inventory")
            .expect("ir filesystem_inventory stage");

        assert!(
            collected_s1.candidates_discovered < full_s1.candidates_discovered,
            "Collected Triage ({}) must bound Stage 1 candidates below Full Forensic ({})",
            collected_s1.candidates_discovered,
            full_s1.candidates_discovered
        );
        assert!(
            full_s1.bytes_read > 0,
            "Full Forensic must record content-head bytes_read"
        );
        assert!(
            full_summary
                .stages
                .iter()
                .any(|s| s.processor_name == "documents")
                && full_summary
                    .stages
                    .iter()
                    .any(|s| s.processor_name == "archives")
                && full_summary
                    .stages
                    .iter()
                    .any(|s| s.processor_name == "email")
        );
        assert!(
            !ir_summary
                .stages
                .iter()
                .any(|s| s.processor_name == "documents")
                && !ir_summary
                    .stages
                    .iter()
                    .any(|s| s.processor_name == "archives")
                && !ir_summary
                    .stages
                    .iter()
                    .any(|s| s.processor_name == "email")
        );
        assert!(ir_summary
            .stages
            .iter()
            .any(|s| s.processor_name == "linux_cloud_artifacts"));
        assert!(ir_s1.candidates_completed > 0);

        for summary in [&ir_summary, &collected_summary, &full_summary] {
            for stage in &summary.stages {
                assert!(stage.started_at.is_some());
                assert!(stage.completed_at.is_some());
                assert!(stage.blocking_candidate_class.is_some());
                assert_eq!(stage.stall_status, "healthy");
            }
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn safe_cancel_persists_terminal_state_and_orphan_reconciliation_preserves_live_worker() {
        let root = std::env::temp_dir().join(format!(
            "kdft-safe-cancel-orphan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let case_path = root.join("cancel_orphan.kdft");
        let bundle = root.join("binalyze_bundle");
        build_synthetic_binalyze_bundle(&bundle);

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Safe Cancel & Orphan Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: bundle.clone(),
                kind: kdft_case::EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach evidence");

        let config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect");
        let t1 = JobProgressTracker::new("safe-cancel-run1", "analysis", None);
        let run1 = NativeProcessingService::execute_analysis(&config, &t1, None).expect("run1");
        assert!(!run1.cancelled);

        let conn = kdft_case::open_existing_case(&case_path).expect("open case");
        let case_id = kdft_case::active_case_id(&conn).expect("case id");
        let committed_entries_before: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count committed");

        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (9001, ?1, ?2, 'forensic_analysis', 'running', CURRENT_TIMESTAMP),
                    (9002, ?1, ?2, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            rusqlite::params![case_id, evidence_id],
        )
        .expect("insert jobs");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json)
             VALUES (9101, 9001, 'filesystem_inventory', 1, 'running', 0, 0, '{}'),
                    (9102, 9002, 'filesystem_inventory', 1, 'running', 0, 0, '{}')",
            [],
        )
        .expect("insert stages");
        drop(conn);

        register_active_worker(&case_path, evidence_id, 9002).expect("register live job 9002");

        let reconciled = reconcile_orphaned_jobs_in_case(&case_path).expect("reconcile");
        assert_eq!(reconciled, 1);

        let conn = rusqlite::Connection::open(&case_path).expect("inspect reconciled");
        let st_9001: String = conn
            .query_row(
                "SELECT status FROM evidence_jobs WHERE id = 9001",
                [],
                |r| r.get(0),
            )
            .expect("st 9001");
        let st_9002: String = conn
            .query_row(
                "SELECT status FROM evidence_jobs WHERE id = 9002",
                [],
                |r| r.get(0),
            )
            .expect("st 9002");
        assert_eq!(st_9001, "interrupted");
        assert_eq!(st_9002, "running", "live worker must NEVER be interrupted");
        drop(conn);

        let live_tracker = JobProgressTracker::new("live-9002", "analysis", None);
        let live_cancel_state =
            NativeProcessingService::request_safe_cancel(&case_path, 9002, Some(&live_tracker))
                .expect("safe cancel live job");
        assert_eq!(live_cancel_state, ProcessingJobState::CancelRequested);
        assert!(live_tracker.is_cancellation_requested());

        unregister_active_worker(&case_path, evidence_id);
        let final_cancel_state =
            NativeProcessingService::request_safe_cancel(&case_path, 9002, None)
                .expect("safe cancel to terminal");
        assert_eq!(final_cancel_state, ProcessingJobState::Canceled);

        let conn = rusqlite::Connection::open(&case_path).expect("verify terminal cancel");
        let (job_st, stage_st): (String, String) = conn
            .query_row(
                "SELECT j.status, p.status
                 FROM evidence_jobs j JOIN processor_executions p ON p.job_id = j.id
                 WHERE j.id = 9002",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("query cancelled job");
        assert_eq!(job_st, "cancelled");
        assert_eq!(stage_st, "cancelled");

        let committed_entries_after: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id = ?1",
                [evidence_id],
                |r| r.get(0),
            )
            .expect("count after cancel");
        assert_eq!(committed_entries_after, committed_entries_before);
        drop(conn);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regression_filesystem_inventory_0_percent_stall_despite_prior_coverage_rows() {
        let root = std::env::temp_dir().join(format!(
            "kdft-reg-0pct-stall-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let case_path = root.join("reg_0pct.kdft");
        let folder = root.join("src_folder");
        write_fixture_file(&folder, "docs/sample.txt", b"prior committed file");

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "0% Stall Regression".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: folder.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach folder");

        let mut config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect");
        config.preset = ProcessingPreset::FilesystemMetadataOnly;
        ProcessingPreset::FilesystemMetadataOnly.apply(&mut config.processors);
        let t1 = JobProgressTracker::new("reg-run1", "analysis", None);
        let run1 = NativeProcessingService::execute_analysis(&config, &t1, None).expect("run1");
        assert!(!run1.cancelled);

        let conn = kdft_case::open_existing_case(&case_path).expect("open case");
        let case_id = kdft_case::active_case_id(&conn).expect("case id");
        conn.execute(
            "INSERT INTO evidence_jobs (id, case_id, evidence_id, job_type, status, started_at)
             VALUES (8801, ?1, ?2, 'forensic_analysis', 'running', CURRENT_TIMESTAMP)",
            rusqlite::params![case_id, evidence_id],
        )
        .expect("insert stuck run 2");
        conn.execute(
            "INSERT INTO processor_executions (id, job_id, processor_name, stage_index, status, items_discovered, items_indexed, diagnostics_json)
             VALUES (8901, 8801, 'filesystem_inventory', 1, 'running', 0, 0, '{}')",
            [],
        )
        .expect("insert running stage");
        drop(conn);

        let coverage = NativeProcessingService::get_coverage_records(&case_path, Some(evidence_id))
            .expect("coverage during active run");
        let fs_cov = coverage
            .iter()
            .find(|c| c.group_name.contains("Filesystem"))
            .expect("filesystem coverage row");
        assert_eq!(fs_cov.status, "Active");
        assert!(
            fs_cov.count > 0,
            "prior committed output rows remain visible"
        );

        let clock = std::sync::Arc::new(kdft_case::progress::ManualProgressClock::new());
        let tracker =
            JobProgressTracker::new_with_manual_clock("reg-run2", "analysis", clock.clone());
        tracker.start_stage("Filesystem metadata inventory", 1, Some(1), "entries", None);
        tracker.set_candidate_class("filesystem_entry");
        tracker.set_current_object("/C/$MFT");
        clock.advance_ms(35_000);

        let snap = tracker.snapshot();
        assert_eq!(
            snap.percentage, None,
            "unlimited stage must never fabricate 0%"
        );
        assert_eq!(
            snap.stall_status,
            kdft_case::progress::StageStallStatus::NoTerminalProgress
        );
        assert_eq!(
            snap.blocking_stage.as_deref(),
            Some("Filesystem metadata inventory")
        );
        assert_eq!(
            snap.blocking_candidate_class.as_deref(),
            Some("filesystem_entry")
        );

        let mut stage_map = HashMap::new();
        stage_map.insert("filesystem_inventory".to_string(), 8901);
        let mut coord =
            JobLifecycleCoordinator::new(case_path.clone(), evidence_id, 8801, 1, stage_map);
        coord
            .record_stage_heartbeat("filesystem_inventory", &snap, "filesystem_entry")
            .expect("persist stall heartbeat");
        coord.terminalized = true;

        let perf = crate::NativePerformanceExportService::summarize_job_performance(
            &case_path,
            Some(8801),
        )
        .expect("summarize stalled job");
        assert_eq!(perf.stalled_stage_count, 1);
        assert_eq!(perf.stages[0].stall_status, "no_terminal_progress");
        assert_eq!(
            perf.stages[0].blocking_candidate_class.as_deref(),
            Some("filesystem_entry")
        );

        let cancel_state =
            NativeProcessingService::request_safe_cancel(&case_path, 8801, None).expect("cancel");
        assert_eq!(cancel_state, ProcessingJobState::Canceled);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn older_case_missing_elapsed_ms_repairs_before_linux_processing_and_cancellation_never_marks_completed(
    ) {
        let root = std::env::temp_dir().join(format!(
            "kdft-linux-repair-cancel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let case_path = root.join("legacy_linux.kdft");
        let folder = root.join("linux_triage");
        write_fixture_file(
            &folder,
            "var/log/auth.log",
            b"2026-04-01T10:15:22Z suse-node sshd[4312]: Accepted publickey for alice from 10.0.0.50 port 51234 ssh2\n",
        );
        write_fixture_file(
            &folder,
            "var/log/zypp/history",
            b"2026-04-01 09:10:15|install|curl|8.6.0-1.1|x86_64|root@suse-node|oss-update\n",
        );
        write_fixture_file(&folder, "var/log/wtmp", b"\x00\x01\x02\x03binary");
        write_fixture_file(
            &folder,
            "home/alice/.aws/credentials",
            b"[default]\naws_access_key_id = AKIAFAKE000000000001\naws_secret_access_key = SECRET_MUST_NOT_LEAK_999\n",
        );

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "Legacy Telemetry Repair + Linux Processing".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: folder.clone(),
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach folder");

        // Simulate an older case whose processor_executions table lacks `elapsed_ms`
        // (and telemetry columns) prior to processing.
        {
            let raw_conn = rusqlite::Connection::open(&case_path).expect("raw open");
            raw_conn
                .execute_batch(
                    "DROP TABLE processor_executions;
                     CREATE TABLE processor_executions (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         job_id INTEGER NOT NULL REFERENCES evidence_jobs(id) ON DELETE CASCADE,
                         processor_name TEXT NOT NULL,
                         stage_index INTEGER NOT NULL,
                         status TEXT NOT NULL,
                         items_discovered INTEGER NOT NULL DEFAULT 0,
                         items_indexed INTEGER NOT NULL DEFAULT 0,
                         diagnostics_json TEXT,
                         started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                         completed_at TEXT
                     );",
                )
                .expect("downgrade processor_executions");
        }

        let mut config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect after downgrade");
        config.preset = ProcessingPreset::IncidentResponseTriage;
        config.processors = ProcessorGroupSelection::default();
        config.processors.filesystem_metadata = true;
        config.processors.linux_system_artifacts = true;
        config.processors.aws_cloud_artifacts = true;

        let tracker = JobProgressTracker::new("linux-repair-run", "analysis", None);
        let run = NativeProcessingService::execute_analysis(&config, &tracker, None)
            .expect("execute analysis must repair elapsed_ms and succeed");
        assert!(!run.cancelled);
        assert!(run.entries_indexed > 0);

        let conn = kdft_case::open_existing_case(&case_path).expect("reopen repaired case");
        let (stage_status, elapsed_ms): (String, Option<i64>) = conn
            .query_row(
                "SELECT status, elapsed_ms
                   FROM processor_executions
                  WHERE job_id = ?1 AND processor_name = 'linux_cloud_artifacts'",
                rusqlite::params![run.job_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("linux_cloud_artifacts stage row");
        // wtmp triggers an explicit unsupported binary diagnostic -> completed_with_diagnostics
        assert_eq!(stage_status, "completed_with_diagnostics");
        assert!(elapsed_ms.is_some());

        // Verify no AWS secret values leaked anywhere in filesystem_entries or text_segments.
        let secret_hits: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM filesystem_entries
                  WHERE metadata_json LIKE '%SECRET_MUST_NOT_LEAK_999%'
                     OR name LIKE '%SECRET_MUST_NOT_LEAK_999%'",
                [],
                |row| row.get(0),
            )
            .expect("check secret leakage");
        assert_eq!(secret_hits, 0);
        drop(conn);

        // Now verify pre-cancelled execution leaves no falsely completed linux_cloud_artifacts stage.
        let cancel_tracker = JobProgressTracker::new("linux-cancel-run", "analysis", None);
        cancel_tracker.request_cancellation();
        let cancel_run = NativeProcessingService::execute_analysis(&config, &cancel_tracker, None)
            .expect("cancelled execution returns cleanly");
        assert!(cancel_run.cancelled);

        let conn = kdft_case::open_existing_case(&case_path).expect("reopen after cancel");
        let cancelled_stage_status: String = conn
            .query_row(
                "SELECT status
                   FROM processor_executions
                  WHERE job_id = ?1 AND processor_name = 'linux_cloud_artifacts'",
                rusqlite::params![cancel_run.job_id],
                |row| row.get(0),
            )
            .expect("cancelled stage row");
        assert_ne!(cancelled_stage_status, "completed");
        assert_ne!(cancelled_stage_status, "completed_with_diagnostics");
        drop(conn);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn lvm_ext_vmdk_full_processing_acceptance_parses_linux_and_keeps_diagnostics_separate() {
        let root = std::env::temp_dir().join(format!(
            "kdft-lvm-ext-acceptance-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("create scratch root");
        let case_path = root.join("lvm_ext_acceptance.kdft");
        let fixture = kdft_case::test_fixtures::build_lvm_ext_vmdk(&root)
            .expect("build LVM+EXT VMDK scratch fixture");

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "LVM EXT Linux Acceptance".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: fixture.vmdk_path.clone(),
                kind: kdft_case::EvidenceKind::Image,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("attach VMDK");

        let mut config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)
            .expect("inspect LVM EXT VMDK");
        config.preset = ProcessingPreset::IncidentResponseTriage;
        config.processors = ProcessorGroupSelection::default();
        config.processors.filesystem_metadata = true;
        config.processors.linux_system_artifacts = true;
        config.processors.aws_cloud_artifacts = true;

        let tracker = JobProgressTracker::new("lvm-ext-acceptance", "analysis", None);
        let run = NativeProcessingService::execute_analysis(&config, &tracker, None)
            .expect("full analysis over LVM EXT VMDK");
        assert!(!run.cancelled);
        assert!(run.entries_indexed > 0);

        let conn = kdft_case::open_existing_case(&case_path).expect("reopen case");
        let (stage_status, diag_json): (String, String) = conn
            .query_row(
                "SELECT status, diagnostics_json
                   FROM processor_executions
                  WHERE job_id = ?1 AND processor_name = 'linux_cloud_artifacts'",
                rusqlite::params![run.job_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("linux_cloud_artifacts stage row");
        assert_eq!(stage_status, "completed_with_diagnostics");
        let diag: serde_json::Value = serde_json::from_str(&diag_json).expect("decode diag json");
        assert_eq!(diag["sources_seen"].as_u64(), Some(5));
        assert_eq!(diag["sources_parsed"].as_u64(), Some(4));
        assert_eq!(diag["sources_failed"].as_u64(), Some(0));
        assert_eq!(diag["sources_unsupported"].as_u64(), Some(1));
        assert_eq!(diag["diagnostic_records_indexed"].as_u64(), Some(1));
        assert_eq!(diag["linux_records_indexed"].as_u64(), Some(6));
        assert_eq!(diag["records_indexed"].as_u64(), Some(6));
        assert_eq!(diag["parse_error_count"].as_u64(), Some(0));
        drop(conn);

        // Coverage must report 6 parsed Linux artifacts (NOT 7 with the wtmp diagnostic row).
        let coverage = NativeProcessingService::get_coverage_records(&case_path, Some(evidence_id))
            .expect("coverage records");
        let linux_cov = coverage
            .iter()
            .find(|c| c.group_name == "Linux System & Logs")
            .expect("Linux System & Logs coverage row");
        assert_eq!(linux_cov.count, 6);

        // Proven UTC events (auth.log + Bash epoch + Zsh epoch) enter Timeline;
        // raw-only zypp/history and wtmp diagnostic do NOT receive fake UTC timeline events.
        let timeline = crate::timeline::NativeTimelineService::query_timeline(
            &crate::timeline::TimelineQuery {
                case_path: case_path.clone(),
                evidence_id: Some(evidence_id),
                from_utc: None,
                to_utc: None,
                category_filter: Some("Linux Artifacts".to_string()),
                timestamp_type_filter: None,
                text_filter: None,
                page: 0,
                page_size: 100,
            },
        )
        .expect("query Linux timeline");
        assert_eq!(timeline.total_matching, 3);
        assert!(timeline
            .events
            .iter()
            .all(|e| e.artifact_kind != "linux_package_event"
                && e.artifact_kind != "linux_unsupported_source"));

        // CSV v2 export separates parsed Linux rows (6) from diagnostic rows (1).
        let csv_path = root.join("lvm_ext_linux.csv");
        let export = crate::linux_cloud::NativeLinuxCloudExportService::export_normalized_csv(
            &case_path,
            &csv_path,
            &crate::linux_cloud::LinuxCloudCsvExportOptions {
                evidence_id: Some(evidence_id),
                ..Default::default()
            },
        )
        .expect("export normalized Linux CSV");
        assert_eq!(export.rows_exported, 7);
        assert_eq!(export.linux_rows, 6);
        assert_eq!(export.aws_rows, 0);
        assert_eq!(export.diagnostic_rows, 1);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reconcile_orphaned_jobs_respects_live_cross_process_lock_and_recovers_after_release() {
        let root = std::env::temp_dir().join(format!(
            "kdft-orphan-xproc-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).expect("create temp root");
        let case_path = root.join("xproc_lock.kdft");
        let ev_dir = root.join("ev");
        std::fs::create_dir_all(&ev_dir).expect("create ev dir");
        std::fs::write(ev_dir.join("note.txt"), b"sample").expect("write note");

        kdft_case::create_case(
            &case_path,
            kdft_case::CreateCaseOptions {
                name: "CrossProcess Lock Reconcile".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create case");
        let evidence_id = kdft_case::add_evidence(
            &case_path,
            kdft_case::AddEvidenceOptions {
                path: ev_dir,
                kind: kdft_case::EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )
        .expect("add evidence");

        // Insert a running job simulating a live worker in another KDFT process
        // (not registered in this process's in-memory ActiveWorkerRegistry).
        {
            let conn = kdft_case::open_existing_case(&case_path).expect("open case");
            let case_id = kdft_case::active_case_id(&conn).expect("case id");
            conn.execute(
                "INSERT INTO evidence_jobs(id, case_id, evidence_id, job_type, status, parameters_json, started_at)
                 VALUES (7701, ?1, ?2, 'forensic_analysis', 'running', '{}', CURRENT_TIMESTAMP)",
                rusqlite::params![case_id, evidence_id],
            )
            .expect("insert running job");
        }

        // While the OS cross-process job lock is held, reconciliation must NOT interrupt the job.
        let lock_guard = kdft_case::case_lock::CaseJobLock::try_acquire(
            &case_path,
            evidence_id,
            "forensic_analysis",
        )
        .expect("acquire cross-process lock");
        let reconciled_while_held =
            reconcile_orphaned_jobs_in_case(&case_path).expect("reconcile while locked");
        assert_eq!(
            reconciled_while_held, 0,
            "live cross-process job lock must protect running job from orphan reconciliation"
        );

        // Once the lock is released (simulating process exit, Ctrl+C, or crash),
        // reconciliation safely transitions the abandoned job to 'interrupted'.
        drop(lock_guard);
        let reconciled_after_drop =
            reconcile_orphaned_jobs_in_case(&case_path).expect("reconcile after release");
        assert_eq!(reconciled_after_drop, 1);

        let conn = kdft_case::open_existing_case_read_only(&case_path, 2_000).expect("reopen RO");
        let status: String = conn
            .query_row(
                "SELECT status FROM evidence_jobs WHERE id = 7701",
                [],
                |r| r.get(0),
            )
            .expect("read reconciled status");
        assert_eq!(status, "interrupted");

        let _ = std::fs::remove_dir_all(&root);
    }
}
