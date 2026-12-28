//! Fast, strictly read-only discovery and bounded candidate-manifest staging
//! for collected Windows (KAPE/Binalyze AIR) and Linux/AWS triage bundles.
//!
//! Design invariants:
//! - Strictly read-only: never modifies source files, never follows symlinks,
//!   never reads outside the canonicalized selected root directory.
//! - Bounded discovery: inspects directory entries with `symlink_metadata`,
//!   filters by path/filename rules, and performs at most a 64-byte magic check
//!   on matched candidates (no full-content reads during discovery).
//! - Positive layout detection: never silently classifies an arbitrary folder
//!   as a triage bundle; requires structural and/or verified artifact signals
//!   and discloses detected layout and confidence.
//! - Truthful unsupported accounting: known triage artifacts that KDFT does not
//!   natively parse (or symlinks / skipped targets) are recorded in the
//!   manifest and case diagnostics instead of being silently dropped.
//! - Zero external tool execution: reuses only KDFT's native Rust parsers.

use super::{
    add_entry_category, insert_image_record, logical_path_from_relative, progress,
    upsert_filesystem_entry, EvidenceForProcessing,
};
use anyhow::{bail, Context, Result};
use rusqlite::{named_params, params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const DEFAULT_TRIAGE_MAX_DEPTH: usize = 12;
pub const DEFAULT_TRIAGE_MAX_ENTRIES_VISITED: usize = 50_000;
pub const DEFAULT_TRIAGE_MAX_CANDIDATES: usize = 10_000;
pub const TRIAGE_MAGIC_PROBE_BYTES: usize = 64;
const MAX_COLLECTOR_JSON_PROBE_BYTES: u64 = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageBundleLayout {
    KapeTargetTree,
    KapeHostTargetTree,
    BinalyzeAirCase,
    LinuxCollectedRoot,
    Unrecognized,
}

impl TriageBundleLayout {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KapeTargetTree => "kape_target_tree",
            Self::KapeHostTargetTree => "kape_host_target_tree",
            Self::BinalyzeAirCase => "binalyze_air_case",
            Self::LinuxCollectedRoot => "linux_collected_root",
            Self::Unrecognized => "unrecognized",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::KapeTargetTree => "KAPE target tree",
            Self::KapeHostTargetTree => "KAPE host-scoped target tree",
            Self::BinalyzeAirCase => "Binalyze AIR triage bundle",
            Self::LinuxCollectedRoot => "Linux collected triage root",
            Self::Unrecognized => "Unrecognized folder (not a confirmed triage bundle)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageDetectionConfidence {
    None,
    Low,
    Medium,
    High,
}

impl TriageDetectionConfidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageParserFamily {
    Evtx,
    RegistryHive,
    RegistryTransactionLog,
    BrowserDatabase,
    BrowserCache,
    Prefetch,
    Lnk,
    JumpList,
    ScheduledTask,
    Srum,
    LinuxSystem,
    AwsCloud,
    Unsupported,
}

impl TriageParserFamily {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Evtx => "evtx",
            Self::RegistryHive => "registry_hive",
            Self::RegistryTransactionLog => "registry_transaction_log",
            Self::BrowserDatabase => "browser_db",
            Self::BrowserCache => "browser_cache",
            Self::Prefetch => "prefetch",
            Self::Lnk => "lnk",
            Self::JumpList => "jump_list",
            Self::ScheduledTask => "scheduled_task",
            Self::Srum => "srum",
            Self::LinuxSystem => "linux_system",
            Self::AwsCloud => "aws_cloud",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriageCandidateStatus {
    Selected,
    Unsupported,
    Skipped,
}

impl TriageCandidateStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::Unsupported => "unsupported",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageDiscoveryBounds {
    pub max_depth: usize,
    pub max_entries_visited: usize,
    pub max_candidates: usize,
    pub magic_probe_bytes: usize,
}

impl Default for TriageDiscoveryBounds {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_TRIAGE_MAX_DEPTH,
            max_entries_visited: DEFAULT_TRIAGE_MAX_ENTRIES_VISITED,
            max_candidates: DEFAULT_TRIAGE_MAX_CANDIDATES,
            magic_probe_bytes: TRIAGE_MAGIC_PROBE_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageBundleDetection {
    pub layout: TriageBundleLayout,
    pub confidence: TriageDetectionConfidence,
    pub collected_host: String,
    pub collected_host_source: String,
    pub positive_signals: Vec<String>,
    pub rejection_reason: Option<String>,
}

impl TriageBundleDetection {
    pub fn is_confirmed(&self) -> bool {
        self.layout != TriageBundleLayout::Unrecognized
            && matches!(
                self.confidence,
                TriageDetectionConfidence::Medium | TriageDetectionConfidence::High
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageCandidate {
    pub relative_source_path: String,
    pub parser_family: TriageParserFamily,
    pub size_bytes: u64,
    pub provenance: String,
    pub reason_selected: String,
    pub status: TriageCandidateStatus,
    pub unsupported_or_skipped_reason: Option<String>,
    #[serde(default)]
    pub companion_logs: Vec<String>,
    #[serde(default)]
    pub duplicate_of: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageCandidateManifest {
    pub root_path: String,
    pub detection: TriageBundleDetection,
    pub bounds: TriageDiscoveryBounds,
    pub entries_visited: usize,
    pub directories_visited: usize,
    pub magic_probes_performed: usize,
    pub magic_bytes_read_total: u64,
    pub truncated: bool,
    pub truncation_reason: Option<String>,
    pub duplicate_candidate_count: usize,
    pub selected_count: usize,
    pub unsupported_count: usize,
    pub skipped_count: usize,
    pub family_counts: BTreeMap<String, usize>,
    pub candidates: Vec<TriageCandidate>,
}

#[derive(Default)]
struct StructuralSignals {
    kape_metadata_files: Vec<String>,
    binalyze_metadata_files: Vec<String>,
    binalyze_category_dirs: HashSet<String>,
    drive_windows_roots: HashSet<String>,
    host_prefix_before_drive: Option<String>,
    linux_rootfs_roots: HashSet<String>,
    host_prefix_before_linux_root: Option<String>,
    binalyze_host_from_json: Option<String>,
    kape_host_from_log: Option<String>,
}

/// Inspects a directory strictly read-only, detects whether it is a KAPE or
/// Binalyze collected triage bundle, and builds a bounded candidate manifest
/// without reading full file contents.
pub fn inspect_collected_triage_bundle(
    root: &Path,
    mut bounds: TriageDiscoveryBounds,
) -> Result<TriageCandidateManifest> {
    if !root.exists() {
        bail!(
            "collected triage bundle path does not exist: {}",
            root.display()
        );
    }
    let root_meta = fs::symlink_metadata(root)
        .with_context(|| format!("reading triage root metadata {}", root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!(
            "collected triage bundle root must be a real directory (not a symlink or file): {}",
            root.display()
        );
    }
    bounds.magic_probe_bytes = bounds.magic_probe_bytes.clamp(16, TRIAGE_MAGIC_PROBE_BYTES);
    let canonical_root = root
        .canonicalize()
        .with_context(|| format!("canonicalizing triage root {}", root.display()))?;

    let mut signals = StructuralSignals::default();
    let mut candidates: Vec<TriageCandidate> = Vec::new();
    let mut entries_visited = 0_usize;
    let mut directories_visited = 0_usize;
    let mut magic_probes_performed = 0_usize;
    let mut magic_bytes_read_total = 0_u64;
    let mut truncated = false;
    let mut truncation_reason: Option<String> = None;

    // Stack of (directory_path, depth) walked deterministically in sorted order.
    let mut stack: Vec<(PathBuf, usize)> = vec![(canonical_root.clone(), 0)];
    let mut seen_canonical_paths: HashSet<PathBuf> = HashSet::new();
    let mut verified_families: HashSet<TriageParserFamily> = HashSet::new();

    while let Some((dir_path, depth)) = stack.pop() {
        progress::check_cancellation()?;
        directories_visited = directories_visited.saturating_add(1);

        let mut children = fs::read_dir(&dir_path)
            .with_context(|| format!("reading triage directory {}", dir_path.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("enumerating triage directory {}", dir_path.display()))?;
        children.sort_by_key(|entry| entry.file_name());

        for child in children {
            progress::check_cancellation()?;
            if entries_visited >= bounds.max_entries_visited {
                truncated = true;
                truncation_reason = Some(format!(
                    "discovery reached max_entries_visited bound ({})",
                    bounds.max_entries_visited
                ));
                break;
            }
            entries_visited = entries_visited.saturating_add(1);

            let child_path = child.path();
            let meta = match fs::symlink_metadata(&child_path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let rel_path = match child_path.strip_prefix(&canonical_root) {
                Ok(rel) => rel,
                Err(_) => continue,
            };
            let rel_posix = to_posix_relative(rel_path);
            let file_type = meta.file_type();

            if file_type.is_symlink() {
                if candidates.len() < bounds.max_candidates {
                    candidates.push(TriageCandidate {
                        relative_source_path: rel_posix,
                        parser_family: TriageParserFamily::Unsupported,
                        size_bytes: 0,
                        provenance: String::new(),
                        reason_selected: "symlink encountered within triage root".to_string(),
                        status: TriageCandidateStatus::Skipped,
                        unsupported_or_skipped_reason: Some(
                            "symlink not followed (read-only root containment boundary)"
                                .to_string(),
                        ),
                        companion_logs: Vec::new(),
                        duplicate_of: None,
                    });
                }
                continue;
            }

            if file_type.is_dir() {
                observe_directory_signals(&rel_posix, &mut signals);
                if depth < bounds.max_depth {
                    stack.push((child_path, depth + 1));
                } else if !truncated {
                    truncated = true;
                    truncation_reason = Some(format!(
                        "directory depth exceeded max_depth bound ({})",
                        bounds.max_depth
                    ));
                }
                continue;
            }

            if !file_type.is_file() {
                continue;
            }

            // Enforce strict root containment before touching any file bytes.
            let Ok(canonical_child) = child_path.canonicalize() else {
                continue;
            };
            if !canonical_child.starts_with(&canonical_root) {
                continue;
            }
            if !seen_canonical_paths.insert(canonical_child) {
                continue;
            }

            let file_name = child_path
                .file_name()
                .and_then(|v| v.to_str())
                .unwrap_or("");
            let size_bytes = meta.len();

            observe_collector_metadata_file(
                &child_path,
                &rel_posix,
                file_name,
                size_bytes,
                &mut signals,
            );

            let Some(classification) = classify_triage_path(&rel_posix, file_name) else {
                continue;
            };

            if candidates.len() >= bounds.max_candidates {
                truncated = true;
                truncation_reason = Some(format!(
                    "candidate manifest reached max_candidates bound ({})",
                    bounds.max_candidates
                ));
                break;
            }

            match classification {
                PathClassification::UnsupportedKnown { reason } => {
                    candidates.push(TriageCandidate {
                        relative_source_path: rel_posix,
                        parser_family: TriageParserFamily::Unsupported,
                        size_bytes,
                        provenance: String::new(),
                        reason_selected: "matched known triage artifact family without native parser"
                            .to_string(),
                        status: TriageCandidateStatus::Unsupported,
                        unsupported_or_skipped_reason: Some(reason.to_string()),
                        companion_logs: Vec::new(),
                        duplicate_of: None,
                    });
                }
                PathClassification::Candidate {
                    family,
                    path_reason,
                } => {
                    let probe = read_bounded_magic(&child_path, bounds.magic_probe_bytes);
                    magic_probes_performed = magic_probes_performed.saturating_add(1);
                    let header = match probe {
                        Ok(bytes) => {
                            magic_bytes_read_total =
                                magic_bytes_read_total.saturating_add(bytes.len() as u64);
                            bytes
                        }
                        Err(err) => {
                            candidates.push(TriageCandidate {
                                relative_source_path: rel_posix,
                                parser_family: family,
                                size_bytes,
                                provenance: String::new(),
                                reason_selected: path_reason.to_string(),
                                status: TriageCandidateStatus::Skipped,
                                unsupported_or_skipped_reason: Some(format!(
                                    "header read failed: {err}"
                                )),
                                companion_logs: Vec::new(),
                                duplicate_of: None,
                            });
                            continue;
                        }
                    };

                    let magic_check = check_magic(family, file_name, &header);
                    if magic_check.verified {
                        verified_families.insert(family);
                    }

                    // Registry transaction logs are cataloged truthfully alongside
                    // hives; KDFT's native hive parser does not replay dirty logs.
                    if family == TriageParserFamily::RegistryTransactionLog {
                        let reason = if magic_check.verified {
                            "registry transaction log cataloged; native hive parser reads allocated hive state without dirty-log replay"
                        } else {
                            "registry transaction log did not match hvLE/regf header; cataloged as unsupported"
                        };
                        candidates.push(TriageCandidate {
                            relative_source_path: rel_posix,
                            parser_family: family,
                            size_bytes,
                            provenance: String::new(),
                            reason_selected: format!("{path_reason} ({})", magic_check.note),
                            status: TriageCandidateStatus::Unsupported,
                            unsupported_or_skipped_reason: Some(reason.to_string()),
                            companion_logs: Vec::new(),
                            duplicate_of: None,
                        });
                        continue;
                    }

                    // Browser cache files are cataloged as unsupported unless inside
                    // a standalone Chromium blockfile cache root handled directly.
                    if family == TriageParserFamily::BrowserCache {
                        candidates.push(TriageCandidate {
                            relative_source_path: rel_posix,
                            parser_family: family,
                            size_bytes,
                            provenance: String::new(),
                            reason_selected: format!("{path_reason} ({})", magic_check.note),
                            status: TriageCandidateStatus::Unsupported,
                            unsupported_or_skipped_reason: Some(
                                "browser cache entry cataloged; standalone cache directory import is required for binary cache decoding"
                                    .to_string(),
                            ),
                            companion_logs: Vec::new(),
                            duplicate_of: None,
                        });
                        continue;
                    }

                    if size_bytes == 0 {
                        candidates.push(TriageCandidate {
                            relative_source_path: rel_posix,
                            parser_family: family,
                            size_bytes: 0,
                            provenance: String::new(),
                            reason_selected: format!("{path_reason} (0-byte file)"),
                            status: TriageCandidateStatus::Skipped,
                            unsupported_or_skipped_reason: Some(
                                "empty 0-byte artifact file skipped".to_string(),
                            ),
                            companion_logs: Vec::new(),
                            duplicate_of: None,
                        });
                        continue;
                    }

                    // Scheduled task XML files live inside /Windows/System32/Tasks/ or
                    // /ScheduledTasks/ without a unique extension, so skip non-XML noise
                    // files unless they carry an XML header or explicit .xml/.job suffix.
                    if family == TriageParserFamily::ScheduledTask && !magic_check.verified {
                        let lower_name = file_name.to_ascii_lowercase();
                        if !lower_name.ends_with(".xml") && !lower_name.ends_with(".job") {
                            continue;
                        }
                    }

                    let reason_selected = if magic_check.verified {
                        format!(
                            "{path_reason}; bounded magic confirmed ({})",
                            magic_check.note
                        )
                    } else {
                        format!(
                            "{path_reason}; magic mismatch ({}) - retained for parser diagnostic accounting",
                            magic_check.note
                        )
                    };

                    candidates.push(TriageCandidate {
                        relative_source_path: rel_posix,
                        parser_family: family,
                        size_bytes,
                        provenance: String::new(),
                        reason_selected,
                        status: TriageCandidateStatus::Selected,
                        unsupported_or_skipped_reason: None,
                        companion_logs: Vec::new(),
                        duplicate_of: None,
                    });
                }
            }
        }
        if truncated {
            break;
        }
    }

    // Link sibling Registry .LOG1/.LOG2 files to their parent hives.
    attach_companion_registry_logs(&mut candidates);

    // Flag duplicate artifact targets (same parser family + normalized artifact suffix).
    let duplicate_candidate_count = mark_duplicate_candidates(&mut candidates);

    // Synthesize detection + confidence from positive structural and magic signals.
    let detection = finalize_detection(root, &signals, &verified_families, &candidates);

    // Populate consistent provenance strings on every candidate.
    for candidate in &mut candidates {
        candidate.provenance = format!(
            "{} (host: {}) -> {}",
            detection.layout.display_label(),
            detection.collected_host,
            candidate.relative_source_path
        );
    }

    let mut selected_count = 0_usize;
    let mut unsupported_count = 0_usize;
    let mut skipped_count = 0_usize;
    let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
    for c in &candidates {
        match c.status {
            TriageCandidateStatus::Selected => selected_count += 1,
            TriageCandidateStatus::Unsupported => unsupported_count += 1,
            TriageCandidateStatus::Skipped => skipped_count += 1,
        }
        *family_counts
            .entry(c.parser_family.as_str().to_string())
            .or_insert(0) += 1;
    }

    Ok(TriageCandidateManifest {
        root_path: canonical_root.to_string_lossy().into_owned(),
        detection,
        bounds,
        entries_visited,
        directories_visited,
        magic_probes_performed,
        magic_bytes_read_total,
        truncated,
        truncation_reason,
        duplicate_candidate_count,
        selected_count,
        unsupported_count,
        skipped_count,
        family_counts,
        candidates,
    })
}

fn to_posix_relative(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| c.as_os_str().to_str())
        .collect::<Vec<_>>()
        .join("/")
}

fn observe_directory_signals(rel_posix: &str, signals: &mut StructuralSignals) {
    let lower = rel_posix.to_ascii_lowercase();
    let segments: Vec<&str> = rel_posix.split('/').collect();
    let lower_segments: Vec<&str> = lower.split('/').collect();

    // Detect `<drive>/Windows` or `<host>/<drive>/Windows` (classic KAPE / Binalyze drive tree).
    for i in 0..lower_segments.len() {
        let seg = lower_segments[i];
        if seg.len() == 1
            && seg.as_bytes()[0].is_ascii_alphabetic()
            && i + 1 < lower_segments.len()
            && matches!(lower_segments[i + 1], "windows" | "users" | "programdata")
        {
            let prefix = segments[..=i].join("/");
            signals.drive_windows_roots.insert(prefix);
            if i == 1 && signals.host_prefix_before_drive.is_none() {
                let candidate_host = segments[0];
                if !matches!(
                    lower_segments[0],
                    "tout" | "targets" | "triage" | "evidence" | "artifacts" | "files"
                ) {
                    signals.host_prefix_before_drive = Some(candidate_host.to_string());
                }
            }
        }
    }

    // Detect a Linux root filesystem layout: an `etc` segment whose child is
    // a characteristic Linux configuration directory, optionally scoped under
    // a host prefix (`<host>/etc/systemd/...`). Generic OS layout only — no
    // collector-specific names.
    for i in 0..lower_segments.len() {
        if lower_segments[i] == "etc"
            && i + 1 < lower_segments.len()
            && matches!(
                lower_segments[i + 1],
                "systemd"
                    | "cron.d"
                    | "cron.hourly"
                    | "cron.daily"
                    | "cron.weekly"
                    | "cron.monthly"
                    | "ssh"
                    | "docker"
                    | "kubernetes"
                    | "containers"
                    | "profile.d"
                    | "sudoers.d"
                    | "rc.d"
            )
        {
            let prefix = segments[..i].join("/");
            signals.linux_rootfs_roots.insert(prefix);
            if i == 1 && signals.host_prefix_before_linux_root.is_none() {
                let candidate_host = segments[0];
                if !matches!(
                    lower_segments[0],
                    "tout" | "targets" | "triage" | "evidence" | "artifacts" | "files" | "export"
                ) {
                    signals.host_prefix_before_linux_root = Some(candidate_host.to_string());
                }
            }
        }
    }

    // Detect Binalyze AIR category directory structures.
    if let Some(last) = lower_segments.last().copied() {
        if matches!(
            last,
            "eventlogs"
                | "event_logs"
                | "registry"
                | "prefetch"
                | "scheduledtasks"
                | "scheduled_tasks"
                | "srum"
                | "browsers"
                | "jumplists"
                | "jump_lists"
                | "lnk"
        ) {
            signals.binalyze_category_dirs.insert(last.to_string());
        }
    }
}

fn observe_collector_metadata_file(
    full_path: &Path,
    rel_posix: &str,
    file_name: &str,
    size_bytes: u64,
    signals: &mut StructuralSignals,
) {
    let lower = file_name.to_ascii_lowercase();
    let is_kape_meta = lower == "_kape.cli"
        || lower.ends_with("_copylog.csv")
        || lower.ends_with("_consolelog.txt")
        || lower.ends_with("_skiplog.csv")
        || lower.ends_with("kapecopylog.csv");
    if is_kape_meta {
        signals.kape_metadata_files.push(rel_posix.to_string());
        if signals.kape_host_from_log.is_none()
            && size_bytes > 0
            && size_bytes <= MAX_COLLECTOR_JSON_PROBE_BYTES
        {
            if let Ok(text) = read_bounded_utf8_prefix(full_path, 4096) {
                if let Some(host) = extract_kape_host_hint(&text) {
                    signals.kape_host_from_log = Some(host);
                }
            }
        }
        return;
    }

    let is_binalyze_meta = matches!(
        lower.as_str(),
        "case.json" | "acquisition.json" | "endpoint.json" | "task.json" | "binalyze.json"
    ) || lower.starts_with("binalyze");
    if is_binalyze_meta && size_bytes > 0 && size_bytes <= MAX_COLLECTOR_JSON_PROBE_BYTES {
        if let Ok(text) = read_bounded_utf8_prefix(full_path, 16_384) {
            let lower_text = text.to_ascii_lowercase();
            let confirms_binalyze = lower_text.contains("binalyze")
                || lower_text.contains("air")
                || lower_text.contains("endpoint")
                || lower_text.contains("acquisition")
                || lower_text.contains("triage");
            if confirms_binalyze {
                signals.binalyze_metadata_files.push(rel_posix.to_string());
                if signals.binalyze_host_from_json.is_none() {
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                        for key in [
                            "hostname",
                            "hostName",
                            "endpointName",
                            "endpoint_name",
                            "computerName",
                            "computer_name",
                            "host",
                        ] {
                            if let Some(h) = val
                                .get(key)
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                signals.binalyze_host_from_json = Some(h.to_string());
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn read_bounded_utf8_prefix(path: &Path, limit: usize) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut buf = vec![0u8; limit];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn extract_kape_host_hint(text: &str) -> Option<String> {
    for line in text.lines().take(32) {
        let trimmed = line.trim();
        for prefix in ["ComputerName:", "Hostname:", "Host:"] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let host = rest.trim();
                if !host.is_empty() && host.len() <= 128 {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

enum PathClassification {
    Candidate {
        family: TriageParserFamily,
        path_reason: &'static str,
    },
    UnsupportedKnown {
        reason: &'static str,
    },
}

fn classify_triage_path(rel_posix: &str, file_name: &str) -> Option<PathClassification> {
    let lower_path = format!("/{}", rel_posix.to_ascii_lowercase());
    let lower_name = file_name.to_ascii_lowercase();

    if lower_path.contains("/windows/winsxs/") {
        return None;
    }

    // 1. EVTX
    if lower_name.ends_with(".evtx") {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::Evtx,
            path_reason: "path matches Windows Event Log (*.evtx)",
        });
    }

    // 2. Prefetch
    if lower_name.ends_with(".pf") {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::Prefetch,
            path_reason: "path matches Windows Prefetch (*.pf)",
        });
    }

    // 3. LNK & Jump Lists
    if lower_name.ends_with(".lnk") {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::Lnk,
            path_reason: "path matches Windows Shell Link (*.lnk)",
        });
    }
    if lower_name.ends_with(".automaticdestinations-ms")
        || lower_name.ends_with(".customdestinations-ms")
    {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::JumpList,
            path_reason: "path matches Windows Jump List",
        });
    }

    // 4. SRUM
    if lower_name == "srudb.dat" {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::Srum,
            path_reason: "path matches Windows SRUM database (SRUDB.dat)",
        });
    }

    // 5. Registry transaction logs (*.LOG1 / *.LOG2 for known hives)
    if lower_name.ends_with(".log1") || lower_name.ends_with(".log2") {
        let stem = lower_name
            .trim_end_matches(".log1")
            .trim_end_matches(".log2");
        if matches!(
            stem,
            "system"
                | "software"
                | "sam"
                | "security"
                | "ntuser.dat"
                | "usrclass.dat"
                | "amcache.hve"
        ) {
            return Some(PathClassification::Candidate {
                family: TriageParserFamily::RegistryTransactionLog,
                path_reason: "path matches Registry transaction log (*.LOG1/*.LOG2)",
            });
        }
    }

    // 6. Registry hives
    let in_reg_dir = lower_path.contains("/windows/system32/config/")
        || lower_path.contains("/winnt/system32/config/")
        || lower_path.contains("/registry/");
    let in_amcache_dir =
        lower_path.contains("/windows/appcompat/programs/") || lower_path.contains("/amcache/");
    match lower_name.as_str() {
        "system" | "software" | "sam" | "security" if in_reg_dir => {
            return Some(PathClassification::Candidate {
                family: TriageParserFamily::RegistryHive,
                path_reason: "path matches Windows system Registry hive",
            });
        }
        "amcache.hve" if in_amcache_dir || in_reg_dir => {
            return Some(PathClassification::Candidate {
                family: TriageParserFamily::RegistryHive,
                path_reason: "path matches Windows Amcache Registry hive",
            });
        }
        "ntuser.dat" | "usrclass.dat" => {
            return Some(PathClassification::Candidate {
                family: TriageParserFamily::RegistryHive,
                path_reason: "path matches Windows user Registry hive",
            });
        }
        _ => {}
    }

    // 7. Browser profile databases, JSON metadata, and SQLite sidecars
    let in_browser_context = lower_path.contains("/user data/")
        || lower_path.contains("/chrome/")
        || lower_path.contains("/edge/")
        || lower_path.contains("/brave")
        || lower_path.contains("/opera")
        || lower_path.contains("/firefox/")
        || lower_path.contains("/mozilla/")
        || lower_path.contains("/browsers/");
    let is_browser_db = matches!(
        file_name,
        "History"
            | "History.db"
            | "places.sqlite"
            | "downloads.sqlite"
            | "formhistory.sqlite"
            | "cookies.sqlite"
            | "logins.json"
            | "Login Data"
            | "Cookies"
            | "Bookmarks"
            | "Preferences"
            | "Shortcuts"
            | "Web Data"
    ) || [
        "History-",
        "History.db-",
        "places.sqlite-",
        "downloads.sqlite-",
        "formhistory.sqlite-",
        "cookies.sqlite-",
        "Login Data-",
        "Cookies-",
        "Shortcuts-",
        "Web Data-",
    ]
    .iter()
    .any(|prefix| file_name.starts_with(prefix));
    if is_browser_db && (in_browser_context || matches!(file_name, "places.sqlite" | "History.db"))
    {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::BrowserDatabase,
            path_reason: "path matches web browser profile database or metadata",
        });
    }

    // 8. Browser cache files
    if (lower_path.contains("/cache/cache_data/") || lower_path.contains("/cache/"))
        && in_browser_context
        && (lower_name == "index" || lower_name.starts_with("data_"))
    {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::BrowserCache,
            path_reason: "path matches Chromium browser cache blockfile",
        });
    }

    // 9. Scheduled tasks
    if lower_path.contains("/windows/system32/tasks/")
        || lower_path.contains("/scheduledtasks/")
        || lower_path.contains("/scheduled_tasks/")
    {
        return Some(PathClassification::Candidate {
            family: TriageParserFamily::ScheduledTask,
            path_reason: "path matches Windows Scheduled Task",
        });
    }

    // 9b. Linux / AWS collected artifacts, classified by the exact shared
    // Linux/AWS source classifier so collected folders and full folder
    // indexing can never disagree about what is a Linux/AWS source.
    if let Some(is_aws) =
        crate::linux_cloud_artifacts::classify_collected_source(&format!("/{rel_posix}"), file_name)
    {
        return Some(PathClassification::Candidate {
            family: if is_aws {
                TriageParserFamily::AwsCloud
            } else {
                TriageParserFamily::LinuxSystem
            },
            path_reason: if is_aws {
                "path matches AWS cloud artifact source"
            } else {
                "path matches Linux system artifact source"
            },
        });
    }

    // 10. Known collected triage artifacts that KDFT does not natively parse yet
    //     (recorded truthfully as unsupported rather than silently dropped).
    if matches!(
        lower_name.as_str(),
        "$mft" | "$logfile" | "$j" | "$usnjrnl" | "usnjrnl" | "hiberfil.sys" | "pagefile.sys"
    ) {
        return Some(PathClassification::UnsupportedKnown {
            reason: "raw NTFS system file / memory paging artifact is skipped in fast Collected Triage mode",
        });
    }
    if lower_name == "webcachev01.dat"
        || lower_name == "activitiescache.db"
        || lower_name == "current.mdb"
    {
        return Some(PathClassification::UnsupportedKnown {
            reason:
                "known Windows ESE/SQLite triage artifact has no native Collected Triage parser yet",
        });
    }
    if lower_name.ends_with(".etl") {
        return Some(PathClassification::UnsupportedKnown {
            reason: "ETW trace log (*.etl) is not natively parsed",
        });
    }
    if lower_name.ends_with(".dmp")
        || lower_name.ends_with(".pcap")
        || lower_name.ends_with(".pcapng")
    {
        return Some(PathClassification::UnsupportedKnown {
            reason: "memory dump / packet capture artifact is outside Collected Triage native parser scope",
        });
    }

    None
}

fn read_bounded_magic(path: &Path, probe_len: usize) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let mut buf = vec![0u8; probe_len];
    let n = file.read(&mut buf)?;
    buf.truncate(n);
    progress::progress_bytes_read(n as u64);
    Ok(buf)
}

struct MagicCheck {
    verified: bool,
    note: &'static str,
}

fn check_magic(family: TriageParserFamily, file_name: &str, header: &[u8]) -> MagicCheck {
    match family {
        TriageParserFamily::Evtx => {
            if header.len() >= 8 && &header[..8] == b"ElfFile\0" {
                MagicCheck {
                    verified: true,
                    note: "ElfFile EVTX magic",
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing ElfFile EVTX magic",
                }
            }
        }
        TriageParserFamily::RegistryHive => {
            if header.len() >= 4 && &header[..4] == b"regf" {
                MagicCheck {
                    verified: true,
                    note: "regf Registry hive magic",
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing regf Registry magic",
                }
            }
        }
        TriageParserFamily::RegistryTransactionLog => {
            if header.len() >= 4 && (&header[..4] == b"hvLE" || &header[..4] == b"regf") {
                MagicCheck {
                    verified: true,
                    note: "Registry transaction log header",
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "unrecognized Registry log header",
                }
            }
        }
        TriageParserFamily::Prefetch => {
            let scca = header.len() >= 8 && &header[4..8] == b"SCCA";
            let mam = header.len() >= 4 && &header[..4] == b"MAM\x04";
            if scca || mam {
                MagicCheck {
                    verified: true,
                    note: if mam {
                        "MAM compressed Prefetch magic"
                    } else {
                        "SCCA Prefetch magic"
                    },
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing SCCA/MAM Prefetch magic",
                }
            }
        }
        TriageParserFamily::Lnk => {
            let valid = header.len() >= 20
                && header[..4] == [0x4C, 0x00, 0x00, 0x00]
                && header[4..20]
                    == [
                        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x46,
                    ];
            if valid {
                MagicCheck {
                    verified: true,
                    note: "LNK ShellLinkHeader CLSID",
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing LNK ShellLinkHeader magic",
                }
            }
        }
        TriageParserFamily::JumpList => {
            let ole = header.len() >= 8
                && header[..8] == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
            let custom = file_name
                .to_ascii_lowercase()
                .ends_with(".customdestinations-ms")
                && header.len() >= 8;
            if ole || custom {
                MagicCheck {
                    verified: true,
                    note: if ole {
                        "OLE compound Jump List magic"
                    } else {
                        "CustomDestinations header"
                    },
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing Jump List header magic",
                }
            }
        }
        TriageParserFamily::Srum => {
            if header.len() >= 8 && header[4..8] == [0xEF, 0xCD, 0xAB, 0x89] {
                MagicCheck {
                    verified: true,
                    note: "ESE database magic",
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing ESE database magic",
                }
            }
        }
        TriageParserFamily::BrowserDatabase => {
            let sqlite = header.len() >= 16 && &header[..16] == b"SQLite format 3\0";
            let wal = header.len() >= 4
                && (header[..4] == [0x37, 0x7F, 0x06, 0x82]
                    || header[..4] == [0x37, 0x7F, 0x06, 0x83]);
            let json_like = matches!(file_name, "Bookmarks" | "Preferences" | "logins.json")
                && header
                    .iter()
                    .find(|b| !b.is_ascii_whitespace())
                    .is_some_and(|&b| b == b'{' || b == b'[');
            if sqlite || wal || json_like {
                MagicCheck {
                    verified: true,
                    note: if sqlite {
                        "SQLite 3 header"
                    } else if wal {
                        "SQLite WAL header"
                    } else {
                        "JSON browser metadata"
                    },
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "unverified browser file header",
                }
            }
        }
        TriageParserFamily::BrowserCache => {
            let index_magic = header.len() >= 4
                && (header[..4] == [0xC3, 0xCA, 0x03, 0xC1]
                    || header[..4] == [0xC3, 0xCA, 0x04, 0xC1]);
            MagicCheck {
                verified: index_magic,
                note: if index_magic {
                    "Chromium blockfile cache magic"
                } else {
                    "unverified cache blockfile header"
                },
            }
        }
        TriageParserFamily::ScheduledTask => {
            let utf8_xml = header.windows(5).any(|w| w.eq_ignore_ascii_case(b"<task"))
                || header.windows(5).any(|w| w.eq_ignore_ascii_case(b"<?xml"));
            let utf16_xml = header.starts_with(&[0xFF, 0xFE])
                && header.windows(10).any(|w| {
                    w == [b'<', 0, b'?', 0, b'x', 0, b'm', 0, b'l', 0]
                        || w == [b'<', 0, b'T', 0, b'a', 0, b's', 0, b'k', 0]
                });
            if utf8_xml || utf16_xml {
                MagicCheck {
                    verified: true,
                    note: "Scheduled Task XML header",
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "missing Scheduled Task XML header",
                }
            }
        }
        TriageParserFamily::LinuxSystem | TriageParserFamily::AwsCloud => {
            // Text/JSON sources (plus gzip rotations and systemd journals)
            // carry no single magic: verified when the bounded header has no
            // NUL bytes or matches a known container magic. Binary login
            // logs stay unverified candidates; the Linux parser records them
            // as explicit unsupported diagnostics.
            let gzip = header.len() >= 2 && header[0] == 0x1F && header[1] == 0x8B;
            let journal = header.len() >= 8 && &header[..8] == b"LPKSHHRH";
            let text_like = !header.contains(&0);
            if gzip || journal || text_like {
                MagicCheck {
                    verified: true,
                    note: if gzip {
                        "gzip-compressed text artifact"
                    } else if journal {
                        "systemd journal header"
                    } else {
                        "text artifact header"
                    },
                }
            } else {
                MagicCheck {
                    verified: false,
                    note: "binary Linux artifact header (parser records unsupported diagnostic)",
                }
            }
        }
        TriageParserFamily::Unsupported => MagicCheck {
            verified: false,
            note: "unsupported artifact family",
        },
    }
}

fn attach_companion_registry_logs(candidates: &mut [TriageCandidate]) {
    let mut logs_by_hive: HashMap<String, Vec<String>> = HashMap::new();
    for c in candidates.iter() {
        if c.parser_family == TriageParserFamily::RegistryTransactionLog {
            let lower = c.relative_source_path.to_ascii_lowercase();
            let base = lower
                .trim_end_matches(".log1")
                .trim_end_matches(".log2")
                .to_string();
            logs_by_hive
                .entry(base)
                .or_default()
                .push(c.relative_source_path.clone());
        }
    }
    for c in candidates.iter_mut() {
        if c.parser_family == TriageParserFamily::RegistryHive {
            let key = c.relative_source_path.to_ascii_lowercase();
            if let Some(logs) = logs_by_hive.get(&key) {
                c.companion_logs = logs.clone();
                c.companion_logs.sort();
            }
        }
    }
}

fn mark_duplicate_candidates(candidates: &mut [TriageCandidate]) -> usize {
    let mut seen: HashMap<(TriageParserFamily, String), String> = HashMap::new();
    let mut dup_count = 0_usize;
    for c in candidates.iter_mut() {
        if c.status != TriageCandidateStatus::Selected {
            continue;
        }
        let key_suffix = normalized_artifact_dedup_key(&c.relative_source_path);
        let key = (c.parser_family, key_suffix);
        if let Some(first) = seen.get(&key) {
            c.duplicate_of = Some(first.clone());
            dup_count += 1;
        } else {
            seen.insert(key, c.relative_source_path.clone());
        }
    }
    dup_count
}

fn normalized_artifact_dedup_key(rel_posix: &str) -> String {
    let lower = rel_posix.to_ascii_lowercase();
    for anchor in [
        "/windows/",
        "/users/",
        "/programdata/",
        "/eventlogs/",
        "/registry/",
        "/prefetch/",
        "/srum/",
        "/scheduledtasks/",
        "/browsers/",
    ] {
        if let Some(pos) = lower.find(anchor) {
            return lower[pos..].to_string();
        }
    }
    lower
}

fn finalize_detection(
    root: &Path,
    signals: &StructuralSignals,
    verified_families: &HashSet<TriageParserFamily>,
    candidates: &[TriageCandidate],
) -> TriageBundleDetection {
    let mut positive_signals = Vec::new();
    if !signals.kape_metadata_files.is_empty() {
        positive_signals.push(format!(
            "KAPE collector metadata ({} file(s), e.g. {})",
            signals.kape_metadata_files.len(),
            signals.kape_metadata_files[0]
        ));
    }
    if !signals.binalyze_metadata_files.is_empty() {
        positive_signals.push(format!(
            "Binalyze collector metadata ({} file(s), e.g. {})",
            signals.binalyze_metadata_files.len(),
            signals.binalyze_metadata_files[0]
        ));
    }
    if !signals.drive_windows_roots.is_empty() {
        let mut roots: Vec<_> = signals.drive_windows_roots.iter().cloned().collect();
        roots.sort();
        positive_signals.push(format!(
            "Windows drive target root(s): {}",
            roots.join(", ")
        ));
    }
    if !signals.binalyze_category_dirs.is_empty() {
        let mut dirs: Vec<_> = signals.binalyze_category_dirs.iter().cloned().collect();
        dirs.sort();
        positive_signals.push(format!("Triage category folders: {}", dirs.join(", ")));
    }
    if !signals.linux_rootfs_roots.is_empty() {
        let mut roots: Vec<_> = signals.linux_rootfs_roots.iter().cloned().collect();
        roots.sort();
        positive_signals.push(format!(
            "Linux root filesystem layout(s): {}",
            roots
                .iter()
                .map(|r| if r.is_empty() {
                    "/".to_string()
                } else {
                    format!("{r}/")
                })
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !verified_families.is_empty() {
        let mut fams: Vec<_> = verified_families.iter().map(|f| f.as_str()).collect();
        fams.sort_unstable();
        positive_signals.push(format!(
            "Verified artifact families ({}): {}",
            fams.len(),
            fams.join(", ")
        ));
    }

    let has_kape_meta = !signals.kape_metadata_files.is_empty();
    let has_binalyze_meta = !signals.binalyze_metadata_files.is_empty();
    let has_drive_tree = !signals.drive_windows_roots.is_empty();
    let has_linux_rootfs = !signals.linux_rootfs_roots.is_empty();
    let has_binalyze_dirs = signals.binalyze_category_dirs.len() >= 2;
    let verified_count = verified_families.len();
    let total_candidates = candidates
        .iter()
        .filter(|c| c.status == TriageCandidateStatus::Selected)
        .count();

    let (layout, confidence, rejection_reason) = if has_binalyze_meta
        && (verified_count >= 1 || has_binalyze_dirs || has_drive_tree || has_linux_rootfs)
    {
        (
            TriageBundleLayout::BinalyzeAirCase,
            if verified_count >= 1 {
                TriageDetectionConfidence::High
            } else {
                TriageDetectionConfidence::Medium
            },
            None,
        )
    } else if has_kape_meta && (has_drive_tree || verified_count >= 1) {
        let layout = if signals.host_prefix_before_drive.is_some() {
            TriageBundleLayout::KapeHostTargetTree
        } else {
            TriageBundleLayout::KapeTargetTree
        };
        (
            layout,
            if verified_count >= 1 {
                TriageDetectionConfidence::High
            } else {
                TriageDetectionConfidence::Medium
            },
            None,
        )
    } else if has_drive_tree && verified_count >= 1 {
        let layout = if signals.host_prefix_before_drive.is_some() {
            TriageBundleLayout::KapeHostTargetTree
        } else {
            TriageBundleLayout::KapeTargetTree
        };
        (
            layout,
            if verified_count >= 2 {
                TriageDetectionConfidence::High
            } else {
                TriageDetectionConfidence::Medium
            },
            None,
        )
    } else if has_binalyze_dirs && verified_count >= 1 {
        (
            TriageBundleLayout::BinalyzeAirCase,
            if verified_count >= 2 {
                TriageDetectionConfidence::High
            } else {
                TriageDetectionConfidence::Medium
            },
            None,
        )
    } else if has_linux_rootfs && verified_count >= 1 && total_candidates >= 2 {
        // A Linux rootfs layout with verified Linux/AWS artifacts is itself
        // positive collected-triage structure, even without collector
        // metadata files. A lone stray Linux file cannot confirm a bundle.
        (
            TriageBundleLayout::LinuxCollectedRoot,
            if verified_count >= 2 || total_candidates >= 4 {
                TriageDetectionConfidence::High
            } else {
                TriageDetectionConfidence::Medium
            },
            None,
        )
    } else if has_kape_meta || has_binalyze_meta || has_drive_tree || has_binalyze_dirs {
        // Structural-only empty bundle: recognized structure, zero verified artifacts.
        let layout = if has_binalyze_meta || has_binalyze_dirs {
            TriageBundleLayout::BinalyzeAirCase
        } else if signals.host_prefix_before_drive.is_some() {
            TriageBundleLayout::KapeHostTargetTree
        } else {
            TriageBundleLayout::KapeTargetTree
        };
        (layout, TriageDetectionConfidence::Medium, None)
    } else if total_candidates > 0 && verified_count == 1 {
        (
            TriageBundleLayout::Unrecognized,
            TriageDetectionConfidence::Low,
            Some(
                "folder lacks KAPE/Binalyze bundle structure and positive multi-family triage signals; attach as a standard folder instead"
                    .to_string(),
            ),
        )
    } else {
        (
            TriageBundleLayout::Unrecognized,
            TriageDetectionConfidence::None,
            Some(
                "folder has no positive KAPE or Binalyze triage bundle structure or verified triage artifacts"
                    .to_string(),
            ),
        )
    };

    let (collected_host, collected_host_source) =
        if let Some(host) = &signals.binalyze_host_from_json {
            (host.clone(), "binalyze_metadata".to_string())
        } else if let Some(host) = &signals.kape_host_from_log {
            (host.clone(), "kape_log_metadata".to_string())
        } else if let Some(host) = &signals.host_prefix_before_drive {
            (host.clone(), "path_segment".to_string())
        } else if let Some(host) = &signals.host_prefix_before_linux_root {
            (host.clone(), "path_segment".to_string())
        } else {
            let fallback = root
                .file_name()
                .and_then(|v| v.to_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("unknown-host")
                .to_string();
            (fallback, "bundle_root_name".to_string())
        };

    TriageBundleDetection {
        layout,
        confidence,
        collected_host,
        collected_host_source,
        positive_signals,
        rejection_reason,
    }
}

/// Persists the bounded candidate manifest (and ONLY selected candidates plus
/// explicit unsupported/skipped diagnostics) inside the active processing
/// transaction, skipping full recursive folder inventory, carving, and raw-sector work.
pub(crate) fn process_collected_triage_in_tx(
    tx: &Connection,
    case_id: i64,
    evidence: &EvidenceForProcessing,
    job_id: i64,
    max_entries: usize,
) -> Result<(usize, bool, TriageCandidateManifest)> {
    let root = PathBuf::from(&evidence.source_path);
    let bounds = TriageDiscoveryBounds {
        max_candidates: if max_entries == 0 {
            DEFAULT_TRIAGE_MAX_CANDIDATES
        } else {
            max_entries.min(DEFAULT_TRIAGE_MAX_CANDIDATES)
        },
        ..Default::default()
    };
    let manifest = inspect_collected_triage_bundle(&root, bounds)?;
    if !manifest.detection.is_confirmed() {
        let reason = manifest
            .detection
            .rejection_reason
            .as_deref()
            .unwrap_or("no positive KAPE or Binalyze triage evidence detected");
        bail!(
            "Collected Triage refused '{}': {reason} (layout={}, confidence={})",
            root.display(),
            manifest.detection.layout.as_str(),
            manifest.detection.confidence.as_str()
        );
    }

    let mut indexed = 0_usize;
    let mut partial = manifest.truncated;
    let total_candidates = manifest.candidates.len() as u64;
    progress::progress_set_unit("triage candidates");
    progress::progress_set_total(Some(total_candidates.max(1)));

    // 1. Record the manifest summary entry for examiner visibility and auditability.
    let manifest_meta = serde_json::json!({
        "artifact_kind": "collected_triage_manifest",
        "triage_bundle_layout": manifest.detection.layout.as_str(),
        "triage_bundle_layout_label": manifest.detection.layout.display_label(),
        "triage_bundle_confidence": manifest.detection.confidence.as_str(),
        "collected_host": manifest.detection.collected_host,
        "collected_host_source": manifest.detection.collected_host_source,
        "positive_signals": manifest.detection.positive_signals,
        "entries_visited": manifest.entries_visited,
        "directories_visited": manifest.directories_visited,
        "magic_probes_performed": manifest.magic_probes_performed,
        "magic_bytes_read_total": manifest.magic_bytes_read_total,
        "selected_candidates": manifest.selected_count,
        "unsupported_candidates": manifest.unsupported_count,
        "skipped_candidates": manifest.skipped_count,
        "duplicate_candidates": manifest.duplicate_candidate_count,
        "family_counts": manifest.family_counts,
        "truncated": manifest.truncated,
        "truncation_reason": manifest.truncation_reason,
        "collected_triage_generation_job_id": job_id,
        "read_only": true,
    });
    insert_image_record(
        tx,
        case_id,
        evidence.id,
        "/Collected Triage/Manifest.record",
        "Collected Triage Manifest",
        None,
        &manifest_meta,
        job_id,
    )?;
    indexed += 1;

    if manifest.selected_count == 0 {
        progress::progress_truncated(format!(
            "Collected triage bundle ({}, host: {}) contained 0 supported artifact candidates",
            manifest.detection.layout.display_label(),
            manifest.detection.collected_host
        ));
        partial = true;
    }

    // 2. Stage each selected candidate and explicitly record unsupported/skipped ones.
    let mut unsupported_index = 0_usize;
    for candidate in &manifest.candidates {
        progress::check_cancellation()?;
        if indexed >= max_entries {
            partial = true;
            break;
        }
        progress::progress_candidate_class(candidate.parser_family.as_str());
        progress::progress_current(candidate.relative_source_path.clone());

        match candidate.status {
            TriageCandidateStatus::Selected => {
                let logical_path =
                    logical_path_from_relative(Path::new(&candidate.relative_source_path));
                let name = Path::new(&candidate.relative_source_path)
                    .file_name()
                    .and_then(|v| v.to_str())
                    .unwrap_or(&candidate.relative_source_path)
                    .to_string();
                let mut metadata = serde_json::json!({
                    "artifact_kind": "collected_triage_candidate",
                    "local_relative_path": candidate.relative_source_path,
                    "source_path_exact": logical_path,
                    "collected_host": manifest.detection.collected_host,
                    "collected_host_source": manifest.detection.collected_host_source,
                    "triage_bundle_layout": manifest.detection.layout.as_str(),
                    "triage_bundle_confidence": manifest.detection.confidence.as_str(),
                    "triage_parser_family": candidate.parser_family.as_str(),
                    "triage_selection_reason": candidate.reason_selected,
                    "triage_provenance": candidate.provenance,
                    "triage_companion_transaction_logs": candidate.companion_logs,
                    "triage_duplicate_of": candidate.duplicate_of,
                    "collected_triage_generation_job_id": job_id,
                    "read_only": true,
                });
                add_entry_category(&mut metadata, &logical_path, &name, "file");
                let size_i64 = i64::try_from(candidate.size_bytes).unwrap_or(i64::MAX);
                upsert_filesystem_entry(
                    tx,
                    case_id,
                    evidence.id,
                    &logical_path,
                    &name,
                    "file",
                    Some(size_i64),
                    &metadata.to_string(),
                    job_id,
                )?;
                indexed += 1;
                progress::progress_terminal_outcome(progress::ProgressTerminalOutcome::Completed);
                progress::progress_advance(candidate.relative_source_path.clone());
            }
            TriageCandidateStatus::Unsupported | TriageCandidateStatus::Skipped => {
                unsupported_index += 1;
                let record_path = format!(
                    "/Collected Triage/Unsupported/{:06}-{}.record",
                    unsupported_index,
                    candidate.parser_family.as_str()
                );
                let reason = candidate
                    .unsupported_or_skipped_reason
                    .clone()
                    .unwrap_or_else(|| "unsupported or skipped candidate".to_string());
                let meta = serde_json::json!({
                    "artifact_kind": "triage_unsupported_candidate",
                    "triage_status": candidate.status.as_str(),
                    "triage_parser_family": candidate.parser_family.as_str(),
                    "local_relative_path": candidate.relative_source_path,
                    "source_path_exact": format!("/{}", candidate.relative_source_path),
                    "collected_host": manifest.detection.collected_host,
                    "collected_host_source": manifest.detection.collected_host_source,
                    "triage_bundle_layout": manifest.detection.layout.as_str(),
                    "triage_bundle_confidence": manifest.detection.confidence.as_str(),
                    "triage_selection_reason": candidate.reason_selected,
                    "unsupported_or_skipped_reason": reason,
                    "triage_provenance": candidate.provenance,
                    "size_bytes": candidate.size_bytes,
                    "collected_triage_generation_job_id": job_id,
                    "read_only": true,
                });
                insert_image_record(
                    tx,
                    case_id,
                    evidence.id,
                    &record_path,
                    &format!(
                        "Unsupported Triage Candidate ({})",
                        candidate.relative_source_path
                    ),
                    Some(i64::try_from(candidate.size_bytes).unwrap_or(i64::MAX)),
                    &meta,
                    job_id,
                )?;
                indexed += 1;
                progress::progress_terminal_outcome(progress::ProgressTerminalOutcome::Unsupported);
                progress::progress_advance(candidate.relative_source_path.clone());
            }
        }
    }

    retire_stale_collected_triage_rows(tx, case_id, evidence.id, job_id)?;

    Ok((indexed, partial, manifest))
}

fn retire_stale_collected_triage_rows(
    tx: &Connection,
    case_id: i64,
    evidence_id: i64,
    job_id: i64,
) -> Result<()> {
    const SOURCE_ENTRY_EXPR: &str = "COALESCE(
        json_extract(derived.metadata_json, '$.collected_triage_source_entry_id'),
        json_extract(derived.metadata_json, '$.source_entry_id'),
        json_extract(derived.metadata_json, '$.derived_from_entry_id'),
        json_extract(derived.metadata_json, '$.windows_artifact_source_entry_id'),
        json_extract(derived.metadata_json, '$.windows_registry_source_entry_id'),
        json_extract(derived.metadata_json, '$.linux_cloud_source_entry_id'),
        json_extract(derived.metadata_json, '$.evtx_source_entry_id'),
        json_extract(derived.metadata_json, '$.registry_source_entry_id'),
        json_extract(derived.metadata_json, '$.browser_source_entry_id')
    )";
    const REFERENCED_BY_BOOKMARKED_DERIVED: &str = "EXISTS (
        SELECT 1
          FROM filesystem_entries derived
          JOIN bookmark_items ON bookmark_items.entry_id = derived.id
         WHERE derived.case_id = filesystem_entries.case_id
           AND derived.evidence_id = filesystem_entries.evidence_id
           AND json_valid(derived.metadata_json) = 1
           AND filesystem_entries.id = COALESCE(
                json_extract(derived.metadata_json, '$.collected_triage_source_entry_id'),
                json_extract(derived.metadata_json, '$.source_entry_id'),
                json_extract(derived.metadata_json, '$.derived_from_entry_id'),
                json_extract(derived.metadata_json, '$.windows_artifact_source_entry_id'),
                json_extract(derived.metadata_json, '$.windows_registry_source_entry_id'),
                json_extract(derived.metadata_json, '$.linux_cloud_source_entry_id'),
                json_extract(derived.metadata_json, '$.evtx_source_entry_id'),
                json_extract(derived.metadata_json, '$.registry_source_entry_id'),
                json_extract(derived.metadata_json, '$.browser_source_entry_id')
           )
    )";
    let stale_source = format!(
        "EXISTS (
            SELECT 1 FROM filesystem_entries source
             WHERE source.case_id = derived.case_id
               AND source.evidence_id = derived.evidence_id
               AND source.id = {SOURCE_ENTRY_EXPR}
               AND json_valid(source.metadata_json) = 1
               AND json_extract(source.metadata_json, '$.artifact_kind') = 'collected_triage_candidate'
               AND COALESCE(json_extract(source.metadata_json, '$.collected_triage_generation_job_id'), source.discovered_by_job_id, -1) <> :job_id
        )"
    );

    tx.execute(
        &format!(
            "UPDATE filesystem_entries AS derived
                SET metadata_json = json_set(
                    metadata_json,
                    '$.collected_triage_generation_stale', 1,
                    '$.collected_triage_generation_stale_reason',
                    'source candidate no longer belongs to the current collected-triage generation; retained because an examiner bookmark references this row')
              WHERE derived.case_id = :case_id AND derived.evidence_id = :evidence_id
                AND json_valid(derived.metadata_json) = 1
                AND {stale_source}
                AND EXISTS (SELECT 1 FROM bookmark_items WHERE bookmark_items.entry_id = derived.id)"
        ),
        named_params! {":case_id": case_id, ":evidence_id": evidence_id, ":job_id": job_id},
    )?;
    tx.execute(
        &format!(
            "DELETE FROM filesystem_entries AS derived
              WHERE derived.case_id = :case_id AND derived.evidence_id = :evidence_id
                AND json_valid(derived.metadata_json) = 1
                AND {stale_source}
                AND NOT EXISTS (SELECT 1 FROM bookmark_items WHERE bookmark_items.entry_id = derived.id)"
        ),
        named_params! {":case_id": case_id, ":evidence_id": evidence_id, ":job_id": job_id},
    )?;

    tx.execute(
        &format!(
            "UPDATE filesystem_entries
            SET metadata_json = json_set(
                metadata_json,
                '$.collected_triage_generation_stale', 1,
                '$.collected_triage_generation_stale_reason',
                'row no longer belongs to the current collected-triage generation; retained because an examiner bookmark references this row')
          WHERE case_id = ?1 AND evidence_id = ?2
            AND json_valid(metadata_json) = 1
            AND json_extract(metadata_json, '$.artifact_kind') IN (
                'collected_triage_manifest', 'collected_triage_candidate', 'triage_unsupported_candidate')
            AND COALESCE(json_extract(metadata_json, '$.collected_triage_generation_job_id'), discovered_by_job_id, -1) <> ?3
            AND (
                EXISTS (SELECT 1 FROM bookmark_items WHERE bookmark_items.entry_id = filesystem_entries.id)
                OR {REFERENCED_BY_BOOKMARKED_DERIVED}
            )"
        ),
        params![case_id, evidence_id, job_id],
    )?;
    tx.execute(
        &format!(
            "DELETE FROM filesystem_entries
          WHERE case_id = ?1 AND evidence_id = ?2
            AND json_valid(metadata_json) = 1
            AND json_extract(metadata_json, '$.artifact_kind') IN (
                'collected_triage_manifest', 'collected_triage_candidate', 'triage_unsupported_candidate')
            AND COALESCE(json_extract(metadata_json, '$.collected_triage_generation_job_id'), discovered_by_job_id, -1) <> ?3
            AND NOT EXISTS (SELECT 1 FROM bookmark_items WHERE bookmark_items.entry_id = filesystem_entries.id)
            AND NOT {REFERENCED_BY_BOOKMARKED_DERIVED}"
        ),
        params![case_id, evidence_id, job_id],
    )?;
    Ok(())
}

/// Stamps collected-host and triage-bundle provenance only onto parser output
/// rows whose persisted source-entry id resolves to a collected-triage
/// candidate. A folder may previously have been processed in full-analysis
/// mode, so evidence-id alone is not sufficient proof of triage provenance.
pub fn stamp_collected_triage_provenance(
    case_path: &Path,
    evidence_id: i64,
    manifest: &TriageCandidateManifest,
) -> Result<usize> {
    let mut conn = super::open_existing_case(case_path)?;
    let case_id = super::active_case_id(&conn)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let mut select = tx.prepare(
        "SELECT derived.id, derived.metadata_json, source.id
           FROM filesystem_entries derived
           JOIN filesystem_entries source
             ON source.case_id = derived.case_id
            AND source.evidence_id = derived.evidence_id
            AND source.id = COALESCE(
                json_extract(derived.metadata_json, '$.collected_triage_source_entry_id'),
                json_extract(derived.metadata_json, '$.source_entry_id'),
                json_extract(derived.metadata_json, '$.derived_from_entry_id'),
                json_extract(derived.metadata_json, '$.windows_artifact_source_entry_id'),
                json_extract(derived.metadata_json, '$.windows_registry_source_entry_id'),
                json_extract(derived.metadata_json, '$.linux_cloud_source_entry_id'),
                json_extract(derived.metadata_json, '$.evtx_source_entry_id'),
                json_extract(derived.metadata_json, '$.registry_source_entry_id'),
                json_extract(derived.metadata_json, '$.browser_source_entry_id')
            )
          WHERE derived.case_id = ?1 AND derived.evidence_id = ?2
            AND json_valid(derived.metadata_json) = 1
            AND json_valid(source.metadata_json) = 1
            AND json_extract(source.metadata_json, '$.artifact_kind') = 'collected_triage_candidate'
            AND json_extract(derived.metadata_json, '$.collected_host') IS NULL",
    )?;
    let rows: Vec<(i64, String, i64)> = select
        .query_map(params![case_id, evidence_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(select);

    let mut update =
        tx.prepare("UPDATE filesystem_entries SET metadata_json = ?1 WHERE id = ?2")?;
    let mut stamped = 0_usize;
    for (id, raw_json, source_entry_id) in rows {
        let Ok(mut value) = serde_json::from_str::<serde_json::Value>(&raw_json) else {
            continue;
        };
        let Some(obj) = value.as_object_mut() else {
            continue;
        };
        obj.insert(
            "collected_host".to_string(),
            serde_json::Value::String(manifest.detection.collected_host.clone()),
        );
        obj.insert(
            "collected_host_source".to_string(),
            serde_json::Value::String(manifest.detection.collected_host_source.clone()),
        );
        obj.insert(
            "triage_bundle_layout".to_string(),
            serde_json::Value::String(manifest.detection.layout.as_str().to_string()),
        );
        obj.insert(
            "triage_bundle_confidence".to_string(),
            serde_json::Value::String(manifest.detection.confidence.as_str().to_string()),
        );
        obj.insert(
            "collected_triage_derived".to_string(),
            serde_json::Value::Bool(true),
        );
        obj.insert(
            "collected_triage_source_entry_id".to_string(),
            serde_json::Value::Number(source_entry_id.into()),
        );
        // Ensure a normalized local_relative_path is preserved from source_path_exact / source_artifact_path when absent.
        if !obj.contains_key("local_relative_path") {
            let derived_rel = obj
                .get("source_path_exact")
                .or_else(|| obj.get("source_artifact_path_exact"))
                .or_else(|| obj.get("source_artifact_path"))
                .or_else(|| obj.get("registry_hive_path"))
                .or_else(|| obj.get("evtx_source_log"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim_start_matches('/').to_string())
                .filter(|s| !s.is_empty());
            if let Some(rel) = derived_rel {
                obj.insert(
                    "local_relative_path".to_string(),
                    serde_json::Value::String(rel),
                );
            }
        }
        update.execute(params![value.to_string(), id])?;
        stamped += 1;
    }
    drop(update);
    tx.commit()?;
    Ok(stamped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        add_evidence, create_case, list_filesystem_entries,
        process_collected_triage_evidence_with_job_context, AddEvidenceOptions, CreateCaseOptions,
        EvidenceKind, ProcessEvidenceOptions,
    };
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kdft-triage-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_rel(root: &Path, rel: &str, bytes: &[u8]) {
        let target = root.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&target, bytes).expect("write fixture file");
    }

    fn valid_evtx_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 4096];
        bytes[0..8].copy_from_slice(b"ElfFile\0");
        bytes[32..36].copy_from_slice(&128_u32.to_le_bytes());
        bytes[36..38].copy_from_slice(&1_u16.to_le_bytes());
        bytes[38..40].copy_from_slice(&3_u16.to_le_bytes());
        bytes[40..42].copy_from_slice(&4096_u16.to_le_bytes());
        bytes
    }

    fn valid_regf_header_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 4096];
        bytes[0..4].copy_from_slice(b"regf");
        bytes
    }

    fn valid_prefetch_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 304];
        bytes[0..4].copy_from_slice(&26_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(b"SCCA");
        bytes[12..16].copy_from_slice(&304_u32.to_le_bytes());
        for (idx, unit) in "CMD.EXE".encode_utf16().enumerate() {
            let off = 16 + idx * 2;
            bytes[off..off + 2].copy_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn valid_lnk_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 128];
        bytes[0..4].copy_from_slice(&0x4C_u32.to_le_bytes());
        bytes[4..20].copy_from_slice(&[
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x46,
        ]);
        bytes
    }

    fn valid_srum_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 512];
        bytes[4..8].copy_from_slice(&[0xEF, 0xCD, 0xAB, 0x89]);
        bytes
    }

    fn valid_sqlite_bytes() -> Vec<u8> {
        let mut bytes = vec![0_u8; 100];
        bytes[0..16].copy_from_slice(b"SQLite format 3\0");
        bytes
    }

    fn valid_scheduled_task_xml() -> &'static [u8] {
        br#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Actions Context="Author"><Exec><Command>C:\Windows\System32\cmd.exe</Command></Exec></Actions>
</Task>"#
    }

    #[test]
    fn detects_kape_host_target_tree_pairs_registry_logs_and_extracts_host() -> Result<()> {
        let dir = temp_dir("kape-host");
        write_rel(
            &dir,
            "2026-01-10T120000_ConsoleLog.txt",
            b"KAPE version 1.3.0.2\r\nComputer name: WKSTN-ALPHA-01\r\n",
        );
        write_rel(
            &dir,
            "2026-01-10T120000_CopyLog.csv",
            b"SourceFile,DestinationFile\r\n",
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Windows/System32/winevt/Logs/Security.evtx",
            &valid_evtx_bytes(),
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Windows/System32/config/SYSTEM",
            &valid_regf_header_bytes(),
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Windows/System32/config/SYSTEM.LOG1",
            b"hvLE00000000",
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Windows/Prefetch/CMD.EXE-12345678.pf",
            &valid_prefetch_bytes(),
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Users/Alice/AppData/Roaming/Microsoft/Windows/Recent/notes.lnk",
            &valid_lnk_bytes(),
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Windows/System32/Tasks/NightlySync",
            valid_scheduled_task_xml(),
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/History",
            &valid_sqlite_bytes(),
        );
        write_rel(
            &dir,
            "WKSTN-ALPHA-01/C/Windows/System32/sru/SRUDB.dat",
            &valid_srum_bytes(),
        );

        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed());
        assert_eq!(
            manifest.detection.layout,
            TriageBundleLayout::KapeHostTargetTree
        );
        assert_eq!(
            manifest.detection.confidence,
            TriageDetectionConfidence::High
        );
        assert_eq!(manifest.detection.collected_host, "WKSTN-ALPHA-01");
        assert_eq!(manifest.selected_count, 7);
        assert_eq!(manifest.unsupported_count, 1); // SYSTEM.LOG1 recorded truthfully as unsupported replay

        let system_hive = manifest
            .candidates
            .iter()
            .find(|c| c.relative_source_path.ends_with("/config/SYSTEM"))
            .expect("SYSTEM hive candidate");
        assert_eq!(system_hive.parser_family, TriageParserFamily::RegistryHive);
        assert_eq!(
            system_hive.companion_logs,
            vec!["WKSTN-ALPHA-01/C/Windows/System32/config/SYSTEM.LOG1".to_string()]
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn detects_binalyze_air_case_layout_and_hostname_from_json() -> Result<()> {
        let dir = temp_dir("binalyze-air");
        write_rel(
            &dir,
            "Endpoint.json",
            br#"{"caseName":"IR-2026-09","hostname":"SRV-BINALYZE-07","os":"Windows"}"#,
        );
        write_rel(&dir, "Triage/EventLogs/Security.evtx", &valid_evtx_bytes());
        write_rel(&dir, "Triage/Registry/SYSTEM", &valid_regf_header_bytes());
        write_rel(
            &dir,
            "Triage/Prefetch/CMD.EXE-12345678.pf",
            &valid_prefetch_bytes(),
        );
        write_rel(
            &dir,
            "Triage/ScheduledTasks/Updater",
            valid_scheduled_task_xml(),
        );
        write_rel(
            &dir,
            "Triage/Browsers/Chrome/Default/History",
            &valid_sqlite_bytes(),
        );
        write_rel(&dir, "Triage/SRUM/SRUDB.dat", &valid_srum_bytes());

        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed());
        assert_eq!(
            manifest.detection.layout,
            TriageBundleLayout::BinalyzeAirCase
        );
        assert_eq!(
            manifest.detection.confidence,
            TriageDetectionConfidence::High
        );
        assert_eq!(manifest.detection.collected_host, "SRV-BINALYZE-07");
        assert_eq!(
            manifest.detection.collected_host_source,
            "binalyze_metadata"
        );
        assert_eq!(manifest.selected_count, 6);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn refuses_arbitrary_folder_even_when_named_kape_or_binalyze() -> Result<()> {
        let parent = temp_dir("arbitrary-parent");
        let decoy_kape = parent.join("KAPE");
        let decoy_binalyze = parent.join("Binalyze");
        write_rel(&decoy_kape, "notes.txt", b"just ordinary notes");
        write_rel(&decoy_kape, "docs/report.pdf", b"%PDF-1.7");
        write_rel(&decoy_binalyze, "readme.md", b"# nothing here");

        let kape_manifest =
            inspect_collected_triage_bundle(&decoy_kape, TriageDiscoveryBounds::default())?;
        assert!(!kape_manifest.detection.is_confirmed());
        assert_eq!(
            kape_manifest.detection.layout,
            TriageBundleLayout::Unrecognized
        );
        assert_eq!(
            kape_manifest.detection.confidence,
            TriageDetectionConfidence::None
        );
        assert!(kape_manifest.detection.rejection_reason.is_some());

        let bin_manifest =
            inspect_collected_triage_bundle(&decoy_binalyze, TriageDiscoveryBounds::default())?;
        assert!(!bin_manifest.detection.is_confirmed());
        assert_eq!(
            bin_manifest.detection.layout,
            TriageBundleLayout::Unrecognized
        );

        // Processing path must also refuse an unrecognized folder explicitly.
        let case_path = parent.join("refusal.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Refusal Test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let ev_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: decoy_kape.clone(),
                kind: EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let err = process_collected_triage_evidence_with_job_context(
            &case_path,
            ProcessEvidenceOptions {
                evidence_id: ev_id,
                max_entries: 0,
            },
            None,
        )
        .expect_err("arbitrary folder named KAPE must be refused");
        assert!(err.to_string().contains("Collected Triage refused"));

        let _ = fs::remove_dir_all(&parent);
        Ok(())
    }

    #[test]
    fn never_reads_unrelated_neighbor_files_outside_selected_root() -> Result<()> {
        let parent = temp_dir("neighbor-isolation");
        let bundle = parent.join("selected_bundle");
        let neighbor = parent.join("unrelated_neighbor");

        // Place valid-looking EVTX and secret file in the sibling folder outside the selected root.
        write_rel(
            &neighbor,
            "Windows/System32/winevt/Logs/SecretNeighbor.evtx",
            &valid_evtx_bytes(),
        );
        write_rel(&neighbor, "outside-secret.txt", b"DO_NOT_READ_NEIGHBOR");

        // Place a real KAPE bundle inside `selected_bundle`.
        write_rel(&bundle, "2026-01-10_CopyLog.csv", b"Source,Dest\r\n");
        write_rel(
            &bundle,
            "C/Windows/System32/winevt/Logs/Security.evtx",
            &valid_evtx_bytes(),
        );

        let manifest = inspect_collected_triage_bundle(&bundle, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed());
        assert_eq!(manifest.selected_count, 1);
        for c in &manifest.candidates {
            assert!(
                !c.relative_source_path.contains("SecretNeighbor")
                    && !c.relative_source_path.contains("outside-secret")
                    && !c.relative_source_path.contains("unrelated_neighbor"),
                "neighbor file leaked into manifest: {}",
                c.relative_source_path
            );
        }

        let _ = fs::remove_dir_all(&parent);
        Ok(())
    }

    #[test]
    fn records_unsupported_candidates_and_duplicate_targets_truthfully() -> Result<()> {
        let dir = temp_dir("unsupported-and-dups");
        write_rel(&dir, "2026-01-10_CopyLog.csv", b"Source,Dest\r\n");
        write_rel(
            &dir,
            "C/Windows/System32/winevt/Logs/Security.evtx",
            &valid_evtx_bytes(),
        );
        // Duplicate logical target in a second collection subtree
        write_rel(
            &dir,
            "Copy2/C/Windows/System32/winevt/Logs/Security.evtx",
            &valid_evtx_bytes(),
        );
        // Unsupported known triage artifacts
        write_rel(&dir, "C/$MFT", b"FILE0000");
        write_rel(
            &dir,
            "C/Users/Alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
            b"\0\0\0\0\xEF\xCD\xAB\x89",
        );
        write_rel(&dir, "C/Windows/Logs/trace.etl", b"ETW!");

        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed());
        assert_eq!(manifest.selected_count, 2);
        assert_eq!(manifest.duplicate_candidate_count, 1);
        assert_eq!(manifest.unsupported_count, 3);

        let dup = manifest
            .candidates
            .iter()
            .find(|c| c.duplicate_of.is_some())
            .expect("duplicate candidate should be flagged");
        assert!(dup
            .duplicate_of
            .as_deref()
            .unwrap()
            .ends_with("Security.evtx"));

        let case_path = dir.join("unsupported.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Unsupported Disclosure".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let ev_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: dir.clone(),
                kind: EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let (res, _) = process_collected_triage_evidence_with_job_context(
            &case_path,
            ProcessEvidenceOptions {
                evidence_id: ev_id,
                max_entries: 0,
            },
            None,
        )?;
        assert_eq!(res.status, "completed");

        let entries = list_filesystem_entries(&case_path, Some(ev_id))?;
        let unsupported_entries: Vec<_> = entries
            .iter()
            .filter(|e| {
                e.metadata_json["artifact_kind"].as_str() == Some("triage_unsupported_candidate")
            })
            .collect();
        assert_eq!(unsupported_entries.len(), 3);
        assert!(unsupported_entries
            .iter()
            .all(|e| e.metadata_json["unsupported_or_skipped_reason"]
                .as_str()
                .is_some_and(|s| !s.is_empty())));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn empty_recognized_bundle_is_disclosed_without_crashing() -> Result<()> {
        let dir = temp_dir("empty-kape");
        write_rel(&dir, "2026-01-10_CopyLog.csv", b"Source,Dest\r\n");
        fs::create_dir_all(dir.join("C/Windows/System32"))?;

        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed());
        assert_eq!(manifest.selected_count, 0);

        let case_path = dir.join("empty.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Empty Bundle".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let ev_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: dir.clone(),
                kind: EvidenceKind::CollectedTriage,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let (res, _) = process_collected_triage_evidence_with_job_context(
            &case_path,
            ProcessEvidenceOptions {
                evidence_id: ev_id,
                max_entries: 0,
            },
            None,
        )?;
        assert_eq!(res.status, "completed_with_diagnostics");
        assert!(res.partial_artifact_coverage);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn bounded_discovery_avoids_full_content_reads_and_respects_caps() -> Result<()> {
        let dir = temp_dir("bounded-discovery");
        write_rel(&dir, "2026-01-10_CopyLog.csv", b"Source,Dest\r\n");
        write_rel(
            &dir,
            "C/Windows/System32/winevt/Logs/Security.evtx",
            &valid_evtx_bytes(),
        );
        write_rel(
            &dir,
            "C/Windows/Prefetch/CMD.EXE-12345678.pf",
            &valid_prefetch_bytes(),
        );
        write_rel(
            &dir,
            "C/Windows/System32/Tasks/Updater",
            valid_scheduled_task_xml(),
        );

        // Write 600 unrelated 8 KiB noise files (4.8 MiB total) to prove discovery
        // NEVER reads noise file contents and only performs 64-byte magic probes on candidates.
        let noise_payload = vec![b'Z'; 8 * 1024];
        for i in 0..600 {
            write_rel(
                &dir,
                &format!("C/Program Files/NoiseApp/blob_{i:04}.bin"),
                &noise_payload,
            );
        }

        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed());
        assert_eq!(manifest.selected_count, 3);
        assert_eq!(
            manifest.magic_probes_performed, 3,
            "only candidate files should be magic-probed, never the 600 noise files"
        );
        assert!(
            manifest.magic_bytes_read_total <= manifest.magic_probes_performed as u64 * 64,
            "magic probes must stay bounded to 64 bytes per candidate"
        );

        // Now verify strict max_entries_visited truncation guard.
        let capped = inspect_collected_triage_bundle(
            &dir,
            TriageDiscoveryBounds {
                max_entries_visited: 50,
                ..Default::default()
            },
        )?;
        assert!(capped.truncated);
        assert!(capped.entries_visited <= 51);
        assert!(capped.truncation_reason.is_some());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn detects_generic_linux_collected_layouts_without_client_names() -> Result<()> {
        // Layout 1: collector-metadata style root with a Linux rootfs tree.
        let dir = temp_dir("linux-collected-meta");
        write_rel(
            &dir,
            "acquisition.json",
            br#"{"hostname":"synthetic-linux-01","acquisition":"synthetic"}"#,
        );
        write_rel(
            &dir,
            "etc/systemd/system/agent.service",
            b"[Unit]\nDescription=Synthetic Agent\n[Service]\nExecStart=/usr/bin/agent\n",
        );
        write_rel(&dir, "etc/crontab", b"0 2 * * * root /usr/bin/backup\n");
        write_rel(
            &dir,
            "etc/passwd",
            b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        );
        write_rel(
            &dir,
            "var/log/auth.log",
            b"2026-04-01T12:00:00Z synth sshd[100]: Accepted publickey for alice from 203.0.113.9 port 22 ssh2\n",
        );
        write_rel(
            &dir,
            "home/alice/.bash_history",
            b"#1785240000\nsystemctl status agent\n",
        );
        write_rel(
            &dir,
            "home/alice/.ssh/authorized_keys",
            b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISynthetic alice@synthetic\n",
        );
        write_rel(
            &dir,
            "home/alice/.aws/credentials",
            b"[default]\nregion=eu-west-1\n",
        );
        write_rel(
            &dir,
            "var/lib/docker/containers/0123456789abcdef/config.v2.json",
            br#"{"ID":"0123456789abcdef","Name":"/agent","Config":{"Image":"agent:1"}}"#,
        );
        write_rel(
            &dir,
            "var/log/notes.txt",
            b"unrelated noise must not be selected",
        );

        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed(), "{manifest:?}");
        assert_eq!(manifest.detection.collected_host, "synthetic-linux-01");
        let families: Vec<&str> = manifest
            .candidates
            .iter()
            .filter(|c| c.status == TriageCandidateStatus::Selected)
            .map(|c| c.parser_family.as_str())
            .collect();
        assert!(families.contains(&"linux_system"), "{families:?}");
        assert!(families.contains(&"aws_cloud"), "{families:?}");
        assert!(
            manifest.selected_count >= 7,
            "linux candidates must be selected: {}",
            manifest.selected_count
        );
        assert!(
            !manifest
                .candidates
                .iter()
                .any(|c| c.relative_source_path.contains("notes.txt")),
            "noise files must not become candidates"
        );
        let _ = fs::remove_dir_all(&dir);

        // Layout 2: host-prefixed Linux rootfs with no collector metadata.
        let dir = temp_dir("linux-collected-host");
        write_rel(&dir, "synthetic-host/etc/hostname", b"synthetic-host\n");
        write_rel(
            &dir,
            "synthetic-host/etc/systemd/system/agent.timer",
            b"[Timer]\nOnCalendar=daily\n",
        );
        write_rel(
            &dir,
            "synthetic-host/etc/ld.so.preload",
            b"/tmp/synthetic.so\n",
        );
        write_rel(
            &dir,
            "synthetic-host/var/log/syslog",
            b"2026-04-01T12:00:00Z synthetic-host kernel: synthetic boot\n",
        );
        let manifest = inspect_collected_triage_bundle(&dir, TriageDiscoveryBounds::default())?;
        assert!(manifest.detection.is_confirmed(), "{manifest:?}");
        assert_eq!(
            manifest.detection.layout,
            TriageBundleLayout::LinuxCollectedRoot
        );
        assert_eq!(manifest.detection.collected_host, "synthetic-host");
        assert!(manifest.selected_count >= 3);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn provenance_stamping_never_relabels_unrelated_folder_analysis_rows() -> Result<()> {
        let dir = temp_dir("scoped-provenance");
        write_rel(&dir, "etc/hostname", b"synthetic-host\n");
        let case_path = dir.join("scoped-provenance.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Scoped Provenance".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )?;
        let evidence_id = add_evidence(
            &case_path,
            AddEvidenceOptions {
                path: dir.clone(),
                kind: EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        let conn = crate::open_existing_case(&case_path)?;
        let case_id = crate::active_case_id(&conn)?;
        let insert = |path: &str, name: &str, metadata: serde_json::Value| -> Result<i64> {
            conn.execute(
                "INSERT INTO filesystem_entries(
                     case_id, evidence_id, logical_path, name, entry_kind, metadata_json
                 ) VALUES (?1, ?2, ?3, ?4, 'record', ?5)",
                params![case_id, evidence_id, path, name, metadata.to_string()],
            )?;
            Ok(conn.last_insert_rowid())
        };
        let candidate_id = insert(
            "/etc/hostname",
            "hostname",
            serde_json::json!({"artifact_kind":"collected_triage_candidate"}),
        )?;
        let ordinary_source_id = insert(
            "/var/log/ordinary.log",
            "ordinary.log",
            serde_json::json!({"artifact_kind":"filesystem_entry"}),
        )?;
        let triage_derived_id = insert(
            "/Parsed Artifacts/Linux/triage.record",
            "triage.record",
            serde_json::json!({
                "artifact_kind":"linux_auth_event",
                "source_entry_id": candidate_id
            }),
        )?;
        let ordinary_derived_id = insert(
            "/Parsed Artifacts/Linux/ordinary.record",
            "ordinary.record",
            serde_json::json!({
                "artifact_kind":"linux_auth_event",
                "source_entry_id": ordinary_source_id
            }),
        )?;
        drop(conn);

        let manifest = TriageCandidateManifest {
            root_path: dir.to_string_lossy().into_owned(),
            detection: TriageBundleDetection {
                layout: TriageBundleLayout::LinuxCollectedRoot,
                confidence: TriageDetectionConfidence::High,
                collected_host: "synthetic-host".to_string(),
                collected_host_source: "hostname_file".to_string(),
                positive_signals: vec!["synthetic".to_string()],
                rejection_reason: None,
            },
            bounds: TriageDiscoveryBounds::default(),
            entries_visited: 1,
            directories_visited: 1,
            magic_probes_performed: 0,
            magic_bytes_read_total: 0,
            truncated: false,
            truncation_reason: None,
            duplicate_candidate_count: 0,
            selected_count: 1,
            unsupported_count: 0,
            skipped_count: 0,
            family_counts: BTreeMap::new(),
            candidates: Vec::new(),
        };
        assert_eq!(
            stamp_collected_triage_provenance(&case_path, evidence_id, &manifest)?,
            1
        );

        let conn = crate::open_existing_case(&case_path)?;
        let metadata = |entry_id: i64| -> Result<serde_json::Value> {
            let raw: String = conn.query_row(
                "SELECT metadata_json FROM filesystem_entries WHERE id = ?1",
                [entry_id],
                |row| row.get(0),
            )?;
            Ok(serde_json::from_str(&raw)?)
        };
        let triage = metadata(triage_derived_id)?;
        assert_eq!(triage["collected_host"], "synthetic-host");
        assert_eq!(triage["collected_triage_derived"], true);
        assert_eq!(triage["collected_triage_source_entry_id"], candidate_id);
        let unrelated = metadata(ordinary_derived_id)?;
        assert!(unrelated.get("collected_host").is_none());
        assert!(unrelated.get("collected_triage_derived").is_none());
        drop(conn);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
