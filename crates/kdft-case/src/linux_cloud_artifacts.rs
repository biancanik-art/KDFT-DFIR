//! Native, bounded Linux and AWS artifact normalization.
//!
//! The processor accepts both files indexed from disk images and files from
//! collected triage folders. Every operation is strictly read-only, bounded in
//! byte size and record count, and uses no unsafe code or external binaries.
//! AWS credential values are never stored: only field name, byte length, and
//! SHA-256 are retained.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, SecondsFormat, TimeZone, Utc};
use flate2::bufread::GzDecoder;
use rusqlite::{params, TransactionBehavior};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::io::Read;
use std::path::Path;

use super::{
    active_case_id, ensure_evidence_source, open_existing_case,
    read_filesystem_entry_bounded_in_session, sha256_hex, EvidenceReadSession,
};

const PARSER_NAME: &str = "kdft-linux-aws-artifacts-v2";
const MAX_SOURCE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RECORDS_PER_SOURCE: usize = 100_000;
const MAX_MESSAGE_CHARS: usize = 4_096;
const ERROR_SAMPLE_LIMIT: usize = 32;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct LinuxCloudArtifactFilter {
    pub linux_system_artifacts: bool,
    pub aws_cloud_artifacts: bool,
}

impl Default for LinuxCloudArtifactFilter {
    fn default() -> Self {
        Self {
            linux_system_artifacts: true,
            aws_cloud_artifacts: true,
        }
    }
}

#[derive(Debug, Default, Serialize)]
pub struct LinuxCloudArtifactParseResult {
    pub evidence_id: i64,
    pub sources_seen: usize,
    pub sources_parsed: usize,
    pub sources_unsupported: usize,
    pub sources_failed: usize,
    pub sources_cancelled: usize,
    pub linux_records_indexed: usize,
    pub aws_records_indexed: usize,
    pub records_indexed: usize,
    pub diagnostic_records_indexed: usize,
    pub parse_error_count: usize,
    pub parse_errors: Vec<String>,
    pub parse_errors_omitted: usize,
    pub truncated: bool,
    pub status: String,
}

#[derive(Debug, Clone)]
struct Candidate {
    entry_id: i64,
    source_job_id: Option<i64>,
    logical_path: String,
    name: String,
    kind: SourceKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceKind {
    LinuxPasswd,
    LinuxGroup,
    LinuxOsRelease,
    LinuxHostname,
    LinuxHosts,
    LinuxAuthLog,
    LinuxAuditLog,
    LinuxSyslog,
    LinuxPackageZypp,
    LinuxPackageDpkg,
    LinuxPackageAptHistory,
    LinuxPackageYumDnf,
    LinuxBashHistory,
    LinuxZshHistory,
    LinuxServiceUnit,
    LinuxScheduledTask,
    LinuxPersistence,
    LinuxContainer,
    LinuxBinaryLoginLog,
    LinuxSystemdJournal,
    AwsProfile,
    CloudTrail,
    GuardDuty,
    VpcFlow,
}

impl SourceKind {
    fn family(self) -> &'static str {
        match self {
            Self::AwsProfile | Self::CloudTrail | Self::GuardDuty | Self::VpcFlow => "aws",
            _ => "linux",
        }
    }

    fn is_binary_unsupported(self) -> bool {
        matches!(self, Self::LinuxBinaryLoginLog | Self::LinuxSystemdJournal)
    }
}

#[derive(Debug, Clone, Serialize)]
struct DerivedRecord {
    artifact_kind: String,
    name: String,
    category_main: String,
    category_sub: String,
    timestamp_utc: Option<String>,
    fields: Value,
    search_text: String,
}

pub fn parse_linux_cloud_artifacts(
    case_path: &Path,
    evidence_id: i64,
    filter: LinuxCloudArtifactFilter,
) -> Result<LinuxCloudArtifactParseResult> {
    parse_linux_cloud_artifacts_with_bounds(
        case_path,
        evidence_id,
        filter,
        MAX_SOURCE_BYTES,
        MAX_RECORDS_PER_SOURCE,
    )
}

fn parse_linux_cloud_artifacts_with_bounds(
    case_path: &Path,
    evidence_id: i64,
    filter: LinuxCloudArtifactFilter,
    max_source_bytes: u64,
    max_records_per_source: usize,
) -> Result<LinuxCloudArtifactParseResult> {
    let mut result = LinuxCloudArtifactParseResult {
        evidence_id,
        status: "completed".to_string(),
        ..LinuxCloudArtifactParseResult::default()
    };
    if super::progress::is_cancellation_requested_active() {
        result.status = "cancelled".to_string();
        return Ok(result);
    }

    let candidates = collect_candidates(case_path, evidence_id, filter)?;
    result.sources_seen = candidates.len();
    super::progress::progress_set_unit("Linux/AWS sources");
    super::progress::progress_set_total(Some(candidates.len() as u64));
    let mut session = EvidenceReadSession::open(case_path)?;

    // Reuse one SQLite writer connection and commit in bounded batches instead
    // of reopening the database and fsyncing once per candidate file.
    const COMMIT_BATCH_RECORDS: usize = 2_048;
    const COMMIT_BATCH_SOURCES: usize = 32;
    let mut writer_conn = if candidates.is_empty() {
        None
    } else {
        let conn = open_existing_case(case_path)?;
        let case_id = active_case_id(&conn)?;
        ensure_evidence_source(&conn, case_id, evidence_id)?;
        Some((conn, case_id))
    };
    let mut pending_batch: Vec<(usize, Vec<DerivedRecord>)> = Vec::new();
    let mut pending_record_count = 0_usize;

    let mut cancelled = false;
    for (idx, candidate) in candidates.iter().enumerate() {
        if super::progress::is_cancellation_requested_active() {
            result.sources_cancelled = candidates.len().saturating_sub(idx);
            cancelled = true;
            break;
        }
        super::progress::progress_current(candidate.logical_path.clone());
        let parsed = read_and_parse_candidate(
            &mut session,
            evidence_id,
            candidate,
            max_source_bytes,
            max_records_per_source,
        );
        match parsed {
            Ok((records, was_truncated, is_unsupported)) => {
                if super::progress::is_cancellation_requested_active() {
                    result.sources_cancelled = candidates.len().saturating_sub(idx);
                    cancelled = true;
                    break;
                }
                let count = records.len();
                pending_record_count = pending_record_count.saturating_add(count);
                pending_batch.push((idx, records));
                if pending_record_count >= COMMIT_BATCH_RECORDS
                    || pending_batch.len() >= COMMIT_BATCH_SOURCES
                {
                    if let Some((ref mut conn, case_id)) = writer_conn {
                        commit_source_records_batch(
                            conn,
                            case_id,
                            evidence_id,
                            &candidates,
                            &pending_batch,
                        )?;
                    }
                    pending_batch.clear();
                    pending_record_count = 0;
                }
                if is_unsupported {
                    result.sources_unsupported = result.sources_unsupported.saturating_add(1);
                    result.diagnostic_records_indexed =
                        result.diagnostic_records_indexed.saturating_add(count);
                    super::progress::progress_terminal_outcome(
                        super::progress::ProgressTerminalOutcome::Unsupported,
                    );
                } else {
                    result.sources_parsed = result.sources_parsed.saturating_add(1);
                    if candidate.kind.family() == "linux" {
                        result.linux_records_indexed =
                            result.linux_records_indexed.saturating_add(count);
                    } else {
                        result.aws_records_indexed =
                            result.aws_records_indexed.saturating_add(count);
                    }
                    super::progress::progress_terminal_outcome(if was_truncated {
                        super::progress::ProgressTerminalOutcome::Partial
                    } else {
                        super::progress::ProgressTerminalOutcome::Completed
                    });
                }
                result.truncated |= was_truncated;
            }
            Err(error)
                if error
                    .chain()
                    .any(|cause| cause.is::<super::progress::JobCancelled>()) =>
            {
                result.sources_cancelled = candidates.len().saturating_sub(idx);
                cancelled = true;
                break;
            }
            Err(error) => {
                result.sources_failed = result.sources_failed.saturating_add(1);
                result.parse_error_count = result.parse_error_count.saturating_add(1);
                let message = format!(
                    "{} (entry {}): {error:#}",
                    candidate.logical_path, candidate.entry_id
                );
                if result.parse_errors.len() < ERROR_SAMPLE_LIMIT {
                    result.parse_errors.push(message.clone());
                } else {
                    result.parse_errors_omitted = result.parse_errors_omitted.saturating_add(1);
                }
                super::progress::progress_diagnostic(
                    super::progress::JobDiagnosticKind::ParserDiagnostic,
                    message,
                );
                super::progress::progress_terminal_outcome(
                    super::progress::ProgressTerminalOutcome::Failed,
                );
                super::progress::progress_error(Some(candidate.logical_path.clone()));
            }
        }
        super::progress::progress_advance(candidate.logical_path.clone());
    }
    if !pending_batch.is_empty() {
        if let Some((ref mut conn, case_id)) = writer_conn {
            commit_source_records_batch(conn, case_id, evidence_id, &candidates, &pending_batch)?;
        }
        pending_batch.clear();
    }
    super::progress::progress_set_total(None);
    result.records_indexed = result
        .linux_records_indexed
        .saturating_add(result.aws_records_indexed);
    result.status = if cancelled || super::progress::is_cancellation_requested_active() {
        "cancelled".to_string()
    } else if result.sources_failed > 0 || result.truncated || result.sources_unsupported > 0 {
        "completed_with_diagnostics".to_string()
    } else {
        "completed".to_string()
    };
    Ok(result)
}

fn collect_candidates(
    case_path: &Path,
    evidence_id: i64,
    filter: LinuxCloudArtifactFilter,
) -> Result<Vec<Candidate>> {
    let conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    ensure_evidence_source(&conn, case_id, evidence_id)?;
    let mut statement = conn.prepare(
        "SELECT id, discovered_by_job_id, logical_path, name
         FROM filesystem_entries
         WHERE case_id = ?1 AND evidence_id = ?2 AND entry_kind = 'file' AND is_deleted = 0
           AND NOT (json_valid(metadata_json) AND COALESCE(json_extract(metadata_json, '$.linux_cloud_derived'), 0) = 1)
           AND (
             lower(name) IN (
               'passwd','group','os-release','hostname','hosts','credentials','config',
               '.bash_history','.zsh_history','lastlog','crontab','anacrontab',
               'rc.local','ld.so.preload','sudoers','authorized_keys','authorized_keys2',
               '.bashrc','.bash_profile','.profile','profile','bash.bashrc',
               'config.v2.json','daemon.json','registries.conf','.dockerenv','.containerenv'
             )
             OR lower(name) LIKE '%.service'
             OR lower(name) LIKE '%.timer'
             OR lower(name) LIKE 'auth.log%'
             OR lower(name) LIKE 'secure%'
             OR lower(name) LIKE 'syslog%'
             OR lower(name) LIKE 'messages%'
             OR lower(name) LIKE 'warn%'
             OR lower(name) LIKE 'kern.log%'
             OR lower(name) LIKE 'audit.log%'
             OR lower(name) LIKE 'maillog%'
             OR lower(name) LIKE 'cloud-init.log%'
             OR lower(name) LIKE 'cloud-init-output.log%'
             OR lower(name) LIKE 'dpkg.log%'
             OR lower(name) LIKE 'history.log%'
             OR lower(name) LIKE 'yum.log%'
             OR lower(name) LIKE 'dnf.log%'
             OR lower(name) LIKE 'dnf.rpm.log%'
             OR lower(name) LIKE 'history%'
             OR lower(name) LIKE 'wtmp%'
             OR lower(name) LIKE 'btmp%'
             OR lower(name) LIKE '%.journal'
             OR lower(name) LIKE '%.journal~'
             OR lower(name) LIKE '%cloudtrail%.json%'
             OR lower(name) LIKE '%guardduty%.json%'
             OR lower(name) LIKE '%vpc%flow%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/.aws/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/cloudtrail/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/guardduty/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/zypp/history%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/apt/history.log%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/etc/cron.%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/var/spool/cron/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/etc/sudoers.d/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/etc/profile.d/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/docker/containers/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/etc/kubernetes/manifests/%'
           )
         ORDER BY id",
    )?;
    let rows = statement.query_map(params![case_id, evidence_id], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<i64>>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, String>(3)?,
        ))
    })?;
    let mut candidates = Vec::new();
    for row in rows {
        let (entry_id, source_job_id, logical_path, name) = row?;
        if let Some(kind) = classify_source(&logical_path, &name, filter) {
            candidates.push(Candidate {
                entry_id,
                source_job_id,
                logical_path,
                name,
                kind,
            });
        }
    }
    Ok(candidates)
}

/// Strips `.gz` compression suffix and common logrotate numeric / date suffixes
/// (`.1`, `.2.gz`, `-20260401`, `-20260401.gz`, `.2026-04-01`, `-2026-04-01`)
/// without altering unrelated filenames.
fn strip_rotation_and_gz(lower_name: &str) -> &str {
    let mut s = lower_name.strip_suffix(".gz").unwrap_or(lower_name);
    loop {
        if let Some(dot) = s.rfind('.') {
            let suffix = &s[dot + 1..];
            if !suffix.is_empty() && suffix.len() <= 8 && suffix.bytes().all(|b| b.is_ascii_digit())
            {
                s = &s[..dot];
                continue;
            }
            if suffix.len() == 10
                && suffix.as_bytes()[4] == b'-'
                && suffix.as_bytes()[7] == b'-'
                && suffix
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
            {
                s = &s[..dot];
                continue;
            }
        }
        if let Some(dash) = s.rfind('-') {
            let suffix = &s[dash + 1..];
            if suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_digit()) {
                s = &s[..dash];
                continue;
            }
        }
        if s.len() > 11 {
            let tail = &s[s.len() - 11..];
            if tail.as_bytes()[0] == b'-'
                && tail.as_bytes()[5] == b'-'
                && tail.as_bytes()[8] == b'-'
                && tail
                    .bytes()
                    .enumerate()
                    .all(|(i, b)| i == 0 || i == 5 || i == 8 || b.is_ascii_digit())
            {
                s = &s[..s.len() - 11];
                continue;
            }
        }
        break;
    }
    s
}

fn classify_source(path: &str, name: &str, filter: LinuxCloudArtifactFilter) -> Option<SourceKind> {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let base_name = strip_rotation_and_gz(&name);

    if filter.aws_cloud_artifacts {
        if path.contains("/.aws/") && (name == "credentials" || name == "config") {
            return Some(SourceKind::AwsProfile);
        }
        if path.contains("cloudtrail") || name.contains("cloudtrail") {
            return Some(SourceKind::CloudTrail);
        }
        if path.contains("guardduty") || name.contains("guardduty") {
            return Some(SourceKind::GuardDuty);
        }
        if path.contains("vpc") && path.contains("flow") {
            return Some(SourceKind::VpcFlow);
        }
    }

    if filter.linux_system_artifacts {
        // Exact shell history dotfiles
        if name == ".bash_history" {
            return Some(SourceKind::LinuxBashHistory);
        }
        if name == ".zsh_history" {
            return Some(SourceKind::LinuxZshHistory);
        }

        // Systemd binary journals
        if name.ends_with(".journal") || name.ends_with(".journal~") {
            return Some(SourceKind::LinuxSystemdJournal);
        }

        // SUSE /var/log/zypp/history (including rotated/gzipped)
        if base_name == "history" && path.contains("/zypp/") {
            return Some(SourceKind::LinuxPackageZypp);
        }

        // Debian/Ubuntu /var/log/apt/history.log
        if base_name == "history.log" && path.contains("/apt/") {
            return Some(SourceKind::LinuxPackageAptHistory);
        }

        // /etc/hostname and /etc/hosts (require /etc/ path to prevent false positives)
        if name == "hostname" && (path.ends_with("/etc/hostname") || path == "etc/hostname") {
            return Some(SourceKind::LinuxHostname);
        }
        if name == "hosts" && (path.ends_with("/etc/hosts") || path == "etc/hosts") {
            return Some(SourceKind::LinuxHosts);
        }

        // Systemd service and timer units
        let in_systemd_dir = path.contains("/systemd/system/") || path.contains("/systemd/user/");
        if in_systemd_dir && name.ends_with(".service") {
            return Some(SourceKind::LinuxServiceUnit);
        }
        if in_systemd_dir && name.ends_with(".timer") {
            return Some(SourceKind::LinuxScheduledTask);
        }

        // Cron / Anacron scheduled tasks
        if (name == "crontab" && (path.ends_with("/etc/crontab") || path == "etc/crontab"))
            || (name == "anacrontab"
                && (path.ends_with("/etc/anacrontab") || path == "etc/anacrontab"))
            || ((path.contains("/etc/cron.d/")
                || path.contains("/etc/cron.hourly/")
                || path.contains("/etc/cron.daily/")
                || path.contains("/etc/cron.weekly/")
                || path.contains("/etc/cron.monthly/")
                || path.contains("/var/spool/cron/"))
                && !name.starts_with('.')
                && !name.ends_with('~'))
        {
            return Some(SourceKind::LinuxScheduledTask);
        }

        // Linux persistence sources (never match SSH private keys such as id_rsa / id_ed25519)
        if (name == "rc.local"
            && (path.ends_with("/etc/rc.local")
                || path == "etc/rc.local"
                || path.ends_with("/etc/rc.d/rc.local")
                || path == "etc/rc.d/rc.local"))
            || (name == "ld.so.preload"
                && (path.ends_with("/etc/ld.so.preload") || path == "etc/ld.so.preload"))
            || (name == "sudoers" && (path.ends_with("/etc/sudoers") || path == "etc/sudoers"))
            || (path.contains("/etc/sudoers.d/")
                && !name.starts_with('.')
                && !name.ends_with('~')
                && name != "readme")
            || ((name == "authorized_keys" || name == "authorized_keys2")
                && path.contains("/.ssh/"))
            || ((name == ".bashrc" || name == ".bash_profile" || name == ".profile")
                && (path.contains("/home/")
                    || path.starts_with("home/")
                    || path.contains("/root/")
                    || path.starts_with("root/")))
            || (name == "profile" && (path.ends_with("/etc/profile") || path == "etc/profile"))
            || (name == "bash.bashrc"
                && (path.ends_with("/etc/bash.bashrc") || path == "etc/bash.bashrc"))
            || (path.contains("/etc/profile.d/") && name.ends_with(".sh"))
        {
            return Some(SourceKind::LinuxPersistence);
        }

        // Linux containers (Docker, Podman/CRI, Kubernetes static pods, runtime markers)
        if (name == "config.v2.json" && path.contains("/docker/containers/"))
            || (name == "daemon.json"
                && (path.ends_with("/etc/docker/daemon.json") || path == "etc/docker/daemon.json"))
            || (name == "registries.conf" && path.contains("/containers/"))
            || (path.contains("/etc/kubernetes/manifests/")
                && (name.ends_with(".yaml") || name.ends_with(".yml") || name.ends_with(".json")))
            || (name == ".dockerenv" && (path.ends_with("/.dockerenv") || path == ".dockerenv"))
            || (name == ".containerenv"
                && (path.ends_with("/run/.containerenv") || path == "run/.containerenv"))
        {
            return Some(SourceKind::LinuxContainer);
        }

        match base_name {
            "passwd" => return Some(SourceKind::LinuxPasswd),
            "group" => return Some(SourceKind::LinuxGroup),
            "os-release" => return Some(SourceKind::LinuxOsRelease),
            "auth.log" | "secure" => return Some(SourceKind::LinuxAuthLog),
            "audit.log" => return Some(SourceKind::LinuxAuditLog),
            "syslog"
            | "messages"
            | "warn"
            | "kern.log"
            | "maillog"
            | "cloud-init.log"
            | "cloud-init-output.log" => return Some(SourceKind::LinuxSyslog),
            "dpkg.log" => return Some(SourceKind::LinuxPackageDpkg),
            "yum.log" | "dnf.log" | "dnf.rpm.log" => return Some(SourceKind::LinuxPackageYumDnf),
            "wtmp" | "btmp" | "lastlog" => return Some(SourceKind::LinuxBinaryLoginLog),
            _ => {}
        }
    }

    None
}

/// Collected-triage discovery reuses the exact shared Linux/AWS source
/// classification: returns `Some(true)` for AWS-family sources,
/// `Some(false)` for Linux-family sources, and `None` for non-Linux/AWS
/// paths. The path is the bundle-relative POSIX path.
pub(crate) fn classify_collected_source(path: &str, name: &str) -> Option<bool> {
    let kind = classify_source(path, name, LinuxCloudArtifactFilter::default())?;
    Some(kind.family() == "aws")
}

fn read_and_parse_candidate(
    session: &mut EvidenceReadSession,
    evidence_id: i64,
    candidate: &Candidate,
    max_source_bytes: u64,
    max_records_per_source: usize,
) -> Result<(Vec<DerivedRecord>, bool, bool)> {
    super::progress::check_cancellation()?;

    if candidate.kind.is_binary_unsupported() {
        let probe =
            read_filesystem_entry_bounded_in_session(session, candidate.entry_id, evidence_id, 64)
                .unwrap_or_default();
        super::progress::progress_bytes_read(probe.len() as u64);
        let record = build_unsupported_binary_record(candidate, &probe);
        return Ok((vec![record], false, true));
    }

    let compressed = read_filesystem_entry_bounded_in_session(
        session,
        candidate.entry_id,
        evidence_id,
        max_source_bytes,
    )?;
    super::progress::progress_bytes_read(compressed.len() as u64);

    let bytes = if candidate.name.to_ascii_lowercase().ends_with(".gz") {
        let decoder = GzDecoder::new(compressed.as_slice());
        let mut bounded = decoder.take(MAX_DECOMPRESSED_BYTES.saturating_add(1));
        let mut output = Vec::new();
        bounded
            .read_to_end(&mut output)
            .context("decompressing bounded gzip artifact")?;
        if output.len() as u64 > MAX_DECOMPRESSED_BYTES {
            bail!(
                "decompressed source exceeds the {} byte parser bound",
                MAX_DECOMPRESSED_BYTES
            );
        }
        output
    } else {
        compressed
    };
    let text = String::from_utf8_lossy(&bytes);
    let cap = max_records_per_source.saturating_add(1);
    let mut records = match candidate.kind {
        SourceKind::LinuxPasswd => parse_passwd(&text, &candidate.name, cap),
        SourceKind::LinuxGroup => parse_group(&text, &candidate.name, cap),
        SourceKind::LinuxOsRelease => parse_os_release(&text, &candidate.name),
        SourceKind::LinuxHostname => parse_hostname(&text, &candidate.name),
        SourceKind::LinuxHosts => parse_hosts(&text, &candidate.name, cap),
        SourceKind::LinuxAuthLog => parse_linux_auth_log(&text, &candidate.name, cap)?,
        SourceKind::LinuxAuditLog => parse_linux_audit_log(&text, &candidate.name, cap)?,
        SourceKind::LinuxSyslog => parse_linux_syslog(&text, &candidate.name, cap)?,
        SourceKind::LinuxPackageZypp => parse_zypp_history(&text, &candidate.name, cap)?,
        SourceKind::LinuxPackageDpkg => parse_dpkg_log(&text, &candidate.name, cap)?,
        SourceKind::LinuxPackageAptHistory => parse_apt_history(&text, &candidate.name, cap)?,
        SourceKind::LinuxPackageYumDnf => parse_yum_dnf_log(&text, &candidate.name, cap)?,
        SourceKind::LinuxBashHistory => {
            parse_bash_history(&text, &candidate.logical_path, &candidate.name, cap)?
        }
        SourceKind::LinuxZshHistory => {
            parse_zsh_history(&text, &candidate.logical_path, &candidate.name, cap)?
        }
        SourceKind::LinuxServiceUnit => {
            parse_systemd_service(&text, &candidate.logical_path, &candidate.name)?
        }
        SourceKind::LinuxScheduledTask => {
            parse_linux_scheduled_task(&text, &candidate.logical_path, &candidate.name, cap)?
        }
        SourceKind::LinuxPersistence => {
            parse_linux_persistence(&text, &candidate.logical_path, &candidate.name, cap)?
        }
        SourceKind::LinuxContainer => {
            parse_linux_container(&text, &candidate.logical_path, &candidate.name)?
        }
        SourceKind::LinuxBinaryLoginLog | SourceKind::LinuxSystemdJournal => {
            bail!(
                "binary Linux source reached the text parser: {:?}",
                candidate.kind
            )
        }
        SourceKind::AwsProfile => parse_aws_profile(&text),
        SourceKind::CloudTrail => parse_cloudtrail(&text)?,
        SourceKind::GuardDuty => parse_guardduty(&text)?,
        SourceKind::VpcFlow => parse_vpc_flow(&text, cap),
    };
    let truncated = records.len() > max_records_per_source;
    records.truncate(max_records_per_source);
    Ok((records, truncated, false))
}

fn build_unsupported_binary_record(candidate: &Candidate, header_probe: &[u8]) -> DerivedRecord {
    let (format_family, reason) = match candidate.kind {
        SourceKind::LinuxSystemdJournal => {
            let has_magic = header_probe.len() >= 8 && &header_probe[..8] == b"LPKSHHRH";
            let detail = if has_magic {
                "Detected systemd binary journal (LPKSHHRH header). Native bounded systemd-journal binary decoding is not implemented; no synthetic records were emitted."
            } else {
                "Detected systemd journal filename without confirmed LPKSHHRH header. Native systemd-journal binary decoding is not implemented; no synthetic records were emitted."
            };
            ("systemd_journal", detail)
        }
        SourceKind::LinuxBinaryLoginLog => {
            let base = strip_rotation_and_gz(&candidate.name.to_ascii_lowercase()).to_string();
            let detail = if base == "lastlog" {
                "Detected binary Linux lastlog table. Because lastlog is a headerless sparse UID-indexed binary table whose record layout varies by architecture/ABI, native decoding is deferred rather than fabricating unverified login records."
            } else {
                "Detected binary Linux utmp/wtmp/btmp login log. Because utmp records lack a self-describing header and vary across 32-bit/64-bit/time64_t/libc ABIs, native decoding is deferred rather than risking unverified struct casts."
            };
            ("binary_login_log", detail)
        }
        _ => (
            "unsupported_binary",
            "Unsupported binary Linux log source; no records emitted.",
        ),
    };

    let fields = json!({
        "source_log": candidate.name,
        "action": "unsupported_binary_source",
        "result": "unsupported",
        "format_family": format_family,
        "header_probe_bytes": header_probe.len(),
        "unsupported_reason": reason,
        "message": reason,
    });
    linux_record(
        "linux_unsupported_source",
        format!("Unsupported binary source: {}", candidate.name),
        None,
        fields,
    )
}

fn linux_record(
    kind: &str,
    name: String,
    timestamp: Option<String>,
    fields: Value,
) -> DerivedRecord {
    let category_sub = match kind {
        "linux_account" | "linux_group" => "Accounts and Groups",
        "linux_host" => "Host Configuration",
        "linux_auth_event" => "Authentication Logs",
        "linux_audit_event" => "Audit Logs",
        "linux_syslog_event" => "System Logs",
        "linux_package_event" => "Package History",
        "linux_shell_history" => "Shell History",
        "linux_service_unit" => "Services",
        "linux_scheduled_task" => "Scheduled Tasks",
        "linux_persistence_entry" => "Persistence",
        "linux_container_record" => "Containers",
        "linux_unsupported_source" => "Unsupported Binary Logs",
        _ => "System and Authentication Logs",
    };
    DerivedRecord {
        artifact_kind: kind.to_string(),
        name,
        category_main: "Linux Artifacts".to_string(),
        category_sub: category_sub.to_string(),
        timestamp_utc: timestamp,
        search_text: safe_search_text(&fields),
        fields,
    }
}

fn aws_record(kind: &str, name: String, timestamp: Option<String>, fields: Value) -> DerivedRecord {
    DerivedRecord {
        artifact_kind: kind.to_string(),
        name,
        category_main: "AWS Cloud Artifacts".to_string(),
        category_sub: match kind {
            "aws_cloudtrail_event" => "CloudTrail",
            "aws_guardduty_finding" => "GuardDuty",
            "aws_vpc_flow" => "VPC Flow Logs",
            _ => "AWS Profiles",
        }
        .to_string(),
        timestamp_utc: timestamp,
        search_text: safe_search_text(&fields),
        fields,
    }
}

fn bounded_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{out}...[truncated]")
    } else {
        out
    }
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, val: Option<String>) {
    if let Some(v) = val {
        if !v.is_empty() {
            map.insert(key.to_string(), Value::String(v));
        }
    }
}

fn parse_passwd(text: &str, source_name: &str, cap: usize) -> Vec<DerivedRecord> {
    text.lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            if line.trim().is_empty() || line.starts_with('#') {
                return None;
            }
            let p: Vec<&str> = line.split(':').collect();
            if p.len() < 7 {
                return None;
            }
            let fields = json!({
                "username": p[0],
                "credential_marker": p[1],
                "uid": p[2],
                "gid": p[3],
                "gecos": p[4],
                "home": p[5],
                "shell": p[6],
                "source_log": source_name,
                "line_number": idx + 1,
            });
            Some(linux_record(
                "linux_account",
                p[0].to_string(),
                None,
                fields,
            ))
        })
        .take(cap)
        .collect()
}

fn parse_group(text: &str, source_name: &str, cap: usize) -> Vec<DerivedRecord> {
    text.lines()
        .enumerate()
        .filter_map(|(idx, line)| {
            if line.trim().is_empty() || line.starts_with('#') {
                return None;
            }
            let p: Vec<&str> = line.split(':').collect();
            if p.len() < 4 {
                return None;
            }
            let fields = json!({
                "group_name": p[0],
                "credential_marker": p[1],
                "gid": p[2],
                "members": p[3].split(',').filter(|v| !v.is_empty()).collect::<Vec<_>>(),
                "source_log": source_name,
                "line_number": idx + 1,
            });
            Some(linux_record("linux_group", p[0].to_string(), None, fields))
        })
        .take(cap)
        .collect()
}

fn parse_os_release(text: &str, source_name: &str) -> Vec<DerivedRecord> {
    let mut fields = Map::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if [
            "NAME",
            "ID",
            "ID_LIKE",
            "VERSION",
            "VERSION_ID",
            "PRETTY_NAME",
            "BUILD_ID",
            "VARIANT",
            "VARIANT_ID",
        ]
        .contains(&key)
        {
            fields.insert(
                key.to_ascii_lowercase(),
                Value::String(value.trim_matches('"').to_string()),
            );
        }
    }
    if fields.is_empty() {
        Vec::new()
    } else {
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert(
            "action".to_string(),
            Value::String("os_release".to_string()),
        );
        let label = fields
            .get("pretty_name")
            .or_else(|| fields.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("Linux OS release")
            .to_string();
        vec![linux_record(
            "linux_host",
            label,
            None,
            Value::Object(fields),
        )]
    }
}

fn parse_hostname(text: &str, source_name: &str) -> Vec<DerivedRecord> {
    let Some(host) = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
    else {
        return Vec::new();
    };
    let fields = json!({
        "hostname": host,
        "action": "hostname_config",
        "source_log": source_name,
        "line_number": 1,
        "message": host,
    });
    vec![linux_record(
        "linux_host",
        format!("Hostname: {host}"),
        None,
        fields,
    )]
}

fn parse_hosts(text: &str, source_name: &str, cap: usize) -> Vec<DerivedRecord> {
    let mut records = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        if records.len() >= cap {
            break;
        }
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(addr) = parts.next() else {
            continue;
        };
        let names: Vec<&str> = parts.collect();
        if names.is_empty() {
            continue;
        }
        let primary_host = names[0];
        let fields = json!({
            "dst_address": addr,
            "hostname": primary_host,
            "host_aliases": names,
            "action": "hosts_entry",
            "source_log": source_name,
            "line_number": idx + 1,
            "message": bounded_str(line, MAX_MESSAGE_CHARS),
        });
        records.push(linux_record(
            "linux_host",
            format!("{addr} -> {primary_host}"),
            None,
            fields,
        ));
    }
    records
}

struct ParsedSyslogHeader<'a> {
    raw_timestamp: Option<String>,
    timestamp_utc: Option<String>,
    facility: Option<String>,
    severity: Option<String>,
    hostname: Option<String>,
    program: Option<String>,
    pid: Option<String>,
    body: &'a str,
}

fn decode_syslog_pri(pri: u16) -> (String, String) {
    let fac_code = pri >> 3;
    let sev_code = pri & 0x07;
    let facility = match fac_code {
        0 => "kern",
        1 => "user",
        2 => "mail",
        3 => "daemon",
        4 => "auth",
        5 => "syslog",
        6 => "lpr",
        7 => "news",
        8 => "uucp",
        9 => "cron",
        10 => "authpriv",
        11 => "ftp",
        16..=23 => "local",
        _ => "unknown",
    };
    let severity = match sev_code {
        0 => "emerg",
        1 => "alert",
        2 => "crit",
        3 => "err",
        4 => "warning",
        5 => "notice",
        6 => "info",
        7 => "debug",
        _ => "unknown",
    };
    (facility.to_string(), severity.to_string())
}

fn is_bsd_month(token: &str) -> bool {
    matches!(
        token,
        "Jan"
            | "Feb"
            | "Mar"
            | "Apr"
            | "May"
            | "Jun"
            | "Jul"
            | "Aug"
            | "Sep"
            | "Oct"
            | "Nov"
            | "Dec"
    )
}

fn parse_program_pid(tag: &str) -> (Option<String>, Option<String>) {
    let tag = tag.trim_end_matches(':');
    if tag.is_empty() {
        return (None, None);
    }
    if let Some(open) = tag.rfind('[') {
        if tag.ends_with(']') && open > 0 {
            let prog = tag[..open].trim();
            let pid = tag[open + 1..tag.len() - 1].trim();
            if !prog.is_empty() && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) {
                return (Some(prog.to_string()), Some(pid.to_string()));
            }
        }
    }
    (Some(tag.to_string()), None)
}

fn parse_syslog_header(line: &str) -> ParsedSyslogHeader<'_> {
    let mut rest = line;
    let mut facility = None;
    let mut severity = None;

    // Optional RFC 5424 / RFC 3164 <PRI> prefix
    if rest.starts_with('<') {
        if let Some(close) = rest.find('>') {
            if close <= 5 {
                if let Ok(pri) = rest[1..close].parse::<u16>() {
                    let (fac, sev) = decode_syslog_pri(pri);
                    facility = Some(fac);
                    severity = Some(sev);
                    rest = &rest[close + 1..];
                    // Optional RFC 5424 version digit followed by space (e.g. "1 ")
                    if rest.starts_with("1 ") {
                        rest = &rest[2..];
                    }
                }
            }
        }
    }

    // 1. Check cloud-init format: "2026-04-01 10:15:22,123 - util.py[INFO]: message"
    if rest.len() >= 26
        && rest.as_bytes()[4] == b'-'
        && rest.as_bytes()[7] == b'-'
        && rest.as_bytes()[10] == b' '
        && rest.contains(" - ")
    {
        if let Some((ts_part, after_dash)) = rest.split_once(" - ") {
            let ts_trim = ts_part.trim();
            let ts_utc = normalize_rfc3339_utc(ts_trim);
            let (prog_sev, body) = after_dash.split_once(": ").unwrap_or((after_dash, ""));
            let mut prog = Some(prog_sev.trim().to_string());
            if let Some(open) = prog_sev.rfind('[') {
                if prog_sev.ends_with(']') {
                    prog = Some(prog_sev[..open].trim().to_string());
                    severity = Some(prog_sev[open + 1..prog_sev.len() - 1].to_ascii_lowercase());
                }
            }
            return ParsedSyslogHeader {
                raw_timestamp: Some(ts_trim.to_string()),
                timestamp_utc: ts_utc,
                facility,
                severity,
                hostname: None,
                program: prog,
                pid: None,
                body: if body.is_empty() { after_dash } else { body },
            };
        }
    }

    // 2. Check RFC 3339 / ISO-8601 timestamp with proven year + timezone (e.g. rsyslog high-precision / SUSE)
    if let Some((first_tok, after_ts)) = rest.split_once(' ') {
        if let Some(utc) = normalize_rfc3339_utc(first_tok) {
            let after_ts = after_ts.trim_start();
            let (hostname, after_host) = match after_ts.split_once(' ') {
                Some((h, r)) if !h.ends_with(':') => (Some(h.to_string()), r.trim_start()),
                _ => (None, after_ts),
            };
            // RFC 5424: APP-NAME PROCID MSGID ... vs rsyslog: prog[pid]: body
            if let Some((tag, body)) = after_host.split_once(": ") {
                if !tag.contains(' ') {
                    let (program, pid) = parse_program_pid(tag);
                    return ParsedSyslogHeader {
                        raw_timestamp: Some(first_tok.to_string()),
                        timestamp_utc: Some(utc),
                        facility,
                        severity,
                        hostname,
                        program,
                        pid,
                        body,
                    };
                }
            }
            let mut parts = after_host.splitn(3, ' ');
            let p1 = parts.next();
            let p2 = parts.next();
            let p3 = parts.next();
            if let (Some(app), Some(procid), Some(rem)) = (p1, p2, p3) {
                if procid == "-" || procid.bytes().all(|b| b.is_ascii_digit()) {
                    return ParsedSyslogHeader {
                        raw_timestamp: Some(first_tok.to_string()),
                        timestamp_utc: Some(utc),
                        facility,
                        severity,
                        hostname,
                        program: (app != "-").then(|| app.to_string()),
                        pid: (procid != "-").then(|| procid.to_string()),
                        body: rem,
                    };
                }
            }
            return ParsedSyslogHeader {
                raw_timestamp: Some(first_tok.to_string()),
                timestamp_utc: Some(utc),
                facility,
                severity,
                hostname,
                program: None,
                pid: None,
                body: after_host,
            };
        }
    }

    // 3. Traditional BSD syslog: "Oct 12 08:14:22 host prog[pid]: message"
    //    NEVER fabricate a year or UTC timezone!
    let mut tokens = rest.split_whitespace();
    if let (Some(mon), Some(day), Some(time_tok)) = (tokens.next(), tokens.next(), tokens.next()) {
        if is_bsd_month(mon)
            && day.bytes().all(|b| b.is_ascii_digit())
            && time_tok.len() == 8
            && time_tok.as_bytes()[2] == b':'
            && time_tok.as_bytes()[5] == b':'
        {
            let raw_ts = format!("{mon} {day} {time_tok}");
            // Advance slice cleanly past time_tok
            if let Some(pos) = rest.find(time_tok) {
                let after_ts = rest[pos + time_tok.len()..].trim_start();
                let (hostname, after_host) = match after_ts.split_once(' ') {
                    Some((h, r)) if !h.ends_with(':') => (Some(h.to_string()), r.trim_start()),
                    _ => (None, after_ts),
                };
                if let Some((tag, body)) = after_host.split_once(": ") {
                    if !tag.contains(' ') {
                        let (program, pid) = parse_program_pid(tag);
                        return ParsedSyslogHeader {
                            raw_timestamp: Some(raw_ts),
                            timestamp_utc: None,
                            facility,
                            severity,
                            hostname,
                            program,
                            pid,
                            body,
                        };
                    }
                }
                return ParsedSyslogHeader {
                    raw_timestamp: Some(raw_ts),
                    timestamp_utc: None,
                    facility,
                    severity,
                    hostname,
                    program: None,
                    pid: None,
                    body: after_host,
                };
            }
        }
    }

    ParsedSyslogHeader {
        raw_timestamp: None,
        timestamp_utc: None,
        facility,
        severity,
        hostname: None,
        program: None,
        pid: None,
        body: rest,
    }
}

fn extract_after_token<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    let start = text.find(marker)? + marker.len();
    text[start..].split_whitespace().next()
}

fn parse_linux_auth_log(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        let hdr = parse_syslog_header(line);
        let body = hdr.body;
        let prog_lower = hdr.program.as_deref().unwrap_or("").to_ascii_lowercase();

        let mut action: Option<String> = None;
        let mut result: Option<String> = None;
        let mut username: Option<String> = None;
        let mut src_address: Option<String> = None;
        let mut command: Option<String> = None;
        let mut uid: Option<String> = None;

        if prog_lower.contains("sshd") {
            if let Some(after_acc) = body.strip_prefix("Accepted ") {
                let method = after_acc.split_whitespace().next().unwrap_or("auth");
                action = Some(format!("sshd_accepted_{}", method.to_ascii_lowercase()));
                result = Some("success".to_string());
                if let Some(u) = extract_after_token(body, " for invalid user ")
                    .or_else(|| extract_after_token(body, " for "))
                {
                    username = Some(u.to_string());
                }
                if let Some(ip) = extract_after_token(body, " from ") {
                    src_address = Some(ip.to_string());
                }
            } else if let Some(after_fail) = body.strip_prefix("Failed ") {
                let method = after_fail.split_whitespace().next().unwrap_or("auth");
                action = Some(format!("sshd_failed_{}", method.to_ascii_lowercase()));
                result = Some("failure".to_string());
                if let Some(u) = extract_after_token(body, " for invalid user ")
                    .or_else(|| extract_after_token(body, " for "))
                {
                    username = Some(u.to_string());
                }
                if let Some(ip) = extract_after_token(body, " from ") {
                    src_address = Some(ip.to_string());
                }
            } else if body.starts_with("Invalid user ") {
                action = Some("sshd_invalid_user".to_string());
                result = Some("failure".to_string());
                username = extract_after_token(body, "Invalid user ").map(str::to_string);
                src_address = extract_after_token(body, " from ").map(str::to_string);
            } else if body.starts_with("Disconnected from ") {
                action = Some("sshd_disconnected".to_string());
                username = extract_after_token(body, " user ").map(str::to_string);
                if let Some(ip) = body
                    .split_whitespace()
                    .find(|tok| looks_like_ip_literal(tok))
                {
                    src_address = Some(ip.to_string());
                }
            }
        } else if prog_lower == "sudo" {
            action = Some("sudo_command".to_string());
            if let Some((actor_part, details)) = body.split_once(" : ") {
                let actor = actor_part.trim();
                if !actor.is_empty() && !actor.contains(' ') {
                    username = Some(actor.to_string());
                }
                if details.contains("authentication failure")
                    || details.contains("NOT in sudoers")
                    || details.contains("incorrect password")
                {
                    result = Some("failure".to_string());
                } else if details.contains("COMMAND=") {
                    result = Some("success".to_string());
                }
                if let Some(pos) = details.find("COMMAND=") {
                    command = Some(details[pos + 8..].trim().to_string());
                }
            }
        }

        // Generic PAM / su / useradd / passwd patterns across auth logs
        if body.contains("session opened for user ") {
            action.get_or_insert_with(|| "pam_session_opened".to_string());
            result.get_or_insert_with(|| "opened".to_string());
            if username.is_none() {
                username = extract_after_token(body, "session opened for user ")
                    .map(|u| u.split('(').next().unwrap_or(u).to_string());
            }
            if let Some(pos) = body.find("uid=") {
                let u = body[pos + 4..]
                    .split(|c: char| !c.is_ascii_digit())
                    .next()
                    .unwrap_or("");
                if !u.is_empty() {
                    uid = Some(u.to_string());
                }
            }
        } else if body.contains("session closed for user ") {
            action.get_or_insert_with(|| "pam_session_closed".to_string());
            result.get_or_insert_with(|| "closed".to_string());
            if username.is_none() {
                username = extract_after_token(body, "session closed for user ")
                    .map(|u| u.split('(').next().unwrap_or(u).to_string());
            }
        } else if body.contains("authentication failure") {
            action.get_or_insert_with(|| "pam_auth_failure".to_string());
            result.get_or_insert_with(|| "failure".to_string());
            for tok in body.split_whitespace() {
                if let Some(u) = tok.strip_prefix("user=") {
                    let clean = u.trim_matches(';');
                    if !clean.is_empty() && username.is_none() {
                        username = Some(clean.to_string());
                    }
                } else if let Some(h) = tok.strip_prefix("rhost=") {
                    let clean = h.trim_matches(';');
                    if !clean.is_empty() && src_address.is_none() {
                        src_address = Some(clean.to_string());
                    }
                } else if let Some(id) = tok.strip_prefix("uid=") {
                    let clean = id.trim_matches(';');
                    if !clean.is_empty() && uid.is_none() {
                        uid = Some(clean.to_string());
                    }
                }
            }
        } else if matches!(
            prog_lower.as_str(),
            "useradd" | "usermod" | "userdel" | "groupadd" | "passwd"
        ) {
            action.get_or_insert_with(|| format!("account_{prog_lower}"));
            if let Some(pos) = body.find("name=") {
                let n = body[pos + 5..]
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .next()
                    .unwrap_or("");
                if !n.is_empty() && username.is_none() {
                    username = Some(n.to_string());
                }
            }
        }

        let mut fields = Map::new();
        insert_opt_str(&mut fields, "raw_timestamp", hdr.raw_timestamp);
        insert_opt_str(&mut fields, "hostname", hdr.hostname);
        insert_opt_str(&mut fields, "facility", hdr.facility);
        insert_opt_str(&mut fields, "severity", hdr.severity);
        insert_opt_str(&mut fields, "program", hdr.program.clone());
        insert_opt_str(&mut fields, "pid", hdr.pid);
        insert_opt_str(&mut fields, "username", username.clone());
        insert_opt_str(&mut fields, "uid", uid);
        insert_opt_str(&mut fields, "src_address", src_address);
        insert_opt_str(&mut fields, "command", command);
        insert_opt_str(&mut fields, "action", action.clone());
        insert_opt_str(&mut fields, "result", result);
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(body, MAX_MESSAGE_CHARS)),
        );

        let display_name = match (&action, &username, &hdr.program) {
            (Some(act), Some(user), _) => format!("{act} ({user})"),
            (Some(act), None, _) => act.clone(),
            (None, Some(user), Some(prog)) => format!("{prog}: {user}"),
            (None, None, Some(prog)) => format!("{prog} line {}", index + 1),
            _ => format!("{source_name} line {}", index + 1),
        };

        records.push(linux_record(
            "linux_auth_event",
            display_name,
            hdr.timestamp_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn parse_audit_kv_pairs(line: &str) -> Vec<(&str, String)> {
    let mut pairs = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &line[key_start..i];
        i += 1; // skip '='
        if i >= bytes.len() {
            break;
        }
        let value = if bytes[i] == b'"' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'"' {
                i += 1;
            }
            let v = line[val_start..i].to_string();
            if i < bytes.len() && bytes[i] == b'"' {
                i += 1;
            }
            v
        } else if bytes[i] == b'\'' {
            i += 1;
            let val_start = i;
            while i < bytes.len() && bytes[i] != b'\'' {
                i += 1;
            }
            let v = line[val_start..i].to_string();
            if i < bytes.len() && bytes[i] == b'\'' {
                i += 1;
            }
            v
        } else {
            let val_start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            line[val_start..i].to_string()
        };
        pairs.push((key, value));
    }
    pairs
}

fn decode_audit_hex_string(hex: &str) -> Option<String> {
    if hex.len() < 2 || !hex.len().is_multiple_of(2) || hex.len() > 4096 {
        return None;
    }
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(chunk).ok()?;
        let b = u8::from_str_radix(s, 16).ok()?;
        bytes.push(if b == 0 { b' ' } else { b });
    }
    let decoded = String::from_utf8(bytes).ok()?;
    let trimmed = decoded.trim();
    if !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn parse_linux_audit_log(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }

        let mut raw_timestamp: Option<String> = None;
        let mut timestamp_utc: Option<String> = None;
        let mut record_number: Option<String> = None;
        if let Some(start) = line.find("msg=audit(") {
            if let Some(end) = line[start + 10..].find(')') {
                let inner = &line[start + 10..start + 10 + end];
                if let Some((epoch_str, serial)) = inner.split_once(':') {
                    raw_timestamp = Some(epoch_str.to_string());
                    record_number = Some(serial.to_string());
                    if let Ok(epoch) = epoch_str.parse::<f64>() {
                        timestamp_utc = epoch_to_utc(epoch);
                    }
                }
            }
        }

        let mut action: Option<String> = None;
        let mut pid: Option<String> = None;
        let mut uid: Option<String> = None;
        let mut auid: Option<String> = None;
        let mut session: Option<String> = None;
        let mut username: Option<String> = None;
        let mut program: Option<String> = None;
        let mut executable: Option<String> = None;
        let mut command: Option<String> = None;
        let mut src_address: Option<String> = None;
        let mut hostname: Option<String> = None;
        let mut result: Option<String> = None;

        // Parse both outer key=values and inner `msg='...'` key=values safely
        let mut pairs = parse_audit_kv_pairs(line);
        if let Some(inner_msg) = pairs
            .iter()
            .find(|(k, v)| *k == "msg" && !v.starts_with("audit("))
            .map(|(_, v)| v.clone())
        {
            for (k, v) in parse_audit_kv_pairs(&inner_msg) {
                pairs.push((
                    match k {
                        "op" => "op",
                        "acct" => "acct",
                        "exe" => "exe",
                        "hostname" => "hostname",
                        "addr" => "addr",
                        "res" => "res",
                        "cmd" => "cmd",
                        "unit" => "unit",
                        _ => "",
                    },
                    v,
                ));
            }
        }

        let mut execve_args: Vec<String> = Vec::new();
        for (key, value) in pairs {
            if value == "?" || value.is_empty() {
                continue;
            }
            match key {
                "type" => action = Some(value),
                "pid" => pid = Some(value),
                "uid" => uid = Some(value),
                "auid" => auid = Some(value),
                "ses" => session = Some(value),
                "acct" => username = Some(value),
                "comm" => program = Some(value),
                "exe" => executable = Some(value),
                "cmd" | "proctitle" => {
                    command = Some(decode_audit_hex_string(&value).unwrap_or(value));
                }
                "addr" => src_address = Some(value),
                "hostname" => hostname = Some(value),
                "res" | "result" => result = Some(value),
                "success" => {
                    if result.is_none() {
                        result = Some(if value == "yes" {
                            "success".to_string()
                        } else if value == "no" {
                            "failure".to_string()
                        } else {
                            value
                        });
                    }
                }
                "node" => {
                    if hostname.is_none() {
                        hostname = Some(value);
                    }
                }
                k if k.starts_with('a') && k[1..].bytes().all(|b| b.is_ascii_digit()) => {
                    execve_args.push(decode_audit_hex_string(&value).unwrap_or(value));
                }
                _ => {}
            }
        }
        if command.is_none() && !execve_args.is_empty() {
            command = Some(execve_args.join(" "));
        }

        let mut fields = Map::new();
        insert_opt_str(&mut fields, "raw_timestamp", raw_timestamp);
        insert_opt_str(&mut fields, "hostname", hostname);
        insert_opt_str(&mut fields, "program", program.clone());
        insert_opt_str(&mut fields, "pid", pid);
        insert_opt_str(&mut fields, "username", username.clone());
        insert_opt_str(&mut fields, "uid", uid);
        insert_opt_str(&mut fields, "auid", auid);
        insert_opt_str(&mut fields, "session", session);
        insert_opt_str(&mut fields, "src_address", src_address);
        insert_opt_str(&mut fields, "executable", executable.clone());
        insert_opt_str(&mut fields, "command", command);
        insert_opt_str(&mut fields, "action", action.clone());
        insert_opt_str(&mut fields, "result", result);
        insert_opt_str(&mut fields, "record_number", record_number);
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(line, MAX_MESSAGE_CHARS)),
        );

        let display_name = match (&action, &username, &executable, &program) {
            (Some(act), Some(user), _, _) => format!("{act} ({user})"),
            (Some(act), None, Some(exe), _) => format!("{act}: {exe}"),
            (Some(act), None, None, Some(prog)) => format!("{act}: {prog}"),
            (Some(act), None, None, None) => format!("{act} line {}", index + 1),
            _ => format!("{source_name} line {}", index + 1),
        };

        records.push(linux_record(
            "linux_audit_event",
            display_name,
            timestamp_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn parse_linux_syslog(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        let hdr = parse_syslog_header(line);
        let mut fields = Map::new();
        insert_opt_str(&mut fields, "raw_timestamp", hdr.raw_timestamp);
        insert_opt_str(&mut fields, "hostname", hdr.hostname);
        insert_opt_str(&mut fields, "facility", hdr.facility);
        insert_opt_str(&mut fields, "severity", hdr.severity);
        insert_opt_str(&mut fields, "program", hdr.program.clone());
        insert_opt_str(&mut fields, "pid", hdr.pid);
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(hdr.body, MAX_MESSAGE_CHARS)),
        );

        let display_name = match &hdr.program {
            Some(prog) => format!("{prog} ({source_name}:{})", index + 1),
            None => format!("{source_name} line {}", index + 1),
        };
        records.push(linux_record(
            "linux_syslog_event",
            display_name,
            hdr.timestamp_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

/// Parses SUSE `/var/log/zypp/history` pipe-delimited records:
/// `YYYY-MM-DD HH:MM:SS|action|name|version|arch|user@host|repo|...`
/// Note: Zypp timestamps have no timezone unless explicitly present, so UTC is
/// NEVER fabricated from bare local timestamps.
fn parse_zypp_history(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('|').collect();
        if cols.len() < 3 {
            continue;
        }
        let raw_ts = cols[0].trim();
        let ts_utc = normalize_rfc3339_utc(raw_ts);
        let action = cols[1].trim();
        let mut fields = Map::new();
        fields.insert(
            "raw_timestamp".to_string(),
            Value::String(raw_ts.to_string()),
        );
        fields.insert("action".to_string(), Value::String(action.to_string()));
        fields.insert("program".to_string(), Value::String("zypp".to_string()));
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(line, MAX_MESSAGE_CHARS)),
        );

        let display_name = if action == "command" {
            let user_host = cols.get(2).map(|s| s.trim()).unwrap_or("");
            let cmd = cols.get(3).map(|s| s.trim()).unwrap_or("");
            split_user_at_host(user_host, &mut fields);
            if !cmd.is_empty() {
                fields.insert("command".to_string(), Value::String(cmd.to_string()));
            }
            format!(
                "zypp command: {}",
                if cmd.is_empty() { user_host } else { cmd }
            )
        } else if action == "radd" || action == "rremove" {
            let repo = cols.get(2).map(|s| s.trim()).unwrap_or("");
            if !repo.is_empty() {
                fields.insert("repository".to_string(), Value::String(repo.to_string()));
            }
            format!("zypp {action}: {repo}")
        } else {
            let pkg = cols.get(2).map(|s| s.trim()).unwrap_or("");
            let ver = cols.get(3).map(|s| s.trim()).unwrap_or("");
            let arch = cols.get(4).map(|s| s.trim()).unwrap_or("");
            let user_host = cols.get(5).map(|s| s.trim()).unwrap_or("");
            let repo = cols.get(6).map(|s| s.trim()).unwrap_or("");
            if !pkg.is_empty() {
                fields.insert("package".to_string(), Value::String(pkg.to_string()));
            }
            if !ver.is_empty() {
                fields.insert("version".to_string(), Value::String(ver.to_string()));
            }
            if !arch.is_empty() {
                fields.insert("architecture".to_string(), Value::String(arch.to_string()));
            }
            split_user_at_host(user_host, &mut fields);
            if !repo.is_empty() {
                fields.insert("repository".to_string(), Value::String(repo.to_string()));
            }
            if ver.is_empty() {
                format!("{action} {pkg}")
            } else {
                format!("{action} {pkg} ({ver})")
            }
        };

        records.push(linux_record(
            "linux_package_event",
            display_name,
            ts_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn split_user_at_host(value: &str, fields: &mut Map<String, Value>) {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some((user, host)) = trimmed.split_once('@') {
        if !user.is_empty() {
            fields.insert("username".to_string(), Value::String(user.to_string()));
        }
        if !host.is_empty() {
            fields.insert("hostname".to_string(), Value::String(host.to_string()));
        }
    } else {
        fields.insert("username".to_string(), Value::String(trimmed.to_string()));
    }
}

fn parse_dpkg_log(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let raw_ts = format!("{} {}", parts[0], parts[1]);
        let ts_utc = normalize_rfc3339_utc(&raw_ts);
        let action = parts[2];
        if !matches!(
            action,
            "install" | "upgrade" | "remove" | "purge" | "configure"
        ) {
            continue;
        }
        let (pkg, arch) = parts[3]
            .split_once(':')
            .map(|(p, a)| (p, Some(a)))
            .unwrap_or((parts[3], None));
        let version = parts
            .get(5)
            .filter(|v| **v != "<none>")
            .or_else(|| parts.get(4).filter(|v| **v != "<none>"))
            .copied();

        let mut fields = Map::new();
        fields.insert("raw_timestamp".to_string(), Value::String(raw_ts));
        fields.insert("program".to_string(), Value::String("dpkg".to_string()));
        fields.insert("action".to_string(), Value::String(action.to_string()));
        fields.insert("package".to_string(), Value::String(pkg.to_string()));
        insert_opt_str(&mut fields, "version", version.map(str::to_string));
        insert_opt_str(&mut fields, "architecture", arch.map(str::to_string));
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(line, MAX_MESSAGE_CHARS)),
        );

        records.push(linux_record(
            "linux_package_event",
            format!("dpkg {action} {pkg}"),
            ts_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn parse_apt_history(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    let mut start_line = 1_usize;
    let mut raw_ts: Option<String> = None;
    let mut command: Option<String> = None;
    let mut username: Option<String> = None;
    let mut action: Option<String> = None;
    let mut details: Vec<String> = Vec::new();

    let flush = |records: &mut Vec<DerivedRecord>,
                 start_line: usize,
                 raw_ts: &mut Option<String>,
                 command: &mut Option<String>,
                 username: &mut Option<String>,
                 action: &mut Option<String>,
                 details: &mut Vec<String>| {
        if raw_ts.is_none() && command.is_none() && details.is_empty() {
            return;
        }
        let ts_utc = raw_ts.as_deref().and_then(normalize_rfc3339_utc);
        let msg = details.join(" | ");
        let act = action
            .take()
            .unwrap_or_else(|| "apt_transaction".to_string());
        let mut fields = Map::new();
        insert_opt_str(&mut fields, "raw_timestamp", raw_ts.take());
        fields.insert("program".to_string(), Value::String("apt".to_string()));
        fields.insert("action".to_string(), Value::String(act.clone()));
        insert_opt_str(&mut fields, "username", username.take());
        insert_opt_str(&mut fields, "command", command.take());
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(start_line));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(&msg, MAX_MESSAGE_CHARS)),
        );
        details.clear();
        records.push(linux_record(
            "linux_package_event",
            format!("apt {act}"),
            ts_utc,
            Value::Object(fields),
        ));
    };

    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() {
            flush(
                &mut records,
                start_line,
                &mut raw_ts,
                &mut command,
                &mut username,
                &mut action,
                &mut details,
            );
            continue;
        }
        if let Some(v) = line.strip_prefix("Start-Date:") {
            flush(
                &mut records,
                start_line,
                &mut raw_ts,
                &mut command,
                &mut username,
                &mut action,
                &mut details,
            );
            start_line = index + 1;
            raw_ts = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Commandline:") {
            command = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Requested-By:") {
            username = v.split_whitespace().next().map(str::to_string);
        } else if let Some(v) = line.strip_prefix("Install:") {
            action = Some("install".to_string());
            details.push(format!("Install: {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("Upgrade:") {
            action = Some("upgrade".to_string());
            details.push(format!("Upgrade: {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("Remove:") {
            action = Some("remove".to_string());
            details.push(format!("Remove: {}", v.trim()));
        } else if let Some(v) = line.strip_prefix("Purge:") {
            action = Some("purge".to_string());
            details.push(format!("Purge: {}", v.trim()));
        }
    }
    if records.len() < cap {
        flush(
            &mut records,
            start_line,
            &mut raw_ts,
            &mut command,
            &mut username,
            &mut action,
            &mut details,
        );
    }
    Ok(records)
}

fn parse_yum_dnf_log(text: &str, source_name: &str, cap: usize) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    let default_prog = if source_name.to_ascii_lowercase().starts_with("dnf") {
        "dnf"
    } else {
        "yum"
    };
    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let hdr = parse_syslog_header(line);
        let body = hdr.body;
        let mut action = None;
        let mut package = None;
        for (marker, act) in [
            ("Installed: ", "install"),
            ("Updated: ", "upgrade"),
            ("Upgraded: ", "upgrade"),
            ("Erased: ", "remove"),
            ("Removed: ", "remove"),
            ("Reinstalled: ", "reinstall"),
            ("Downgraded: ", "downgrade"),
        ] {
            if let Some(pos) = body.find(marker) {
                action = Some(act.to_string());
                package = body[pos + marker.len()..]
                    .split_whitespace()
                    .next()
                    .map(str::to_string);
                break;
            }
        }
        if action.is_none() {
            continue;
        }
        let mut fields = Map::new();
        insert_opt_str(&mut fields, "raw_timestamp", hdr.raw_timestamp);
        fields.insert(
            "program".to_string(),
            Value::String(default_prog.to_string()),
        );
        insert_opt_str(&mut fields, "severity", hdr.severity);
        insert_opt_str(&mut fields, "action", action.clone());
        insert_opt_str(&mut fields, "package", package.clone());
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(body, MAX_MESSAGE_CHARS)),
        );
        let display_name = match (&action, &package) {
            (Some(a), Some(p)) => format!("{default_prog} {a} {p}"),
            (Some(a), None) => format!("{default_prog} {a}"),
            _ => format!("{source_name} line {}", index + 1),
        };
        records.push(linux_record(
            "linux_package_event",
            display_name,
            hdr.timestamp_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn infer_account_from_home_path(logical_path: &str) -> Option<String> {
    let norm = logical_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    for (idx, seg) in parts.iter().enumerate() {
        if seg.eq_ignore_ascii_case("home") {
            if let Some(user) = parts.get(idx + 1) {
                if !user.starts_with('.') {
                    return Some((*user).to_string());
                }
            }
        }
        if seg.eq_ignore_ascii_case("root")
            && parts.get(idx + 1).is_some_and(|next| next.starts_with('.'))
        {
            return Some("root".to_string());
        }
    }
    None
}

fn parse_bash_history(
    text: &str,
    logical_path: &str,
    source_name: &str,
    cap: usize,
) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    let account = infer_account_from_home_path(logical_path);
    let mut pending_epoch: Option<(String, Option<String>)> = None;

    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let trimmed = rest.trim();
            if (9..=11).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let utc = trimmed.parse::<f64>().ok().and_then(epoch_to_utc);
                pending_epoch = Some((line.to_string(), utc));
                continue;
            }
        }

        let (raw_ts, ts_utc) = pending_epoch
            .take()
            .map(|(raw, utc)| (Some(raw), utc))
            .unwrap_or((None, None));
        let mut fields = Map::new();
        // Shell history is command-shaped like cron/startup entries: withhold
        // structured secret values in the normalized copy (the source entry
        // remains the unaltered evidence).
        let safe_line = sanitize_command_secrets(line, &mut fields, "history_secret");
        insert_opt_str(&mut fields, "raw_timestamp", raw_ts);
        insert_opt_str(&mut fields, "username", account.clone());
        fields.insert("program".to_string(), Value::String("bash".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String("shell_command".to_string()),
        );
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(&safe_line, MAX_MESSAGE_CHARS)),
        );
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(&safe_line, MAX_MESSAGE_CHARS)),
        );
        records.push(linux_record(
            "linux_shell_history",
            bounded_str(&safe_line, 120),
            ts_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn parse_zsh_history(
    text: &str,
    logical_path: &str,
    source_name: &str,
    cap: usize,
) -> Result<Vec<DerivedRecord>> {
    let mut records = Vec::new();
    let account = infer_account_from_home_path(logical_path);

    for (index, raw_line) in text.lines().enumerate() {
        if index % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }

        let mut raw_ts: Option<String> = None;
        let mut ts_utc: Option<String> = None;
        let mut command = line;
        if let Some(after_prefix) = line.strip_prefix(": ") {
            if let Some((meta, cmd)) = after_prefix.split_once(';') {
                if let Some((epoch_str, _elapsed)) = meta.split_once(':') {
                    let epoch_trim = epoch_str.trim();
                    if (9..=11).contains(&epoch_trim.len())
                        && epoch_trim.bytes().all(|b| b.is_ascii_digit())
                    {
                        raw_ts = Some(epoch_trim.to_string());
                        ts_utc = epoch_trim.parse::<f64>().ok().and_then(epoch_to_utc);
                        command = cmd;
                    }
                }
            }
        }

        let mut fields = Map::new();
        let safe_command = sanitize_command_secrets(command, &mut fields, "history_secret");
        insert_opt_str(&mut fields, "raw_timestamp", raw_ts);
        insert_opt_str(&mut fields, "username", account.clone());
        fields.insert("program".to_string(), Value::String("zsh".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String("shell_command".to_string()),
        );
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(&safe_command, MAX_MESSAGE_CHARS)),
        );
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(&safe_command, MAX_MESSAGE_CHARS)),
        );
        records.push(linux_record(
            "linux_shell_history",
            bounded_str(&safe_command, 120),
            ts_utc,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn looks_like_ip_literal(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| c == '[' || c == ']' || c == ',' || c == ';');
    trimmed.parse::<std::net::IpAddr>().is_ok()
}

fn is_sensitive_linux_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.contains("secret")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("token")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("access_key")
        || lower.contains("private_key")
        || lower.contains("credential")
        || lower.contains("recovery_key")
        || lower.starts_with("aws_")
        || lower.contains("client_secret")
        || lower.contains("bearer")
}

fn withheld_secret_value(raw: &str) -> Value {
    json!({
        "value_withheld": true,
        "value_present": !raw.is_empty()
    })
}

/// Splits a command string on whitespace outside single/double quotes,
/// keeping the quote characters in each token. A quoted multi-word value
/// (for example `"two word secret"`) therefore stays a single token, so a
/// following-token redaction cannot leak its later words.
fn split_command_tokens(command: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut has_token = false;
    for ch in command.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        if ch == '\\' && !in_single {
            current.push(ch);
            escaped = true;
            has_token = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
            has_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
            has_token = true;
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if has_token {
                tokens.push(std::mem::take(&mut current));
                has_token = false;
            }
            continue;
        }
        current.push(ch);
        has_token = true;
    }
    if has_token {
        tokens.push(current);
    }
    tokens
}

fn unquote_command_value(value: &str) -> &str {
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0]
    {
        &value[1..value.len() - 1]
    } else {
        value.trim_matches(|c| c == '"' || c == '\'')
    }
}

/// Bounds a derived metadata field name so an over-long source token cannot
/// create an unbounded JSON key in persisted rows.
fn bounded_field_key(key: &str, max_chars: usize) -> String {
    key.chars().take(max_chars).collect()
}

/// Redacts inline `KEY=VALUE` or `--password=...` / `--token=...` fragments inside
/// command lines when `KEY` matches `is_sensitive_linux_key`, recording the withheld
/// hash object in `fields` while keeping non-secret command tokens intact.
/// Tokenization is quote-aware, sensitive long flags with a separate value
/// (`--client-secret value`), `Authorization:` headers, and passwords embedded
/// in URL userinfo are withheld as whole values.
fn sanitize_command_secrets(
    command: &str,
    fields: &mut Map<String, Value>,
    key_prefix: &str,
) -> String {
    sanitize_command_secret_tokens(split_command_tokens(command), fields, key_prefix)
}

fn sanitize_command_secret_tokens(
    tokens: Vec<String>,
    fields: &mut Map<String, Value>,
    key_prefix: &str,
) -> String {
    let mut out_tokens = Vec::new();
    let mut redact_next_flag: Option<String> = None;
    for (idx, token) in tokens.iter().enumerate() {
        if let Some(flag_name) = redact_next_flag.take() {
            let unquoted = unquote_command_value(token);
            fields.insert(
                format!("{key_prefix}_{idx}_{flag_name}"),
                withheld_secret_value(unquoted),
            );
            out_tokens.push("[WITHHELD_SECRET]".to_string());
            continue;
        }
        let lower_tok = token.to_ascii_lowercase();
        if lower_tok.contains("authorization:") {
            let unquoted = unquote_command_value(token);
            fields.insert(
                format!("{key_prefix}_{idx}_authorization"),
                withheld_secret_value(unquoted),
            );
            out_tokens.push("[WITHHELD_SECRET]".to_string());
            continue;
        }
        if let Some(redacted) = redact_url_userinfo_password(token, fields, key_prefix, idx) {
            out_tokens.push(redacted);
            continue;
        }
        if !lower_tok.contains('=') {
            if let Some(flag) = lower_tok.strip_prefix("--") {
                let normalized_flag = flag.replace('-', "_");
                if is_sensitive_linux_key(&normalized_flag) {
                    redact_next_flag = Some(bounded_field_key(&normalized_flag, 64));
                    out_tokens.push(token.clone());
                    continue;
                }
            }
        }
        if let Some((lhs, rhs)) = token.split_once('=') {
            let clean_key = lhs
                .trim_start_matches("export")
                .trim()
                .trim_start_matches('-')
                .trim_start_matches(['"', '\'']);
            if !clean_key.is_empty() && is_sensitive_linux_key(clean_key) {
                let unquoted = unquote_command_value(rhs);
                let field_key = format!(
                    "{key_prefix}_{}",
                    bounded_field_key(
                        &clean_key
                            .chars()
                            .map(|c| if c.is_ascii_alphanumeric() {
                                c.to_ascii_lowercase()
                            } else {
                                '_'
                            })
                            .collect::<String>(),
                        64,
                    )
                );
                fields.insert(field_key, withheld_secret_value(unquoted));
                let rhs_bytes = rhs.as_bytes();
                if rhs_bytes.len() >= 2
                    && (rhs_bytes[0] == b'"' || rhs_bytes[0] == b'\'')
                    && rhs_bytes[rhs_bytes.len() - 1] == rhs_bytes[0]
                {
                    out_tokens.push(format!(
                        "{lhs}={}[WITHHELD_SECRET]{}",
                        rhs_bytes[0] as char, rhs_bytes[0] as char
                    ));
                } else {
                    out_tokens.push(format!("{lhs}=[WITHHELD_SECRET]"));
                }
                continue;
            }
        }
        out_tokens.push(token.clone());
    }
    out_tokens.join(" ")
}

/// Withholds the password in `scheme://user:password@host` URL tokens while
/// keeping the scheme, username, and host visible for triage.
fn redact_url_userinfo_password(
    token: &str,
    fields: &mut Map<String, Value>,
    key_prefix: &str,
    idx: usize,
) -> Option<String> {
    let scheme_end = token.find("://")? + 3;
    // The authority (userinfo@host) ends at the first path/query/fragment
    // delimiter; a port colon or a path '@' is not password material.
    let authority_end = token[scheme_end..]
        .find(['/', '?', '#'])
        .map(|offset| scheme_end + offset)
        .unwrap_or(token.len());
    let authority = &token[scheme_end..authority_end];
    let at_offset = authority.find('@')?;
    let userinfo = &authority[..at_offset];
    let colon_offset = userinfo.find(':')?;
    let password = &userinfo[colon_offset + 1..];
    if password.is_empty() {
        return None;
    }
    fields.insert(
        format!("{key_prefix}_{idx}_url_password"),
        withheld_secret_value(password),
    );
    let password_start = scheme_end + colon_offset + 1;
    let password_end = scheme_end + at_offset;
    Some(format!(
        "{}[WITHHELD_SECRET]{}",
        &token[..password_start],
        &token[password_end..]
    ))
}

/// Returns the byte offset where the `token_index`-th (0-based)
/// whitespace-delimited token starts, without substring matching.
fn token_byte_start(line: &str, token_index: usize) -> Option<usize> {
    let mut seen = 0_usize;
    let mut in_token = false;
    for (offset, ch) in line.char_indices() {
        if ch.is_whitespace() {
            in_token = false;
        } else if !in_token {
            if seen == token_index {
                return Some(offset);
            }
            seen += 1;
            in_token = true;
        }
    }
    None
}

/// Joins systemd continuation lines (a trailing `\` continues the logical
/// line) so multi-line `ExecStart=`/`Environment=` values are not truncated
/// at the first physical line.
fn logical_unit_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending: Option<String> = None;
    for raw in text.lines() {
        let piece = match pending.take() {
            Some(prefix) => format!("{prefix}{}", raw.trim_start()),
            None => raw.to_string(),
        };
        if let Some(stripped) = piece.trim_end().strip_suffix('\\') {
            pending = Some(format!("{} ", stripped.trim_end()));
        } else {
            lines.push(piece);
        }
    }
    if let Some(last) = pending {
        lines.push(last);
    }
    lines
}

fn parse_systemd_service(
    text: &str,
    _logical_path: &str,
    source_name: &str,
) -> Result<Vec<DerivedRecord>> {
    super::progress::check_cancellation()?;
    let mut section = String::new();
    let mut description: Option<String> = None;
    let mut service_type: Option<String> = None;
    let mut username: Option<String> = None;
    let mut group_name: Option<String> = None;
    let mut working_dir: Option<String> = None;
    let mut restart: Option<String> = None;
    let mut wanted_by: Vec<String> = Vec::new();
    let mut exec_starts: Vec<String> = Vec::new();
    let mut exec_start_pre: Vec<String> = Vec::new();
    let mut env_keys: Vec<String> = Vec::new();
    let mut fields = Map::new();

    for (line_idx, raw_line) in logical_unit_lines(text).iter().enumerate() {
        if line_idx % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            // An empty assignment resets the accumulated list/scalar in
            // systemd semantics (the common ExecStart= reset pattern);
            // ignoring it would resurrect superseded commands.
            match (section.as_str(), key) {
                ("unit", "Description") => description = None,
                ("service", "Type") => service_type = None,
                ("service", "User") => username = None,
                ("service", "Group") => group_name = None,
                ("service", "WorkingDirectory") => working_dir = None,
                ("service", "Restart") => restart = None,
                ("service", "ExecStart") => {
                    exec_starts.clear();
                    fields.retain(|field_key, _| !field_key.starts_with("exec_secret"));
                }
                ("service", "ExecStartPre") => {
                    exec_start_pre.clear();
                    fields.retain(|field_key, _| !field_key.starts_with("exec_pre_secret"));
                }
                ("service", "Environment") => {
                    env_keys.clear();
                    fields.retain(|field_key, _| !field_key.starts_with("env_"));
                }
                ("install", "WantedBy") => wanted_by.clear(),
                _ => {}
            }
            continue;
        }
        match (section.as_str(), key) {
            ("unit", "Description") => description = Some(bounded_str(val, 256)),
            ("service", "Type") => service_type = Some(bounded_str(val, 64)),
            ("service", "User") => username = Some(bounded_str(val, 128)),
            ("service", "Group") => group_name = Some(bounded_str(val, 128)),
            ("service", "WorkingDirectory") => working_dir = Some(bounded_str(val, 256)),
            ("service", "Restart") => restart = Some(bounded_str(val, 64)),
            ("service", "ExecStart") => {
                exec_starts.push(sanitize_command_secrets(val, &mut fields, "exec_secret"));
            }
            ("service", "ExecStartPre") => {
                exec_start_pre.push(sanitize_command_secrets(
                    val,
                    &mut fields,
                    "exec_pre_secret",
                ));
            }
            ("service", "Environment") => {
                for pair in split_command_tokens(val) {
                    let unquoted = unquote_command_value(&pair);
                    if let Some((ek, ev)) = unquoted.split_once('=') {
                        let clean_ek = ek.trim();
                        let bounded_ek = bounded_str(clean_ek, 128);
                        if !env_keys.contains(&bounded_ek) {
                            env_keys.push(bounded_ek);
                        }
                        if is_sensitive_linux_key(clean_ek) {
                            fields.insert(
                                format!(
                                    "env_{}",
                                    bounded_field_key(&clean_ek.to_ascii_lowercase(), 64)
                                ),
                                withheld_secret_value(ev),
                            );
                        }
                    }
                }
            }
            ("install", "WantedBy") => wanted_by.push(bounded_str(val, 128)),
            _ => {}
        }
    }

    if description.is_none() && exec_starts.is_empty() && service_type.is_none() {
        return Ok(Vec::new());
    }

    let exec_joined = exec_starts.join(" ; ");
    let executable = exec_starts
        .first()
        .and_then(|cmd| cmd.split_whitespace().next())
        .map(|s| s.trim_start_matches(['-', '@', '+', '!', ':']).to_string());

    fields.insert(
        "program".to_string(),
        Value::String(source_name.to_string()),
    );
    fields.insert(
        "action".to_string(),
        Value::String("systemd_service_unit".to_string()),
    );
    insert_opt_str(&mut fields, "description", description.clone());
    insert_opt_str(&mut fields, "service_type", service_type.clone());
    insert_opt_str(&mut fields, "username", username);
    insert_opt_str(&mut fields, "group_name", group_name);
    insert_opt_str(&mut fields, "working_directory", working_dir);
    insert_opt_str(&mut fields, "restart", restart);
    insert_opt_str(&mut fields, "executable", executable);
    if !exec_joined.is_empty() {
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(&exec_joined, MAX_MESSAGE_CHARS)),
        );
    }
    if !exec_start_pre.is_empty() {
        fields.insert(
            "exec_start_pre".to_string(),
            Value::String(bounded_str(&exec_start_pre.join(" ; "), 512)),
        );
    }
    if !wanted_by.is_empty() {
        fields.insert(
            "wanted_by".to_string(),
            Value::String(bounded_str(&wanted_by.join(","), 1024)),
        );
    }
    if !env_keys.is_empty() {
        fields.insert(
            "environment_keys".to_string(),
            Value::String(bounded_str(&env_keys.join(","), 1024)),
        );
    }
    fields.insert(
        "source_log".to_string(),
        Value::String(source_name.to_string()),
    );
    let summary = match (&description, exec_joined.is_empty()) {
        (Some(desc), false) => format!("{desc} — ExecStart={exec_joined}"),
        (Some(desc), true) => desc.clone(),
        (None, false) => format!("ExecStart={exec_joined}"),
        (None, true) => source_name.to_string(),
    };
    fields.insert(
        "message".to_string(),
        Value::String(bounded_str(&summary, MAX_MESSAGE_CHARS)),
    );

    Ok(vec![linux_record(
        "linux_service_unit",
        source_name.to_string(),
        None,
        Value::Object(fields),
    )])
}

fn parse_linux_scheduled_task(
    text: &str,
    logical_path: &str,
    source_name: &str,
    cap: usize,
) -> Result<Vec<DerivedRecord>> {
    super::progress::check_cancellation()?;
    let lower_path = logical_path.replace('\\', "/").to_ascii_lowercase();
    let lower_name = source_name.to_ascii_lowercase();

    // 1. Systemd .timer unit
    if lower_name.ends_with(".timer") {
        let mut section = String::new();
        let mut description: Option<String> = None;
        let mut schedules: Vec<String> = Vec::new();
        let mut target_unit: Option<String> = None;
        let mut persistent: Option<String> = None;
        for (line_idx, raw_line) in logical_unit_lines(text).iter().enumerate() {
            if line_idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                match (section.as_str(), key) {
                    ("unit", "Description") => description = None,
                    (
                        "timer",
                        "OnCalendar" | "OnBootSec" | "OnUnitActiveSec" | "OnStartupSec"
                        | "OnActiveSec",
                    ) => schedules.clear(),
                    ("timer", "Unit") => target_unit = None,
                    ("timer", "Persistent") => persistent = None,
                    _ => {}
                }
                continue;
            }
            match (section.as_str(), key) {
                ("unit", "Description") => description = Some(bounded_str(val, 256)),
                (
                    "timer",
                    "OnCalendar" | "OnBootSec" | "OnUnitActiveSec" | "OnStartupSec" | "OnActiveSec",
                ) => {
                    schedules.push(format!("{key}={}", bounded_str(val, 128)));
                }
                ("timer", "Unit") => target_unit = Some(bounded_str(val, 128)),
                ("timer", "Persistent") => persistent = Some(bounded_str(val, 32)),
                _ => {}
            }
        }
        if schedules.is_empty() && description.is_none() && target_unit.is_none() {
            return Ok(Vec::new());
        }
        let target = target_unit.unwrap_or_else(|| {
            source_name
                .strip_suffix(".timer")
                .map(|b| format!("{b}.service"))
                .unwrap_or_else(|| source_name.to_string())
        });
        let sched = if schedules.is_empty() {
            "systemd_timer".to_string()
        } else {
            schedules.join("; ")
        };
        let mut fields = Map::new();
        fields.insert(
            "program".to_string(),
            Value::String("systemd-timer".to_string()),
        );
        fields.insert(
            "action".to_string(),
            Value::String("systemd_timer".to_string()),
        );
        fields.insert(
            "schedule".to_string(),
            Value::String(bounded_str(&sched, 256)),
        );
        fields.insert("command".to_string(), Value::String(target.clone()));
        insert_opt_str(&mut fields, "description", description);
        insert_opt_str(&mut fields, "persistent", persistent);
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(
                &format!("{source_name} ({sched}) -> {target}"),
                MAX_MESSAGE_CHARS,
            )),
        );
        return Ok(vec![linux_record(
            "linux_scheduled_task",
            source_name.to_string(),
            None,
            Value::Object(fields),
        )]);
    }

    // 2. Periodic script directories: /etc/cron.{hourly,daily,weekly,monthly}/*
    for period in ["cron.hourly", "cron.daily", "cron.weekly", "cron.monthly"] {
        if lower_path.contains(&format!("/etc/{period}/")) {
            let mut fields = Map::new();
            fields.insert("program".to_string(), Value::String("cron".to_string()));
            fields.insert(
                "action".to_string(),
                Value::String("periodic_cron_script".to_string()),
            );
            fields.insert("schedule".to_string(), Value::String(period.to_string()));
            fields.insert("username".to_string(), Value::String("root".to_string()));
            fields.insert(
                "executable".to_string(),
                Value::String(logical_path.to_string()),
            );
            fields.insert(
                "command".to_string(),
                Value::String(logical_path.to_string()),
            );
            fields.insert(
                "source_log".to_string(),
                Value::String(source_name.to_string()),
            );
            fields.insert(
                "message".to_string(),
                Value::String(format!("Periodic {period} script {logical_path}")),
            );
            return Ok(vec![linux_record(
                "linux_scheduled_task",
                format!("{period}/{source_name}"),
                None,
                Value::Object(fields),
            )]);
        }
    }

    // 3. /etc/anacrontab, /etc/crontab, /etc/cron.d/*, or /var/spool/cron/[crontabs/]<user>
    let is_anacron = lower_name == "anacrontab";
    let is_user_spool = lower_path.contains("/var/spool/cron/");
    let mut records = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        if idx % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Skip environment variable assignments at top of crontabs (e.g. SHELL=/bin/sh, PATH=...)
        if let Some((lhs, _)) = line.split_once('=') {
            if !lhs.is_empty()
                && lhs
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                continue;
            }
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        let (schedule, username, raw_cmd) = if is_anacron {
            if tokens.len() < 4 {
                continue;
            }
            let sched = format!("every {}d (delay {}m)", tokens[0], tokens[1]);
            // The command starts at the fourth whitespace-delimited token.
            // Locating it by substring search is wrong when that token text
            // recurs later in the command (e.g. `nightly nightly --run nightly`).
            let cmd_start = token_byte_start(line, 3)
                .map(|offset| &line[offset..])
                .unwrap_or(tokens[3]);
            (sched, "root".to_string(), cmd_start.to_string())
        } else if tokens[0].starts_with('@') {
            if is_user_spool {
                if tokens.len() < 2 {
                    continue;
                }
                let rest = line[tokens[0].len()..].trim().to_string();
                (tokens[0].to_string(), source_name.to_string(), rest)
            } else {
                if tokens.len() < 3 {
                    continue;
                }
                let after_sched = line[tokens[0].len()..].trim_start();
                let rest = after_sched[tokens[1].len()..].trim().to_string();
                (tokens[0].to_string(), tokens[1].to_string(), rest)
            }
        } else if is_user_spool {
            if tokens.len() < 6 {
                continue;
            }
            let sched = tokens[..5].join(" ");
            let cmd = tokens[5..].join(" ");
            (sched, source_name.to_string(), cmd)
        } else {
            if tokens.len() < 7 {
                continue;
            }
            let sched = tokens[..5].join(" ");
            let user = tokens[5].to_string();
            let cmd = tokens[6..].join(" ");
            (sched, user, cmd)
        };

        let mut fields = Map::new();
        let safe_cmd = sanitize_command_secrets(&raw_cmd, &mut fields, "cron_secret");
        fields.insert("program".to_string(), Value::String("cron".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String(if is_anacron {
                "anacron_job".to_string()
            } else {
                "cron_job".to_string()
            }),
        );
        fields.insert("schedule".to_string(), Value::String(schedule.clone()));
        fields.insert("username".to_string(), Value::String(username.clone()));
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(&safe_cmd, MAX_MESSAGE_CHARS)),
        );
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(idx + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(
                &format!("[{schedule}] user={username} cmd={safe_cmd}"),
                MAX_MESSAGE_CHARS,
            )),
        );
        records.push(linux_record(
            "linux_scheduled_task",
            bounded_str(&format!("{username}: {safe_cmd}"), 120),
            None,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn parse_linux_persistence(
    text: &str,
    logical_path: &str,
    source_name: &str,
    cap: usize,
) -> Result<Vec<DerivedRecord>> {
    super::progress::check_cancellation()?;
    let lower_name = source_name.to_ascii_lowercase();
    let lower_path = logical_path.replace('\\', "/").to_ascii_lowercase();
    let account = infer_account_from_home_path(logical_path);
    let mut records = Vec::new();

    // 1. SSH authorized_keys / authorized_keys2 (public keys only; hash key blob)
    if lower_name == "authorized_keys" || lower_name == "authorized_keys2" {
        const KEY_TYPES: &[&str] = &[
            "ssh-ed25519",
            "ssh-rsa",
            "ssh-dss",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "sk-ssh-ed25519@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
        ];
        for (idx, raw_line) in text.lines().enumerate() {
            if idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            if records.len() >= cap {
                break;
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let Some(kt_pos) = tokens.iter().position(|t| KEY_TYPES.contains(t)) else {
                continue;
            };
            let key_type = tokens[kt_pos];
            let Some(&key_blob) = tokens.get(kt_pos + 1) else {
                continue;
            };
            let comment = if tokens.len() > kt_pos + 2 {
                Some(tokens[kt_pos + 2..].join(" "))
            } else {
                None
            };
            let has_options = kt_pos > 0;
            let key_sha256 = sha256_hex(key_blob.as_bytes());
            let mut fields = Map::new();
            insert_opt_str(&mut fields, "username", account.clone());
            fields.insert("program".to_string(), Value::String("sshd".to_string()));
            fields.insert(
                "action".to_string(),
                Value::String("ssh_authorized_key".to_string()),
            );
            fields.insert("key_type".to_string(), Value::String(key_type.to_string()));
            fields.insert(
                "public_key_sha256".to_string(),
                Value::String(key_sha256.clone()),
            );
            fields.insert("has_key_options".to_string(), Value::Bool(has_options));
            insert_opt_str(
                &mut fields,
                "key_comment",
                comment.clone().map(|c| bounded_str(&c, 256)),
            );
            fields.insert(
                "source_log".to_string(),
                Value::String(source_name.to_string()),
            );
            fields.insert("line_number".to_string(), json!(idx + 1));
            let msg = format!(
                "{key_type} comment={} sha256={}",
                comment.as_deref().unwrap_or("-"),
                &key_sha256[..16]
            );
            fields.insert("message".to_string(), Value::String(bounded_str(&msg, 512)));
            records.push(linux_record(
                "linux_persistence_entry",
                format!(
                    "SSH authorized key ({})",
                    bounded_str(comment.as_deref().unwrap_or(key_type), 120)
                ),
                None,
                Value::Object(fields),
            ));
        }
        return Ok(records);
    }

    // 2. /etc/ld.so.preload
    if lower_name == "ld.so.preload" {
        for (idx, raw_line) in text.lines().enumerate() {
            if idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            for lib in line.split_whitespace() {
                if records.len() >= cap {
                    break;
                }
                let mut fields = Map::new();
                fields.insert("program".to_string(), Value::String("ld.so".to_string()));
                fields.insert(
                    "action".to_string(),
                    Value::String("ld_so_preload".to_string()),
                );
                fields.insert(
                    "executable".to_string(),
                    Value::String(bounded_str(lib, 512)),
                );
                fields.insert("command".to_string(), Value::String(bounded_str(lib, 512)));
                fields.insert(
                    "source_log".to_string(),
                    Value::String(source_name.to_string()),
                );
                fields.insert("line_number".to_string(), json!(idx + 1));
                fields.insert(
                    "message".to_string(),
                    Value::String(format!(
                        "Preloaded shared object: {}",
                        bounded_str(lib, 512)
                    )),
                );
                records.push(linux_record(
                    "linux_persistence_entry",
                    format!("ld.so.preload: {}", bounded_str(lib, 120)),
                    None,
                    Value::Object(fields),
                ));
            }
        }
        return Ok(records);
    }

    // 3. /etc/sudoers and /etc/sudoers.d/*
    if lower_name == "sudoers" || lower_path.contains("/etc/sudoers.d/") {
        for (idx, raw_line) in text.lines().enumerate() {
            if idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            if records.len() >= cap {
                break;
            }
            let line = raw_line.trim();
            // `#include`/`#includedir` are sudoers directives, not comments.
            let is_include = line.starts_with("@include")
                || line.starts_with("#include")
                || line.starts_with("@includedir")
                || line.starts_with("#includedir");
            if line.is_empty()
                || (!is_include && line.starts_with('#'))
                || line.starts_with("Defaults")
                || line.starts_with("Host_Alias")
                || line.starts_with("User_Alias")
                || line.starts_with("Cmnd_Alias")
                || line.starts_with("Runas_Alias")
            {
                continue;
            }
            let mut fields = Map::new();
            let safe_line = sanitize_command_secrets(line, &mut fields, "sudoers_secret");
            fields.insert("program".to_string(), Value::String("sudo".to_string()));
            if is_include {
                fields.insert(
                    "action".to_string(),
                    Value::String("sudoers_include".to_string()),
                );
            } else {
                let subject = line
                    .split_whitespace()
                    .next()
                    .unwrap_or("sudoers")
                    .to_string();
                fields.insert(
                    "action".to_string(),
                    Value::String("sudoers_rule".to_string()),
                );
                fields.insert(
                    "username".to_string(),
                    Value::String(bounded_str(&subject, 128)),
                );
            }
            fields.insert(
                "command".to_string(),
                Value::String(bounded_str(&safe_line, MAX_MESSAGE_CHARS)),
            );
            fields.insert(
                "source_log".to_string(),
                Value::String(source_name.to_string()),
            );
            fields.insert("line_number".to_string(), json!(idx + 1));
            fields.insert(
                "message".to_string(),
                Value::String(bounded_str(&safe_line, MAX_MESSAGE_CHARS)),
            );
            records.push(linux_record(
                "linux_persistence_entry",
                format!("sudoers: {}", bounded_str(&safe_line, 100)),
                None,
                Value::Object(fields),
            ));
        }
        return Ok(records);
    }

    // 4. rc.local and shell startup files (.bashrc, .profile, /etc/profile, /etc/profile.d/*.sh)
    let action_label = if lower_name == "rc.local" {
        "rc_local_command"
    } else {
        "shell_startup_entry"
    };
    for (idx, raw_line) in text.lines().enumerate() {
        if idx % 2048 == 0 {
            super::progress::check_cancellation()?;
        }
        if records.len() >= cap {
            break;
        }
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || matches!(
                line,
                "exit 0" | "fi" | "done" | "esac" | "then" | "else" | "{" | "}"
            )
        {
            continue;
        }
        let mut fields = Map::new();
        let safe_cmd = sanitize_command_secrets(line, &mut fields, "startup_secret");
        insert_opt_str(&mut fields, "username", account.clone());
        fields.insert("program".to_string(), Value::String("sh".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String(action_label.to_string()),
        );
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(&safe_cmd, MAX_MESSAGE_CHARS)),
        );
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(idx + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(&safe_cmd, MAX_MESSAGE_CHARS)),
        );
        records.push(linux_record(
            "linux_persistence_entry",
            bounded_str(&format!("{source_name}: {safe_cmd}"), 120),
            None,
            Value::Object(fields),
        ));
    }
    Ok(records)
}

fn parse_linux_container(
    text: &str,
    logical_path: &str,
    source_name: &str,
) -> Result<Vec<DerivedRecord>> {
    super::progress::check_cancellation()?;
    let lower_name = source_name.to_ascii_lowercase();
    let lower_path = logical_path.replace('\\', "/").to_ascii_lowercase();

    // 1. Docker /var/lib/docker/containers/<id>/config.v2.json
    if lower_name == "config.v2.json" {
        let doc: Value =
            serde_json::from_str(text).context("parsing Docker container config.v2.json")?;
        let container_id = doc
            .get("ID")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let short_id: String = container_id.chars().take(12).collect();
        let container_name = doc
            .get("Name")
            .and_then(Value::as_str)
            .map(|s| s.trim_start_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let created_raw = doc
            .get("Created")
            .and_then(Value::as_str)
            .map(str::to_string);
        let ts_utc = created_raw.as_deref().and_then(normalize_rfc3339_utc);
        let cfg = doc.get("Config").unwrap_or(&Value::Null);
        let image = cfg
            .get("Image")
            .or_else(|| doc.get("Image"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let hostname = cfg
            .get("Hostname")
            .and_then(Value::as_str)
            .map(str::to_string);
        let user = cfg
            .get("User")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let entry_path = doc.get("Path").and_then(Value::as_str).unwrap_or("");
        let args: Vec<&str> = doc
            .get("Args")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let state = doc.get("State").unwrap_or(&Value::Null);
        let running = state.get("Running").and_then(Value::as_bool);
        let status_label = match running {
            Some(true) => "running",
            Some(false) => "stopped",
            None => "recorded",
        };
        let pid = state
            .get("Pid")
            .and_then(Value::as_i64)
            .filter(|&p| p > 0)
            .map(|p| p.to_string());

        let mut fields = Map::new();
        // Args are discrete argv elements: sanitize them as tokens so a
        // secret argument containing spaces is withheld whole instead of
        // leaking every word after the first.
        let mut cmd_tokens: Vec<String> = Vec::new();
        if !entry_path.is_empty() {
            cmd_tokens.push(entry_path.to_string());
        }
        cmd_tokens.extend(args.iter().map(|arg| (*arg).to_string()));
        let safe_cmd = sanitize_command_secret_tokens(cmd_tokens, &mut fields, "arg_secret");

        // Never store raw container Env values: record key names only and emit
        // withheld SHA-256 summaries for sensitive variable names.
        if let Some(env_arr) = cfg.get("Env").and_then(Value::as_array) {
            let mut env_keys = Vec::new();
            for item in env_arr.iter().filter_map(Value::as_str) {
                if let Some((ek, ev)) = item.split_once('=') {
                    let clean_ek = ek.trim();
                    env_keys.push(bounded_str(clean_ek, 128));
                    if is_sensitive_linux_key(clean_ek) {
                        fields.insert(
                            format!(
                                "env_{}",
                                bounded_field_key(&clean_ek.to_ascii_lowercase(), 64)
                            ),
                            withheld_secret_value(ev),
                        );
                    }
                }
            }
            if !env_keys.is_empty() {
                fields.insert(
                    "environment_keys".to_string(),
                    Value::String(bounded_str(&env_keys.join(","), 1024)),
                );
            }
        }

        insert_opt_str(&mut fields, "raw_timestamp", created_raw);
        fields.insert("program".to_string(), Value::String("docker".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String("docker_container".to_string()),
        );
        fields.insert(
            "result".to_string(),
            Value::String(status_label.to_string()),
        );
        if !container_id.is_empty() {
            fields.insert(
                "container_id".to_string(),
                Value::String(bounded_str(&container_id, 128)),
            );
        }
        insert_opt_str(&mut fields, "container_name", container_name.clone());
        insert_opt_str(&mut fields, "image", image.clone());
        insert_opt_str(&mut fields, "hostname", hostname);
        insert_opt_str(&mut fields, "username", user);
        insert_opt_str(&mut fields, "pid", pid);
        if !entry_path.is_empty() {
            fields.insert(
                "executable".to_string(),
                Value::String(bounded_str(entry_path, 256)),
            );
        }
        if !safe_cmd.is_empty() {
            fields.insert(
                "command".to_string(),
                Value::String(bounded_str(&safe_cmd, MAX_MESSAGE_CHARS)),
            );
        }
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        let disp = container_name
            .clone()
            .or_else(|| (!short_id.is_empty()).then_some(short_id.clone()))
            .unwrap_or_else(|| "docker-container".to_string());
        let msg = format!(
            "container={} id={} image={} state={} cmd={}",
            disp,
            if short_id.is_empty() { "-" } else { &short_id },
            image.as_deref().unwrap_or("-"),
            status_label,
            if safe_cmd.is_empty() { "-" } else { &safe_cmd }
        );
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(&msg, MAX_MESSAGE_CHARS)),
        );
        return Ok(vec![linux_record(
            "linux_container_record",
            format!(
                "Docker container {disp} ({})",
                image.as_deref().unwrap_or("image unknown")
            ),
            ts_utc,
            Value::Object(fields),
        )]);
    }

    // 2. /etc/docker/daemon.json
    if lower_name == "daemon.json" {
        let doc: Value = serde_json::from_str(text).context("parsing /etc/docker/daemon.json")?;
        let mut fields = Map::new();
        fields.insert("program".to_string(), Value::String("dockerd".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String("docker_daemon_config".to_string()),
        );
        if let Some(obj) = doc.as_object() {
            let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            fields.insert(
                "config_keys".to_string(),
                Value::String(bounded_str(&keys.join(","), 1024)),
            );
            for safe_key in ["storage-driver", "log-driver", "data-root", "cgroup-driver"] {
                if let Some(val) = obj.get(safe_key).and_then(Value::as_str) {
                    fields.insert(
                        safe_key.replace('-', "_"),
                        Value::String(bounded_str(val, 256)),
                    );
                }
            }
            if let Some(insec) = obj.get("insecure-registries").and_then(Value::as_array) {
                let list: Vec<&str> = insec.iter().filter_map(Value::as_str).collect();
                if !list.is_empty() {
                    fields.insert(
                        "insecure_registries".to_string(),
                        Value::String(bounded_str(&list.join(","), 512)),
                    );
                }
            }
        }
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert(
            "message".to_string(),
            Value::String(format!("Docker daemon configuration ({logical_path})")),
        );
        return Ok(vec![linux_record(
            "linux_container_record",
            "Docker daemon.json".to_string(),
            None,
            Value::Object(fields),
        )]);
    }

    // 3. Kubernetes static pod manifests, Podman registries.conf, or runtime markers (.dockerenv / .containerenv)
    let mut fields = Map::new();
    let (prog, action) = if lower_path.contains("/etc/kubernetes/manifests/") {
        let mut images: Vec<String> = Vec::new();
        let mut dashed_names: Vec<String> = Vec::new();
        for (line_idx, raw_line) in text.lines().enumerate() {
            if line_idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            let line = raw_line.trim();
            let (content, is_dashed_item) = match line.strip_prefix("- ") {
                Some(rest) => (rest.trim(), true),
                None => (line, false),
            };
            if let Some(img) = content.strip_prefix("image:") {
                let cleaned = img.trim().trim_matches(|c| c == '"' || c == '\'');
                if !cleaned.is_empty() && images.len() < 32 {
                    let bounded = bounded_str(cleaned, 256);
                    if !images.contains(&bounded) {
                        images.push(bounded);
                    }
                }
            } else if let Some(nm) = content.strip_prefix("name:") {
                let cleaned = nm.trim().trim_matches(|c| c == '"' || c == '\'');
                if cleaned.is_empty() {
                    continue;
                }
                if is_dashed_item {
                    let bounded = bounded_str(cleaned, 128);
                    if dashed_names.len() < 32 && !dashed_names.contains(&bounded) {
                        dashed_names.push(bounded);
                    }
                } else if !fields.contains_key("container_name") {
                    fields.insert(
                        "container_name".to_string(),
                        Value::String(bounded_str(cleaned, 128)),
                    );
                }
            }
        }
        if !images.is_empty() {
            fields.insert(
                "image".to_string(),
                Value::String(bounded_str(&images.join(", "), 512)),
            );
        }
        if !dashed_names.is_empty() {
            fields.insert(
                "container_names".to_string(),
                Value::String(bounded_str(&dashed_names.join(","), 512)),
            );
        }
        ("kubelet", "k8s_static_pod_manifest")
    } else if lower_name == "registries.conf" {
        // Podman/CRI registries.conf: record registry/mirror locations and
        // insecure flags (never any credential material; the format has none).
        let mut locations: Vec<String> = Vec::new();
        let mut insecure = false;
        for (line_idx, raw_line) in text.lines().enumerate() {
            if line_idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
                match key.as_str() {
                    "location" if !val.is_empty() && locations.len() < 32 => {
                        let bounded = bounded_str(val, 256);
                        if !locations.contains(&bounded) {
                            locations.push(bounded);
                        }
                    }
                    "insecure" if val.eq_ignore_ascii_case("true") => {
                        insecure = true;
                    }
                    _ => {}
                }
            }
        }
        if !locations.is_empty() {
            fields.insert(
                "registry_locations".to_string(),
                Value::String(bounded_str(&locations.join(","), 512)),
            );
        }
        if insecure {
            fields.insert("insecure".to_string(), Value::Bool(true));
        }
        ("containers", "container_registries_config")
    } else {
        for (line_idx, raw_line) in text.lines().enumerate() {
            if line_idx % 2048 == 0 {
                super::progress::check_cancellation()?;
            }
            if let Some((k, v)) = raw_line.trim().split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_matches('"');
                if matches!(key.as_str(), "engine" | "name" | "id" | "image") && !val.is_empty() {
                    let mapped = match key.as_str() {
                        "name" => "container_name",
                        "id" => "container_id",
                        other => other,
                    };
                    fields.insert(mapped.to_string(), Value::String(bounded_str(val, 256)));
                }
            }
        }
        ("container-runtime", "container_environment_marker")
    };
    fields.insert("program".to_string(), Value::String(prog.to_string()));
    fields.insert("action".to_string(), Value::String(action.to_string()));
    fields.insert(
        "source_log".to_string(),
        Value::String(source_name.to_string()),
    );
    fields.insert(
        "message".to_string(),
        Value::String(format!("Container artifact {source_name} ({action})")),
    );
    Ok(vec![linux_record(
        "linux_container_record",
        format!("{prog}: {source_name}"),
        None,
        Value::Object(fields),
    )])
}

fn parse_aws_profile(text: &str) -> Vec<DerivedRecord> {
    let mut records = Vec::new();
    let mut profile = "default".to_string();
    let mut fields = Map::new();
    let flush =
        |profile: &str, fields: &mut Map<String, Value>, records: &mut Vec<DerivedRecord>| {
            if fields.is_empty() {
                return;
            }
            fields.insert("profile".to_string(), Value::String(profile.to_string()));
            let value = Value::Object(std::mem::take(fields));
            records.push(aws_record("aws_profile", profile.to_string(), None, value));
        };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            flush(&profile, &mut fields, &mut records);
            profile = line[1..line.len() - 1]
                .trim()
                .trim_start_matches("profile ")
                .to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if [
            "aws_access_key_id",
            "aws_secret_access_key",
            "aws_session_token",
            "external_id",
        ]
        .contains(&key.as_str())
        {
            fields.insert(
                key,
                json!({
                    "value_withheld": true,
                    "value_present": !value.is_empty()
                }),
            );
        } else if [
            "region",
            "output",
            "role_arn",
            "source_profile",
            "credential_source",
        ]
        .contains(&key.as_str())
        {
            fields.insert(key, Value::String(value.to_string()));
        }
    }
    flush(&profile, &mut fields, &mut records);
    records
}

fn parse_cloudtrail(text: &str) -> Result<Vec<DerivedRecord>> {
    let values = json_records(text, "Records")?;
    Ok(values
        .into_iter()
        .filter_map(|record| {
            let event_name = record
                .get("eventName")?
                .as_str()
                .unwrap_or("CloudTrail event");
            let timestamp = record
                .get("eventTime")
                .and_then(Value::as_str)
                .and_then(normalize_rfc3339_utc);
            let identity = record.get("userIdentity").unwrap_or(&Value::Null);
            let fields = json!({
                "event_time": record.get("eventTime"),
                "event_source": record.get("eventSource"),
                "event_name": record.get("eventName"),
                "event_version": record.get("eventVersion"),
                "aws_region": record.get("awsRegion"),
                "source_ip_address": record.get("sourceIPAddress"),
                "user_agent": record.get("userAgent"),
                "error_code": record.get("errorCode"),
                "error_message": record.get("errorMessage"),
                "request_id": record.get("requestID"),
                "event_id": record.get("eventID"),
                "read_only": record.get("readOnly"),
                "management_event": record.get("managementEvent"),
                "recipient_account_id": record.get("recipientAccountId"),
                "user_identity_type": identity.get("type"),
                "principal_id": identity.get("principalId"),
                "identity_arn": identity.get("arn"),
                "identity_account_id": identity.get("accountId"),
                "identity_user_name": identity.get("userName")
            });
            Some(aws_record(
                "aws_cloudtrail_event",
                event_name.to_string(),
                timestamp,
                fields,
            ))
        })
        .collect())
}

fn parse_guardduty(text: &str) -> Result<Vec<DerivedRecord>> {
    let values = json_records(text, "Findings")?;
    Ok(values
        .into_iter()
        .map(|record| {
            let finding_type = record
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("GuardDuty finding");
            let timestamp = record
                .get("updatedAt")
                .or_else(|| record.get("createdAt"))
                .and_then(Value::as_str)
                .and_then(normalize_rfc3339_utc);
            let fields = json!({
                "finding_id": record.get("id"),
                "finding_type": record.get("type"),
                "severity": record.get("severity"),
                "title": record.get("title"),
                "description": record.get("description"),
                "region": record.get("region"),
                "account_id": record.get("accountId"),
                "created_at": record.get("createdAt"),
                "updated_at": record.get("updatedAt"),
                "resource_type": record.pointer("/resource/resourceType"),
                "action_type": record.pointer("/service/action/actionType"),
                "archived": record.pointer("/service/archived")
            });
            aws_record(
                "aws_guardduty_finding",
                finding_type.to_string(),
                timestamp,
                fields,
            )
        })
        .collect())
}

fn parse_vpc_flow(text: &str, cap: usize) -> Vec<DerivedRecord> {
    let mut columns: Option<Vec<&str>> = None;
    let defaults = [
        "version",
        "account_id",
        "interface_id",
        "srcaddr",
        "dstaddr",
        "srcport",
        "dstport",
        "protocol",
        "packets",
        "bytes",
        "start",
        "end",
        "action",
        "log_status",
    ];
    let mut records = Vec::new();
    for line in text.lines() {
        if records.len() >= cap {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        if parts[0] == "version" {
            columns = Some(parts);
            continue;
        }
        let names: Vec<&str> = columns.clone().unwrap_or_else(|| defaults.to_vec());
        if parts.len() < names.len().min(defaults.len()) {
            continue;
        }
        let mut fields = Map::new();
        for (name, value) in names.iter().zip(parts.iter()) {
            fields.insert(name.replace('-', "_"), Value::String((*value).to_string()));
        }
        let timestamp = fields
            .get("start")
            .and_then(Value::as_str)
            .and_then(|v| v.parse::<f64>().ok())
            .and_then(epoch_to_utc);
        let name = format!(
            "{}:{} -> {}:{}",
            fields.get("srcaddr").and_then(Value::as_str).unwrap_or("?"),
            fields.get("srcport").and_then(Value::as_str).unwrap_or("?"),
            fields.get("dstaddr").and_then(Value::as_str).unwrap_or("?"),
            fields.get("dstport").and_then(Value::as_str).unwrap_or("?")
        );
        records.push(aws_record(
            "aws_vpc_flow",
            name,
            timestamp,
            Value::Object(fields),
        ));
    }
    records
}

fn json_records(text: &str, array_key: &str) -> Result<Vec<Value>> {
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        if let Some(array) = value.get(array_key).and_then(Value::as_array) {
            return Ok(array.clone());
        }
        if let Some(array) = value.as_array() {
            return Ok(array.clone());
        }
        if value.is_object() {
            return Ok(vec![value]);
        }
    }
    let mut records = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        records.push(serde_json::from_str(line).context("parsing JSON-lines artifact")?);
    }
    Ok(records)
}

/// Parses an RFC 3339 timestamp ONLY when both calendar year and explicit
/// timezone (`Z` or `±HH:MM`) are present. Bare local timestamps return `None`.
fn normalize_rfc3339_utc(value: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(value).ok().map(|v| {
        v.with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Micros, true)
    })
}

fn epoch_to_utc(value: f64) -> Option<String> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let seconds = value.trunc() as i64;
    let nanos = ((value.fract().abs()) * 1_000_000_000.0) as u32;
    Utc.timestamp_opt(seconds, nanos)
        .single()
        .map(|v| v.to_rfc3339_opts(SecondsFormat::Micros, true))
}

fn safe_search_text(fields: &Value) -> String {
    match fields {
        Value::Object(map) => map
            .iter()
            .filter(|(key, value)| {
                !key.contains("sha256")
                    && value.get("value_withheld").and_then(Value::as_bool) != Some(true)
            })
            .map(|(key, value)| {
                format!(
                    "{key}={}",
                    match value {
                        Value::Null => String::new(),
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        _ => "[structured]".to_string(),
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn commit_source_records_batch(
    conn: &mut rusqlite::Connection,
    case_id: i64,
    evidence_id: i64,
    candidates: &[Candidate],
    batch: &[(usize, Vec<DerivedRecord>)],
) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    {
        // Upsert stable logical paths first so unchanged records keep their
        // entry ids and examiner bookmark links across reruns. Surplus rows
        // from a shorter replacement generation are retired afterwards.
        let mut upsert_entry_stmt = tx.prepare_cached(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, is_deleted,
                 metadata_json, discovered_by_job_id
             ) VALUES(?1, ?2, ?3, ?4, 'record', 0, ?5, ?6)
             ON CONFLICT(evidence_id, logical_path) DO UPDATE SET
                 name = excluded.name,
                 metadata_json = excluded.metadata_json,
                 discovered_by_job_id = excluded.discovered_by_job_id
             RETURNING id",
        )?;
        let mut upsert_segment_stmt = tx.prepare_cached(
            "INSERT OR REPLACE INTO filesystem_entry_text_segments(
                 entry_id, parser_name, segment_index, part_name, content,
                 content_encoding, segment_kind, provenance_json
             ) VALUES(?1, ?2, 0, 'normalized-fields', ?3, 'utf-8', 'artifact_text', ?4)",
        )?;

        for (candidate_idx, records) in batch {
            let candidate = &candidates[*candidate_idx];
            let root = if candidate.kind.family() == "linux" {
                "Linux"
            } else {
                "AWS"
            };
            let prefix_start = format!("/Parsed Artifacts/{root}/{}/", candidate.entry_id);
            let prefix_end = format!("/Parsed Artifacts/{root}/{}0", candidate.entry_id);
            let provenance_json = json!({
                "parser": PARSER_NAME,
                "source_entry_id": candidate.entry_id,
                "content_scope": "normalized non-secret fields"
            })
            .to_string();

            for (index, record) in records.iter().enumerate() {
                let logical_path = format!("{prefix_start}{:08}.record", index + 1);
                let timeline_type = record
                    .timestamp_utc
                    .as_ref()
                    .map(|_| "artifact event time (UTC)");
                let mut metadata = json!({
                    "artifact_kind": record.artifact_kind,
                    "linux_cloud_derived": true,
                    "linux_cloud_processor": PARSER_NAME,
                    "linux_cloud_family": candidate.kind.family(),
                    "linux_cloud_source_entry_id": candidate.entry_id,
                    "source_entry_id": candidate.entry_id,
                    "source_path_exact": candidate.logical_path,
                    "source_name": candidate.name,
                    "category_main": record.category_main,
                    "category_sub": record.category_sub,
                    "artifact_time_utc": record.timestamp_utc,
                    "timeline_timestamp_type": timeline_type,
                    "normalized_fields": record.fields,
                    "raw_source_value_disclosure": "not copied; normalized safe fields only"
                });
                let has_withheld_secrets = candidate.kind == SourceKind::AwsProfile
                    || record.fields.as_object().is_some_and(|map| {
                        map.values().any(|value| {
                            value.get("value_withheld").and_then(Value::as_bool) == Some(true)
                        })
                    });
                if has_withheld_secrets {
                    metadata["sensitive_value_disclosure"] = json!("withheld");
                    metadata["secrets_withheld"] = json!(true);
                }
                if record.artifact_kind == "linux_unsupported_source" {
                    metadata["diagnostic_only"] = json!(true);
                }
                let entry_id: i64 = upsert_entry_stmt.query_row(
                    params![
                        case_id,
                        evidence_id,
                        &logical_path,
                        &record.name,
                        metadata.to_string(),
                        candidate.source_job_id
                    ],
                    |row| row.get(0),
                )?;
                upsert_segment_stmt.execute(params![
                    entry_id,
                    PARSER_NAME,
                    record.search_text.as_bytes(),
                    &provenance_json
                ])?;
            }

            let stale_start = format!("{prefix_start}{:08}.record", records.len() + 1);
            tx.execute(
                "UPDATE filesystem_entries
                    SET metadata_json = json_set(
                        metadata_json,
                        '$.linux_cloud_generation_stale', 1,
                        '$.linux_cloud_generation_stale_reason',
                        'superseded parser row retained because an examiner bookmark references it')
                  WHERE evidence_id = ?1
                    AND logical_path >= ?2 AND logical_path < ?3
                    AND case_id = ?4
                    AND json_valid(metadata_json) = 1
                    AND COALESCE(json_extract(metadata_json, '$.linux_cloud_derived'), 0) = 1
                    AND json_extract(metadata_json, '$.linux_cloud_source_entry_id') = ?5
                    AND EXISTS (SELECT 1 FROM bookmark_items WHERE bookmark_items.entry_id = filesystem_entries.id)",
                params![
                    evidence_id,
                    &stale_start,
                    &prefix_end,
                    case_id,
                    candidate.entry_id
                ],
            )?;
            tx.execute(
                "DELETE FROM filesystem_entries
                  WHERE evidence_id = ?1
                    AND logical_path >= ?2 AND logical_path < ?3
                    AND case_id = ?4
                    AND json_valid(metadata_json) = 1
                    AND COALESCE(json_extract(metadata_json, '$.linux_cloud_derived'), 0) = 1
                    AND json_extract(metadata_json, '$.linux_cloud_source_entry_id') = ?5
                    AND NOT EXISTS (SELECT 1 FROM bookmark_items WHERE bookmark_items.entry_id = filesystem_entries.id)",
                params![
                    evidence_id,
                    &stale_start,
                    &prefix_end,
                    case_id,
                    candidate.entry_id
                ],
            )?;
        }
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        add_evidence, create_case, process_evidence_with_profile, AddEvidenceOptions,
        CreateCaseOptions, EvidenceKind, ProcessEvidenceOptions, ProcessingProfile,
    };
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::fs;
    use std::io::Write;

    fn unique_temp_root(label: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("kdft-{label}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn aws_credentials_are_value_withheld() {
        let source = "[default]\naws_access_key_id = AKIATESTVALUE\naws_secret_access_key = SECRETTESTVALUE\nregion = eu-west-1\n";
        let records = parse_aws_profile(source);
        let serialized = serde_json::to_string(&records).unwrap();
        assert!(!serialized.contains("AKIATESTVALUE"));
        assert!(!serialized.contains("SECRETTESTVALUE"));
        assert!(serialized.contains("value_withheld"));
        assert!(serialized.contains("eu-west-1"));
    }

    #[test]
    fn cloudtrail_columns_are_normalized_without_request_payloads() {
        let source = r#"{"Records":[{"eventTime":"2026-07-28T12:00:00Z","eventSource":"iam.amazonaws.com","eventName":"CreateUser","sourceIPAddress":"203.0.113.1","requestParameters":{"password":"must-not-leak"},"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::1:user/alice"}}]}"#;
        let records = parse_cloudtrail(source).unwrap();
        let serialized = serde_json::to_string(&records).unwrap();
        assert!(serialized.contains("CreateUser"));
        assert!(!serialized.contains("must-not-leak"));
        assert!(!serialized.contains("requestParameters"));
    }

    #[test]
    fn rotated_gzip_and_var_log_exclusion_classification_is_precise() {
        let linux_only = LinuxCloudArtifactFilter {
            linux_system_artifacts: true,
            aws_cloud_artifacts: false,
        };
        assert_eq!(
            classify_source("/var/log/auth.log.2.gz", "auth.log.2.gz", linux_only),
            Some(SourceKind::LinuxAuthLog)
        );
        assert_eq!(
            classify_source(
                "/var/log/secure-20260401.gz",
                "secure-20260401.gz",
                linux_only
            ),
            Some(SourceKind::LinuxAuthLog)
        );
        assert_eq!(
            classify_source(
                "/var/log/messages-2026-04-01.1.gz",
                "messages-2026-04-01.1.gz",
                linux_only
            ),
            Some(SourceKind::LinuxSyslog)
        );
        assert_eq!(
            classify_source("/var/log/warn.1.gz", "warn.1.gz", linux_only),
            Some(SourceKind::LinuxSyslog)
        );
        assert_eq!(
            classify_source("/var/log/audit/audit.log.3", "audit.log.3", linux_only),
            Some(SourceKind::LinuxAuditLog)
        );
        assert_eq!(
            classify_source("/var/log/zypp/history", "history", linux_only),
            Some(SourceKind::LinuxPackageZypp)
        );
        assert_eq!(
            classify_source("/var/log/zypp/history.1.gz", "history.1.gz", linux_only),
            Some(SourceKind::LinuxPackageZypp)
        );
        assert_eq!(
            classify_source(
                "/var/log/apt/history.log.1.gz",
                "history.log.1.gz",
                linux_only
            ),
            Some(SourceKind::LinuxPackageAptHistory)
        );
        assert_eq!(
            classify_source("/var/log/dpkg.log.1", "dpkg.log.1", linux_only),
            Some(SourceKind::LinuxPackageDpkg)
        );
        assert_eq!(
            classify_source("/var/log/dnf.rpm.log.2", "dnf.rpm.log.2", linux_only),
            Some(SourceKind::LinuxPackageYumDnf)
        );
        assert_eq!(
            classify_source("/home/alice/.bash_history", ".bash_history", linux_only),
            Some(SourceKind::LinuxBashHistory)
        );
        assert_eq!(
            classify_source("/root/.zsh_history", ".zsh_history", linux_only),
            Some(SourceKind::LinuxZshHistory)
        );
        assert_eq!(
            classify_source("/etc/hostname", "hostname", linux_only),
            Some(SourceKind::LinuxHostname)
        );
        assert_eq!(
            classify_source("/etc/hosts", "hosts", linux_only),
            Some(SourceKind::LinuxHosts)
        );
        assert_eq!(
            classify_source("/var/log/wtmp.1", "wtmp.1", linux_only),
            Some(SourceKind::LinuxBinaryLoginLog)
        );
        assert_eq!(
            classify_source("/var/log/btmp", "btmp", linux_only),
            Some(SourceKind::LinuxBinaryLoginLog)
        );
        assert_eq!(
            classify_source("/var/log/lastlog", "lastlog", linux_only),
            Some(SourceKind::LinuxBinaryLoginLog)
        );
        assert_eq!(
            classify_source(
                "/var/log/journal/abcd/system.journal",
                "system.journal",
                linux_only
            ),
            Some(SourceKind::LinuxSystemdJournal)
        );

        // Must NOT classify unrelated files merely because they are under /var/log
        assert_eq!(
            classify_source("/var/log/unrelated.txt", "unrelated.txt", linux_only),
            None
        );
        assert_eq!(
            classify_source("/var/log/history", "history", linux_only),
            None
        );
        assert_eq!(
            classify_source("/home/alice/hostname", "hostname", linux_only),
            None
        );
        assert_eq!(
            classify_source("/home/a/.aws/credentials", "credentials", linux_only),
            None
        );
    }

    #[test]
    fn structured_audit_and_auth_parsing_and_raw_syslog_no_fabricated_utc() -> Result<()> {
        let audit = parse_linux_audit_log(
            "type=USER_LOGIN msg=audit(1785240000.250:42): pid=1011 uid=0 auid=1000 ses=7 msg='op=login acct=\"alice\" exe=\"/usr/sbin/sshd\" hostname=web01 addr=203.0.113.9 res=success'\n",
            "audit.log",
            100,
        )?;
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].artifact_kind, "linux_audit_event");
        assert!(audit[0].timestamp_utc.is_some());
        assert_eq!(audit[0].fields["action"], "USER_LOGIN");
        assert_eq!(audit[0].fields["username"], "alice");
        assert_eq!(audit[0].fields["uid"], "0");
        assert_eq!(audit[0].fields["auid"], "1000");
        assert_eq!(audit[0].fields["session"], "7");
        assert_eq!(audit[0].fields["src_address"], "203.0.113.9");
        assert_eq!(audit[0].fields["executable"], "/usr/sbin/sshd");
        assert_eq!(audit[0].fields["result"], "success");
        assert_eq!(audit[0].fields["record_number"], "42");

        // Auth log: one RFC 3339 line (proven UTC) and one traditional BSD syslog line (raw ONLY, NO fabricated UTC)
        let auth_text = concat!(
            "2026-04-01T12:30:45+00:00 suse-host sshd[2222]: Accepted publickey for alice from 198.51.100.4 port 51234 ssh2\n",
            "Oct 12 08:14:22 legacy-host sshd[3333]: Failed password for invalid user bob from 192.0.2.55 port 44444 ssh2\n",
            "Oct 12 08:15:00 legacy-host sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/zypper ref\n",
        );
        let auth = parse_linux_auth_log(auth_text, "auth.log", 100)?;
        assert_eq!(auth.len(), 3);
        assert_eq!(auth[0].artifact_kind, "linux_auth_event");
        assert_eq!(
            auth[0].timestamp_utc.as_deref(),
            Some("2026-04-01T12:30:45.000000Z")
        );
        assert_eq!(auth[0].fields["hostname"], "suse-host");
        assert_eq!(auth[0].fields["program"], "sshd");
        assert_eq!(auth[0].fields["pid"], "2222");
        assert_eq!(auth[0].fields["username"], "alice");
        assert_eq!(auth[0].fields["src_address"], "198.51.100.4");
        assert_eq!(auth[0].fields["action"], "sshd_accepted_publickey");
        assert_eq!(auth[0].fields["result"], "success");

        // Traditional BSD syslog MUST have timestamp_utc == None and raw_timestamp preserved
        assert_eq!(auth[1].timestamp_utc, None);
        assert_eq!(auth[1].fields["raw_timestamp"], "Oct 12 08:14:22");
        assert_eq!(auth[1].fields["username"], "bob");
        assert_eq!(auth[1].fields["src_address"], "192.0.2.55");
        assert_eq!(auth[1].fields["result"], "failure");

        assert_eq!(auth[2].timestamp_utc, None);
        assert_eq!(auth[2].fields["action"], "sudo_command");
        assert_eq!(auth[2].fields["username"], "alice");
        assert_eq!(auth[2].fields["command"], "/usr/bin/zypper ref");
        assert_eq!(auth[2].fields["result"], "success");
        Ok(())
    }

    #[test]
    fn suse_zypp_history_and_shell_histories_parse_accurately() -> Result<()> {
        let zypp = parse_zypp_history(
            "# comment\n2026-04-01 09:10:11|command|root@suse01|'zypper' 'in' 'curl'|\n2026-04-01 09:10:15|install|curl|8.6.0-1.1|x86_64|root@suse01|repo-oss|sha256|\n",
            "history",
            100,
        )?;
        assert_eq!(zypp.len(), 2);
        assert_eq!(zypp[0].artifact_kind, "linux_package_event");
        assert_eq!(
            zypp[0].timestamp_utc, None,
            "bare local zypp time must not become fabricated UTC"
        );
        assert_eq!(zypp[0].fields["raw_timestamp"], "2026-04-01 09:10:11");
        assert_eq!(zypp[0].fields["username"], "root");
        assert_eq!(zypp[0].fields["hostname"], "suse01");

        assert_eq!(zypp[1].fields["action"], "install");
        assert_eq!(zypp[1].fields["package"], "curl");
        assert_eq!(zypp[1].fields["version"], "8.6.0-1.1");
        assert_eq!(zypp[1].fields["architecture"], "x86_64");
        assert_eq!(zypp[1].fields["repository"], "repo-oss");

        let bash = parse_bash_history(
            "#1785240000\nid\nwhoami\n",
            "/home/alice/.bash_history",
            ".bash_history",
            100,
        )?;
        assert_eq!(bash.len(), 2);
        assert_eq!(bash[0].artifact_kind, "linux_shell_history");
        assert!(bash[0].timestamp_utc.is_some());
        assert_eq!(bash[0].fields["raw_timestamp"], "#1785240000");
        assert_eq!(bash[0].fields["username"], "alice");
        assert_eq!(bash[0].fields["command"], "id");
        assert_eq!(bash[0].fields["line_number"], 2);
        assert_eq!(bash[1].timestamp_utc, None);
        assert_eq!(bash[1].fields["command"], "whoami");
        assert_eq!(bash[1].fields["line_number"], 3);

        let zsh = parse_zsh_history(
            ": 1785240123:0;sudo zypper up\nplain command\n",
            "/root/.zsh_history",
            ".zsh_history",
            100,
        )?;
        assert_eq!(zsh.len(), 2);
        assert!(zsh[0].timestamp_utc.is_some());
        assert_eq!(zsh[0].fields["username"], "root");
        assert_eq!(zsh[0].fields["command"], "sudo zypper up");
        assert_eq!(zsh[1].timestamp_utc, None);
        assert_eq!(zsh[1].fields["command"], "plain command");
        Ok(())
    }

    #[test]
    fn folder_triage_gzip_binary_diagnostics_bounds_idempotency_and_cancellation() -> Result<()> {
        let root = unique_temp_root("linux-aws-full");
        let case_path = root.with_extension("kdft");
        fs::create_dir_all(root.join("etc"))?;
        fs::create_dir_all(root.join("var/log/zypp"))?;
        fs::create_dir_all(root.join("var/log/journal/machine1"))?;
        fs::create_dir_all(root.join("home/alice/.aws"))?;

        fs::write(
            root.join("etc/passwd"),
            b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        )?;
        fs::write(root.join("etc/hostname"), b"suse-ir-01\n")?;
        fs::write(
            root.join("etc/hosts"),
            b"127.0.0.1 localhost\n10.0.0.5 db01\n",
        )?;
        fs::write(
            root.join("var/log/zypp/history"),
            b"2026-04-01 09:10:15|install|vim|9.1|x86_64|root@suse-ir-01|repo-oss|\n",
        )?;
        // Gzipped rotated auth.log
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(
            b"2026-04-01T12:00:00Z suse-ir-01 sshd[100]: Accepted password for alice from 10.1.2.3 port 22 ssh2\n",
        )?;
        fs::write(root.join("var/log/auth.log.1.gz"), gz.finish()?)?;
        // Unrelated file under /var/log that MUST NOT be classified
        fs::write(root.join("var/log/random-app-notes.txt"), b"ignore me\n")?;
        // Unsupported binary logs (systemd journal + wtmp)
        fs::write(
            root.join("var/log/journal/machine1/system.journal"),
            b"LPKSHHRH00000000",
        )?;
        fs::write(root.join("var/log/wtmp"), vec![0u8; 384])?;
        // Bash history
        fs::write(
            root.join("home/alice/.bash_history"),
            b"#1785240000\nuname -a\nls -la\n",
        )?;
        // AWS credentials with secrets that must never be stored
        fs::write(
            root.join("home/alice/.aws/credentials"),
            b"[default]\naws_access_key_id=DO_NOT_PERSIST_ACCESS\naws_secret_access_key=DO_NOT_PERSIST_SECRET\nregion=eu-central-1\n",
        )?;

        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Linux AWS Maturity Test".to_string(),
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
                path: root.clone(),
                kind: EvidenceKind::Folder,
                read_file_system_requested: true,
                notes: None,
            },
        )?;
        process_evidence_with_profile(
            &case_path,
            ProcessEvidenceOptions {
                evidence_id,
                max_entries: 0,
            },
            ProcessingProfile {
                capture_content: false,
                parse_emails: false,
                parse_browsers: false,
                targeted_triage: false,
            },
        )?;

        // Run 1
        let r1 = parse_linux_cloud_artifacts(
            &case_path,
            evidence_id,
            LinuxCloudArtifactFilter::default(),
        )?;
        assert_eq!(
            r1.sources_unsupported, 2,
            "wtmp and system.journal must emit explicit unsupported diagnostics"
        );
        assert_eq!(
            r1.diagnostic_records_indexed, 2,
            "unsupported binary sources must be counted as diagnostic records, not parsed artifacts"
        );
        assert_eq!(r1.status, "completed_with_diagnostics");
        assert_eq!(r1.aws_records_indexed, 1);
        assert!(r1.linux_records_indexed >= 6);
        assert_eq!(
            r1.records_indexed,
            r1.linux_records_indexed + r1.aws_records_indexed
        );

        // Idempotent rerun: exact same derived count, zero duplicates
        let r2 = parse_linux_cloud_artifacts(
            &case_path,
            evidence_id,
            LinuxCloudArtifactFilter::default(),
        )?;
        assert_eq!(r2.records_indexed, r1.records_indexed);
        assert_eq!(r2.diagnostic_records_indexed, r1.diagnostic_records_indexed);

        let conn = open_existing_case(&case_path)?;
        let total_derived: i64 = conn.query_row(
            "SELECT COUNT(*) FROM filesystem_entries WHERE evidence_id=?1 AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1",
            [evidence_id],
            |row| row.get(0),
        )?;
        assert_eq!(
            total_derived as usize,
            r1.records_indexed + r1.diagnostic_records_indexed
        );

        // No AWS secret values in metadata or search text segments
        let metadata: String = conn.query_row(
            "SELECT group_concat(metadata_json, '') FROM filesystem_entries WHERE evidence_id=?1 AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1",
            [evidence_id],
            |row| row.get(0),
        )?;
        let segments: String = conn.query_row(
            "SELECT COALESCE(group_concat(CAST(content AS TEXT), ''), '') FROM filesystem_entry_text_segments WHERE parser_name=?1",
            [PARSER_NAME],
            |row| row.get(0),
        )?;
        for secret in ["DO_NOT_PERSIST_ACCESS", "DO_NOT_PERSIST_SECRET"] {
            assert!(!metadata.contains(secret));
            assert!(!segments.contains(secret));
        }
        assert!(metadata.contains("linux_unsupported_source"));
        assert!(!metadata.contains("random-app-notes.txt"));
        drop(conn);

        // Bounded record-count & source-size enforcement
        let bounded = parse_linux_cloud_artifacts_with_bounds(
            &case_path,
            evidence_id,
            LinuxCloudArtifactFilter {
                linux_system_artifacts: true,
                aws_cloud_artifacts: false,
            },
            16, // tiny byte cap forces bounded source-size failure on larger logs
            1,  // record cap forces truncation on multi-line files
        )?;
        assert!(bounded.sources_failed > 0 || bounded.truncated);

        // Cancellation must return status == "cancelled" and never falsely claim "completed"
        let tracker = crate::progress::JobProgressTracker::new("linux-cancel", "analysis", None);
        tracker.request_cancellation();
        let cancelled = crate::progress::with_job_progress(&tracker, || {
            parse_linux_cloud_artifacts(
                &case_path,
                evidence_id,
                LinuxCloudArtifactFilter::default(),
            )
        })?;
        assert_eq!(cancelled.status, "cancelled");

        let _ = fs::remove_file(&case_path);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn linux_services_scheduled_tasks_persistence_and_containers_normalize_safely() -> Result<()> {
        let filter = LinuxCloudArtifactFilter {
            linux_system_artifacts: true,
            aws_cloud_artifacts: false,
        };
        assert_eq!(
            classify_source(
                "/etc/systemd/system/webapp.service",
                "webapp.service",
                filter
            ),
            Some(SourceKind::LinuxServiceUnit)
        );
        assert_eq!(
            classify_source("/etc/systemd/system/backup.timer", "backup.timer", filter),
            Some(SourceKind::LinuxScheduledTask)
        );
        assert_eq!(
            classify_source("/etc/crontab", "crontab", filter),
            Some(SourceKind::LinuxScheduledTask)
        );
        assert_eq!(
            classify_source("/etc/cron.d/cleanup", "cleanup", filter),
            Some(SourceKind::LinuxScheduledTask)
        );
        assert_eq!(
            classify_source("/var/spool/cron/crontabs/alice", "alice", filter),
            Some(SourceKind::LinuxScheduledTask)
        );
        assert_eq!(
            classify_source("/etc/rc.local", "rc.local", filter),
            Some(SourceKind::LinuxPersistence)
        );
        assert_eq!(
            classify_source("/etc/ld.so.preload", "ld.so.preload", filter),
            Some(SourceKind::LinuxPersistence)
        );
        assert_eq!(
            classify_source(
                "/etc/sudoers.d/90-cloud-init-users",
                "90-cloud-init-users",
                filter
            ),
            Some(SourceKind::LinuxPersistence)
        );
        assert_eq!(
            classify_source(
                "/home/alice/.ssh/authorized_keys",
                "authorized_keys",
                filter
            ),
            Some(SourceKind::LinuxPersistence)
        );
        // SSH private keys must NEVER be indexed or classified by Linux persistence discovery!
        assert_eq!(
            classify_source("/home/alice/.ssh/id_rsa", "id_rsa", filter),
            None
        );
        assert_eq!(
            classify_source("/home/alice/.ssh/id_ed25519", "id_ed25519", filter),
            None
        );
        assert_eq!(
            classify_source(
                "/var/lib/docker/containers/0123456789abcdef/config.v2.json",
                "config.v2.json",
                filter
            ),
            Some(SourceKind::LinuxContainer)
        );

        // 1. Systemd service unit with secret Environment=
        let svc = parse_systemd_service(
            "[Unit]\nDescription=Forensic Agent\n[Service]\nType=simple\nUser=svcuser\nEnvironment=\"API_TOKEN=TOP_SECRET_SVC_TOKEN\" \"LOG_LEVEL=info\"\nExecStart=/usr/local/bin/agent --mode daemon\n[Install]\nWantedBy=multi-user.target\n",
            "/etc/systemd/system/agent.service",
            "agent.service",
        )?;
        assert_eq!(svc.len(), 1);
        assert_eq!(svc[0].artifact_kind, "linux_service_unit");
        assert_eq!(svc[0].category_sub, "Services");
        assert_eq!(svc[0].fields["username"], "svcuser");
        assert_eq!(svc[0].fields["executable"], "/usr/local/bin/agent");
        let svc_json = serde_json::to_string(&svc)?;
        assert!(!svc_json.contains("TOP_SECRET_SVC_TOKEN"));
        assert!(svc_json.contains("value_withheld"));

        // 2. Cron scheduled task (no fabricated UTC timestamp!)
        let cron = parse_linux_scheduled_task(
            "SHELL=/bin/bash\n15 3 * * * root /usr/local/sbin/backup.sh --token SUPER_SECRET_CRON_TOKEN\n",
            "/etc/crontab",
            "crontab",
            100,
        )?;
        assert_eq!(cron.len(), 1);
        assert_eq!(cron[0].artifact_kind, "linux_scheduled_task");
        assert_eq!(cron[0].timestamp_utc, None);
        assert_eq!(cron[0].fields["schedule"], "15 3 * * *");
        assert_eq!(cron[0].fields["username"], "root");
        let cron_json = serde_json::to_string(&cron)?;
        assert!(!cron_json.contains("SUPER_SECRET_CRON_TOKEN"));

        // 3. Persistence: authorized_keys + .bashrc secret export
        let auth_keys = parse_linux_persistence(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPublicKeyBlob alice@workstation\n",
            "/home/alice/.ssh/authorized_keys",
            "authorized_keys",
            100,
        )?;
        assert_eq!(auth_keys.len(), 1);
        assert_eq!(auth_keys[0].artifact_kind, "linux_persistence_entry");
        assert_eq!(auth_keys[0].fields["username"], "alice");
        assert_eq!(auth_keys[0].fields["key_type"], "ssh-ed25519");
        assert!(auth_keys[0].fields["public_key_sha256"].as_str().is_some());

        let bashrc = parse_linux_persistence(
            "export AWS_SECRET_ACCESS_KEY=NEVER_LEAK_BASHRC_SECRET\n/tmp/.hidden/implant &\n",
            "/home/alice/.bashrc",
            ".bashrc",
            100,
        )?;
        assert_eq!(bashrc.len(), 2);
        let bashrc_json = serde_json::to_string(&bashrc)?;
        assert!(!bashrc_json.contains("NEVER_LEAK_BASHRC_SECRET"));

        // 4. Container: Docker config.v2.json with proven RFC3339 Created UTC + Env secret
        let docker = parse_linux_container(
            r#"{
                "ID": "abcdef0123456789abcdef0123456789",
                "Created": "2026-04-01T14:20:00.000000000Z",
                "Name": "/redis-cache",
                "Path": "redis-server",
                "Args": ["--appendonly", "yes"],
                "State": { "Running": true, "Pid": 4242 },
                "Config": {
                    "Hostname": "redis01",
                    "Image": "redis:7.2-alpine",
                    "User": "redis",
                    "Env": [
                        "PATH=/usr/local/sbin:/usr/bin",
                        "REDIS_PASSWORD=NEVER_LEAK_CONTAINER_PASS"
                    ]
                }
            }"#,
            "/var/lib/docker/containers/abcdef0123456789abcdef0123456789/config.v2.json",
            "config.v2.json",
        )?;
        assert_eq!(docker.len(), 1);
        assert_eq!(docker[0].artifact_kind, "linux_container_record");
        assert_eq!(
            docker[0].timestamp_utc.as_deref(),
            Some("2026-04-01T14:20:00.000000Z")
        );
        assert_eq!(docker[0].fields["container_name"], "redis-cache");
        assert_eq!(docker[0].fields["image"], "redis:7.2-alpine");
        assert_eq!(docker[0].fields["result"], "running");
        assert_eq!(docker[0].fields["pid"], "4242");
        let docker_json = serde_json::to_string(&docker)?;
        assert!(!docker_json.contains("NEVER_LEAK_CONTAINER_PASS"));
        assert!(docker_json.contains("value_withheld"));
        Ok(())
    }

    #[test]
    fn quoted_flag_and_url_secrets_do_not_leak_from_new_linux_parsers() -> Result<()> {
        // Quoted multi-word secret values must be withheld as one whole value,
        // not split on whitespace so later fragments leak into normalized rows.
        let cron = parse_linux_scheduled_task(
            "0 2 * * * root /usr/bin/agent --token \"SYNTH_QUOTED_TOKEN_ALPHA SYNTH_QUOTED_TOKEN_BETA\" --client-secret SYNTH_CLIENT_SECRET_GAMMA\n0 3 * * * root curl -H \"Authorization: Bearer SYNTH_BEARER_TOKEN\" https://user:SYNTH_URL_PASSWORD@example.invalid/x\n0 4 * * * root wget https://example.invalid:8443/@synthetic-user\n",
            "/etc/crontab",
            "crontab",
            100,
        )?;
        assert_eq!(cron.len(), 3);
        let cron_json = serde_json::to_string(&cron)?;
        for fragment in [
            "SYNTH_QUOTED_TOKEN_ALPHA",
            "SYNTH_QUOTED_TOKEN_BETA",
            "SYNTH_CLIENT_SECRET_GAMMA",
            "SYNTH_BEARER_TOKEN",
            "SYNTH_URL_PASSWORD",
        ] {
            assert!(
                !cron_json.contains(fragment),
                "secret fragment {fragment} leaked into cron record: {cron_json}"
            );
        }
        assert!(cron_json.contains("value_withheld"));
        // A port colon and path '@' are not URL userinfo credentials.
        assert!(cron_json.contains("https://example.invalid:8443/@synthetic-user"));

        let startup = parse_linux_persistence(
            "export API_TOKEN=\"SYNTH_STARTUP_ALPHA SYNTH_STARTUP_BETA\"\n",
            "/home/alice/.bashrc",
            ".bashrc",
            100,
        )?;
        let startup_json = serde_json::to_string(&startup)?;
        assert!(!startup_json.contains("SYNTH_STARTUP_ALPHA"));
        assert!(
            !startup_json.contains("SYNTH_STARTUP_BETA"),
            "quoted startup secret fragment leaked: {startup_json}"
        );

        // systemd Environment= with a quoted multi-word value: the withheld
        // hash must cover the whole inner value, not just its first word.
        let svc = parse_systemd_service(
            "[Service]\nEnvironment=\"DEPLOY_SECRET=SYNTH_ENV_ALPHA SYNTH_ENV_BETA\"\nExecStart=/usr/bin/agent --auth-token \"SYNTH_EXEC_ALPHA SYNTH_EXEC_BETA\"\n",
            "/etc/systemd/system/agent.service",
            "agent.service",
        )?;
        let svc_json = serde_json::to_string(&svc)?;
        for fragment in [
            "SYNTH_ENV_ALPHA",
            "SYNTH_ENV_BETA",
            "SYNTH_EXEC_ALPHA",
            "SYNTH_EXEC_BETA",
        ] {
            assert!(
                !svc_json.contains(fragment),
                "secret fragment {fragment} leaked into service record: {svc_json}"
            );
        }
        assert_eq!(
            svc[0].fields["env_deploy_secret"]["value_present"],
            json!(true)
        );
        assert!(svc[0].fields["env_deploy_secret"]
            .get("value_sha256")
            .is_none());

        // Shell history normalized copies withhold structured secrets too,
        // while plain commands keep their exact text.
        let history = parse_bash_history(
            "ls -la\ndeploy --api-token SYNTH_HISTORY_SECRET\n",
            "/home/alice/.bash_history",
            ".bash_history",
            100,
        )?;
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].fields["command"], "ls -la");
        let history_json = serde_json::to_string(&history)?;
        assert!(
            !history_json.contains("SYNTH_HISTORY_SECRET"),
            "shell-history secret leaked: {history_json}"
        );
        Ok(())
    }

    #[test]
    fn anacron_command_starts_at_fourth_token_not_last_substring_match() -> Result<()> {
        // The first command token ("nightly") also appears later in the
        // command; locating it by last-substring-match truncated the command.
        let records = parse_linux_scheduled_task(
            "7 10 nightly nightly --run nightly\n",
            "/etc/anacrontab",
            "anacrontab",
            100,
        )?;
        assert_eq!(records.len(), 1);
        let command = records[0].fields["command"].as_str().unwrap_or("");
        assert!(
            command.contains("nightly --run nightly"),
            "anacron command was truncated to a substring match: {command:?}"
        );
        Ok(())
    }

    #[test]
    fn systemd_continuation_and_execstart_reset_are_truthful() -> Result<()> {
        let svc = parse_systemd_service(
            "[Unit]\nDescription=Agent\n[Service]\nExecStart=/usr/bin/old-agent\nExecStart=\nExecStart=/usr/bin/agent \\\n  --mode daemon\n",
            "/etc/systemd/system/agent.service",
            "agent.service",
        )?;
        assert_eq!(svc.len(), 1);
        let command = svc[0].fields["command"].as_str().unwrap_or("");
        assert!(
            command.contains("--mode daemon"),
            "continuation line lost from ExecStart: {command:?}"
        );
        assert!(
            !command.contains("old-agent"),
            "reset ExecStart value must not survive: {command:?}"
        );
        Ok(())
    }

    #[test]
    fn joined_host_fields_are_bounded() -> Result<()> {
        // Docker daemon.json key list must be bounded like every other field.
        let mut daemon = String::from("{");
        for i in 0..2_000 {
            if i > 0 {
                daemon.push(',');
            }
            daemon.push_str(&format!("\"synthetic-key-{i:04}\":1"));
        }
        daemon.push('}');
        let daemon_records =
            parse_linux_container(&daemon, "/etc/docker/daemon.json", "daemon.json")?;
        let config_keys = daemon_records[0].fields["config_keys"]
            .as_str()
            .unwrap_or("");
        assert!(
            config_keys.chars().count() <= 1_040,
            "config_keys exceeded its bound: {} chars",
            config_keys.chars().count()
        );

        // systemd Environment key list must likewise be bounded.
        let mut unit = String::from("[Service]\nExecStart=/usr/bin/agent\n");
        for i in 0..300 {
            unit.push_str(&format!("Environment=SYNTHKEY{i}=v{i}\n"));
        }
        let svc =
            parse_systemd_service(&unit, "/etc/systemd/system/agent.service", "agent.service")?;
        let env_keys = svc[0].fields["environment_keys"].as_str().unwrap_or("");
        assert!(
            env_keys.chars().count() <= 1_040,
            "environment_keys exceeded its bound: {} chars",
            env_keys.chars().count()
        );
        Ok(())
    }

    #[test]
    fn docker_args_k8s_images_and_registries_conf_normalize_fully() -> Result<()> {
        // A Docker Args element containing spaces is one argument: a secret
        // passed as the next argument must be withheld whole.
        let docker = parse_linux_container(
            r#"{"ID":"abcdef0123456789","Created":"2026-04-01T14:20:00Z","Name":"/agent","Path":"agent","Args":["--token","SYNTH_DOCKER_ARG_ALPHA SYNTH_DOCKER_ARG_BETA"],"State":{"Running":true,"Pid":42},"Config":{"Image":"agent:1"}}"#,
            "/var/lib/docker/containers/abcdef0123456789/config.v2.json",
            "config.v2.json",
        )?;
        let docker_json = serde_json::to_string(&docker)?;
        assert!(!docker_json.contains("SYNTH_DOCKER_ARG_ALPHA"));
        assert!(
            !docker_json.contains("SYNTH_DOCKER_ARG_BETA"),
            "second word of Docker arg secret leaked: {docker_json}"
        );

        // Kubernetes static-pod manifest: every container image is recorded,
        // not only the first.
        let manifest = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: static-pod\nspec:\n  containers:\n  - name: sidecar\n    image: example.invalid/sidecar:1\n  - name: agent\n    image: example.invalid/agent:2\n";
        let k8s =
            parse_linux_container(manifest, "/etc/kubernetes/manifests/pod.yaml", "pod.yaml")?;
        let images = k8s[0].fields["image"].as_str().unwrap_or("");
        assert!(images.contains("example.invalid/sidecar:1"), "{images}");
        assert!(images.contains("example.invalid/agent:2"), "{images}");
        let names = k8s[0].fields["container_names"].as_str().unwrap_or("");
        assert!(names.contains("sidecar"), "{names}");
        assert!(names.contains("agent"), "{names}");

        // Podman registries.conf: locations and insecure flags are recorded.
        let registries = parse_linux_container(
            "[[registry]]\nlocation = \"mirror.example.invalid\"\ninsecure = true\n",
            "/etc/containers/registries.conf",
            "registries.conf",
        )?;
        let locations = registries[0].fields["registry_locations"]
            .as_str()
            .unwrap_or("");
        assert!(locations.contains("mirror.example.invalid"), "{locations}");
        assert_eq!(registries[0].fields["insecure"], json!(true));
        Ok(())
    }

    #[test]
    fn classifier_and_persistence_edge_cases_are_bounded_and_truthful() -> Result<()> {
        let filter = LinuxCloudArtifactFilter {
            linux_system_artifacts: true,
            aws_cloud_artifacts: false,
        };
        // A .dockerenv at the root of a collected container rootfs exported
        // below the evidence root is still a runtime marker.
        assert_eq!(
            classify_source("/export/container-rootfs/.dockerenv", ".dockerenv", filter),
            Some(SourceKind::LinuxContainer)
        );

        // authorized_keys record names must stay bounded even with a huge comment.
        let long_comment = "a".repeat(300);
        let auth_keys = parse_linux_persistence(
            &format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest {long_comment}\n"),
            "/home/alice/.ssh/authorized_keys",
            "authorized_keys",
            100,
        )?;
        assert_eq!(auth_keys.len(), 1);
        assert!(
            auth_keys[0].name.chars().count() <= 160,
            "authorized_keys record name exceeded its bound: {} chars",
            auth_keys[0].name.chars().count()
        );

        // sudoers @include is a directive (not a username), and secret-looking
        // command arguments on rules are withheld like other commands.
        let sudoers = parse_linux_persistence(
            "@include /etc/sudoers.d/synthetic-dropin\nalice ALL=(root) NOPASSWD: /usr/bin/id --token SYNTH_SUDO_SECRET\n",
            "/etc/sudoers",
            "sudoers",
            100,
        )?;
        assert_eq!(sudoers.len(), 2);
        assert_eq!(sudoers[0].fields["action"], "sudoers_include");
        let sudoers_json = serde_json::to_string(&sudoers)?;
        assert!(
            !sudoers_json.contains("SYNTH_SUDO_SECRET"),
            "sudoers command secret leaked: {sudoers_json}"
        );
        Ok(())
    }
}
