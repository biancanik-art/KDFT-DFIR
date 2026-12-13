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
                commit_source_records(case_path, evidence_id, candidate, &records)?;
                let count = records.len();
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
             lower(name) IN ('passwd','group','os-release','hostname','hosts','credentials','config','.bash_history','.zsh_history','lastlog')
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
        SourceKind::LinuxBinaryLoginLog | SourceKind::LinuxSystemdJournal => unreachable!(),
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
    if hex.len() < 2 || hex.len() % 2 != 0 || hex.len() > 4096 {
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
        insert_opt_str(&mut fields, "raw_timestamp", raw_ts);
        insert_opt_str(&mut fields, "username", account.clone());
        fields.insert("program".to_string(), Value::String("bash".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String("shell_command".to_string()),
        );
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(line, MAX_MESSAGE_CHARS)),
        );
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
            "linux_shell_history",
            bounded_str(line, 120),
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
        insert_opt_str(&mut fields, "raw_timestamp", raw_ts);
        insert_opt_str(&mut fields, "username", account.clone());
        fields.insert("program".to_string(), Value::String("zsh".to_string()));
        fields.insert(
            "action".to_string(),
            Value::String("shell_command".to_string()),
        );
        fields.insert(
            "command".to_string(),
            Value::String(bounded_str(command, MAX_MESSAGE_CHARS)),
        );
        fields.insert(
            "source_log".to_string(),
            Value::String(source_name.to_string()),
        );
        fields.insert("line_number".to_string(), json!(index + 1));
        fields.insert(
            "message".to_string(),
            Value::String(bounded_str(command, MAX_MESSAGE_CHARS)),
        );
        records.push(linux_record(
            "linux_shell_history",
            bounded_str(command, 120),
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
                    "value_length_bytes": value.len(),
                    "value_sha256": sha256_hex(value.as_bytes()),
                    "hash_basis": "exact UTF-8 bytes from the structured source field"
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

fn commit_source_records(
    case_path: &Path,
    evidence_id: i64,
    candidate: &Candidate,
    records: &[DerivedRecord],
) -> Result<()> {
    let mut conn = open_existing_case(case_path)?;
    let case_id = active_case_id(&conn)?;
    ensure_evidence_source(&conn, case_id, evidence_id)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "DELETE FROM filesystem_entries WHERE case_id=?1 AND evidence_id=?2 AND json_valid(metadata_json)=1 AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1 AND json_extract(metadata_json,'$.linux_cloud_source_entry_id')=?3",
        params![case_id, evidence_id, candidate.entry_id],
    )?;
    for (index, record) in records.iter().enumerate() {
        let root = if candidate.kind.family() == "linux" {
            "Linux"
        } else {
            "AWS"
        };
        let logical_path = format!(
            "/Parsed Artifacts/{root}/{}/{:08}.record",
            candidate.entry_id,
            index + 1
        );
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
        if candidate.kind == SourceKind::AwsProfile {
            metadata["sensitive_value_disclosure"] = json!("withheld");
        }
        if record.artifact_kind == "linux_unsupported_source" {
            metadata["diagnostic_only"] = json!(true);
        }
        tx.execute(
            "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,is_deleted,metadata_json,discovered_by_job_id)
             VALUES(?1,?2,?3,?4,'record',0,?5,?6)
             ON CONFLICT(evidence_id,logical_path) DO UPDATE SET name=excluded.name,metadata_json=excluded.metadata_json,discovered_by_job_id=excluded.discovered_by_job_id",
            params![case_id,evidence_id,logical_path,record.name,metadata.to_string(),candidate.source_job_id],
        )?;
        let entry_id: i64 = tx.query_row(
            "SELECT id FROM filesystem_entries WHERE evidence_id=?1 AND logical_path=?2",
            params![evidence_id, logical_path],
            |row| row.get(0),
        )?;
        tx.execute(
            "DELETE FROM filesystem_entry_text_segments WHERE entry_id=?1 AND parser_name=?2",
            params![entry_id, PARSER_NAME],
        )?;
        tx.execute(
            "INSERT INTO filesystem_entry_text_segments(entry_id,parser_name,segment_index,part_name,content,content_encoding,segment_kind,provenance_json) VALUES(?1,?2,0,'normalized-fields',?3,'utf-8','artifact_text',?4)",
            params![entry_id,PARSER_NAME,record.search_text.as_bytes(),json!({"parser":PARSER_NAME,"source_entry_id":candidate.entry_id,"content_scope":"normalized non-secret fields"}).to_string()],
        )?;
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
}
