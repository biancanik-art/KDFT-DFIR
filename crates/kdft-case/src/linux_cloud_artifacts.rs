//! Native, bounded Linux and AWS artifact normalization.
//!
//! The processor accepts both files indexed from disk images and files from
//! KAPE/Binalyze-style triage folders. AWS credential values are never stored:
//! only field name, byte length, and SHA-256 are retained.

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

const PARSER_NAME: &str = "kdft-linux-aws-artifacts-v1";
const MAX_SOURCE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DECOMPRESSED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_RECORDS_PER_SOURCE: usize = 100_000;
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
    pub sources_failed: usize,
    pub linux_records_indexed: usize,
    pub aws_records_indexed: usize,
    pub records_indexed: usize,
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
    LinuxLog,
    AwsProfile,
    CloudTrail,
    GuardDuty,
    VpcFlow,
}

impl SourceKind {
    fn family(self) -> &'static str {
        match self {
            Self::LinuxPasswd | Self::LinuxGroup | Self::LinuxOsRelease | Self::LinuxLog => "linux",
            _ => "aws",
        }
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
    let candidates = collect_candidates(case_path, evidence_id, filter)?;
    let mut result = LinuxCloudArtifactParseResult {
        evidence_id,
        sources_seen: candidates.len(),
        status: "completed".to_string(),
        ..LinuxCloudArtifactParseResult::default()
    };
    super::progress::progress_set_unit("Linux/AWS sources");
    super::progress::progress_set_total(Some(candidates.len() as u64));
    let mut session = EvidenceReadSession::open(case_path)?;
    for candidate in candidates {
        super::progress::check_cancellation()?;
        super::progress::progress_current(candidate.logical_path.clone());
        let parsed = read_and_parse_candidate(&mut session, evidence_id, &candidate);
        match parsed {
            Ok((records, was_truncated)) => {
                commit_source_records(case_path, evidence_id, &candidate, &records)?;
                result.sources_parsed = result.sources_parsed.saturating_add(1);
                result.truncated |= was_truncated;
                let count = records.len();
                if candidate.kind.family() == "linux" {
                    result.linux_records_indexed =
                        result.linux_records_indexed.saturating_add(count);
                } else {
                    result.aws_records_indexed = result.aws_records_indexed.saturating_add(count);
                }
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
                super::progress::progress_error(Some(candidate.logical_path.clone()));
            }
        }
        super::progress::progress_advance(candidate.logical_path);
    }
    super::progress::progress_set_total(None);
    result.records_indexed = result
        .linux_records_indexed
        .saturating_add(result.aws_records_indexed);
    result.status = if result.sources_failed > 0 || result.truncated {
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
             lower(name) IN ('passwd','group','os-release','credentials','config')
             OR lower(name) LIKE 'auth.log%'
             OR lower(name) LIKE 'secure%'
             OR lower(name) LIKE 'syslog%'
             OR lower(name) LIKE 'messages%'
             OR lower(name) LIKE 'kern.log%'
             OR lower(name) LIKE 'audit.log%'
             OR lower(name) LIKE 'maillog%'
             OR lower(name) LIKE 'cloud-init.log%'
             OR lower(name) LIKE 'cloud-init-output.log%'
             OR lower(name) LIKE '%cloudtrail%.json%'
             OR lower(name) LIKE '%guardduty%.json%'
             OR lower(name) LIKE '%vpc%flow%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/.aws/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/cloudtrail/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/guardduty/%'
             OR lower(replace(logical_path, '\\', '/')) LIKE '%/var/log/%'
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

fn classify_source(path: &str, name: &str, filter: LinuxCloudArtifactFilter) -> Option<SourceKind> {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = name.to_ascii_lowercase();
    let uncompressed_name = name
        .strip_suffix(".gz")
        .unwrap_or(&name)
        .trim_end_matches(|character: char| character == '.' || character.is_ascii_digit());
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
        match uncompressed_name {
            "passwd" => return Some(SourceKind::LinuxPasswd),
            "group" => return Some(SourceKind::LinuxGroup),
            "os-release" => return Some(SourceKind::LinuxOsRelease),
            "auth.log"
            | "secure"
            | "syslog"
            | "messages"
            | "kern.log"
            | "audit.log"
            | "maillog"
            | "cloud-init.log"
            | "cloud-init-output.log" => return Some(SourceKind::LinuxLog),
            _ => {}
        }
    }
    None
}

fn read_and_parse_candidate(
    session: &mut EvidenceReadSession,
    evidence_id: i64,
    candidate: &Candidate,
) -> Result<(Vec<DerivedRecord>, bool)> {
    let compressed = read_filesystem_entry_bounded_in_session(
        session,
        candidate.entry_id,
        evidence_id,
        MAX_SOURCE_BYTES,
    )?;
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
    let mut records = match candidate.kind {
        SourceKind::LinuxPasswd => parse_passwd(&text),
        SourceKind::LinuxGroup => parse_group(&text),
        SourceKind::LinuxOsRelease => parse_os_release(&text),
        SourceKind::LinuxLog => parse_linux_log(&text, &candidate.name),
        SourceKind::AwsProfile => parse_aws_profile(&text),
        SourceKind::CloudTrail => parse_cloudtrail(&text)?,
        SourceKind::GuardDuty => parse_guardduty(&text)?,
        SourceKind::VpcFlow => parse_vpc_flow(&text),
    };
    let truncated = records.len() > MAX_RECORDS_PER_SOURCE;
    records.truncate(MAX_RECORDS_PER_SOURCE);
    Ok((records, truncated))
}

fn linux_record(
    kind: &str,
    name: String,
    timestamp: Option<String>,
    fields: Value,
) -> DerivedRecord {
    DerivedRecord {
        artifact_kind: kind.to_string(),
        name,
        category_main: "Linux Artifacts".to_string(),
        category_sub: match kind {
            "linux_account" | "linux_group" => "Accounts and Groups",
            "linux_host" => "Host Configuration",
            _ => "System and Authentication Logs",
        }
        .to_string(),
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

fn parse_passwd(text: &str) -> Vec<DerivedRecord> {
    text.lines().filter_map(|line| {
        if line.trim().is_empty() || line.starts_with('#') { return None; }
        let p: Vec<&str> = line.split(':').collect();
        if p.len() < 7 { return None; }
        let fields = json!({"username":p[0],"credential_marker":p[1],"uid":p[2],"gid":p[3],"gecos":p[4],"home":p[5],"shell":p[6]});
        Some(linux_record("linux_account", p[0].to_string(), None, fields))
    }).collect()
}

fn parse_group(text: &str) -> Vec<DerivedRecord> {
    text.lines().filter_map(|line| {
        if line.trim().is_empty() || line.starts_with('#') { return None; }
        let p: Vec<&str> = line.split(':').collect();
        if p.len() < 4 { return None; }
        let fields = json!({"group_name":p[0],"credential_marker":p[1],"gid":p[2],"members":p[3].split(',').filter(|v| !v.is_empty()).collect::<Vec<_>>()});
        Some(linux_record("linux_group", p[0].to_string(), None, fields))
    }).collect()
}

fn parse_os_release(text: &str) -> Vec<DerivedRecord> {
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
        let value = Value::Object(fields);
        vec![linux_record(
            "linux_host",
            "Linux OS release".to_string(),
            None,
            value,
        )]
    }
}

fn parse_linux_log(text: &str, source_name: &str) -> Vec<DerivedRecord> {
    text.lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line.trim_end();
            if line.is_empty() {
                return None;
            }
            let timestamp = line.split_whitespace().next().and_then(normalize_timestamp);
            let audit_epoch = line
                .find("msg=audit(")
                .and_then(|start| {
                    line[start + 10..]
                        .split([':', ')'])
                        .next()?
                        .parse::<f64>()
                        .ok()
                })
                .and_then(epoch_to_utc);
            let fields = json!({"source_log":source_name,"line_number":index + 1,"message":line});
            Some(linux_record(
                "linux_log_event",
                format!("{} line {}", source_name, index + 1),
                audit_epoch.or(timestamp),
                fields,
            ))
        })
        .collect()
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
            fields.insert(key, json!({"value_withheld":true,"value_length_bytes":value.len(),"value_sha256":sha256_hex(value.as_bytes()),"hash_basis":"exact UTF-8 bytes from the structured source field"}));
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
    Ok(values.into_iter().filter_map(|record| {
        let event_name = record.get("eventName")?.as_str().unwrap_or("CloudTrail event");
        let timestamp = record.get("eventTime").and_then(Value::as_str).and_then(normalize_timestamp);
        let identity = record.get("userIdentity").unwrap_or(&Value::Null);
        let fields = json!({
            "event_time": record.get("eventTime"), "event_source": record.get("eventSource"),
            "event_name": record.get("eventName"), "event_version": record.get("eventVersion"),
            "aws_region": record.get("awsRegion"), "source_ip_address": record.get("sourceIPAddress"),
            "user_agent": record.get("userAgent"), "error_code": record.get("errorCode"),
            "error_message": record.get("errorMessage"), "request_id": record.get("requestID"),
            "event_id": record.get("eventID"), "read_only": record.get("readOnly"),
            "management_event": record.get("managementEvent"), "recipient_account_id": record.get("recipientAccountId"),
            "user_identity_type": identity.get("type"), "principal_id": identity.get("principalId"),
            "identity_arn": identity.get("arn"), "identity_account_id": identity.get("accountId"),
            "identity_user_name": identity.get("userName")
        });
        Some(aws_record("aws_cloudtrail_event", event_name.to_string(), timestamp, fields))
    }).collect())
}

fn parse_guardduty(text: &str) -> Result<Vec<DerivedRecord>> {
    let values = json_records(text, "Findings")?;
    Ok(values.into_iter().map(|record| {
        let finding_type = record.get("type").and_then(Value::as_str).unwrap_or("GuardDuty finding");
        let timestamp = record.get("updatedAt").or_else(|| record.get("createdAt")).and_then(Value::as_str).and_then(normalize_timestamp);
        let fields = json!({
            "finding_id":record.get("id"),"finding_type":record.get("type"),"severity":record.get("severity"),
            "title":record.get("title"),"description":record.get("description"),"region":record.get("region"),
            "account_id":record.get("accountId"),"created_at":record.get("createdAt"),"updated_at":record.get("updatedAt"),
            "resource_type":record.pointer("/resource/resourceType"),"action_type":record.pointer("/service/action/actionType"),
            "archived":record.pointer("/service/archived")
        });
        aws_record("aws_guardduty_finding", finding_type.to_string(), timestamp, fields)
    }).collect())
}

fn parse_vpc_flow(text: &str) -> Vec<DerivedRecord> {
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

fn normalize_timestamp(value: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(value).ok().map(|v| {
        v.with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Micros, true)
    })
}

fn epoch_to_utc(value: f64) -> Option<String> {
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
            .filter(|(key, _)| !key.contains("sha256"))
            .map(|(key, value)| {
                format!(
                    "{key}={}",
                    value.as_str().unwrap_or_else(|| if value.is_null() {
                        ""
                    } else {
                        "[structured]"
                    })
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
        let mut metadata = json!({
            "artifact_kind":record.artifact_kind,"linux_cloud_derived":true,"linux_cloud_processor":PARSER_NAME,
            "linux_cloud_family":candidate.kind.family(),"linux_cloud_source_entry_id":candidate.entry_id,
            "source_entry_id":candidate.entry_id,"source_path_exact":candidate.logical_path,
            "source_name":candidate.name,"category_main":record.category_main,"category_sub":record.category_sub,
            "artifact_time_utc":record.timestamp_utc,"timeline_timestamp_type":"artifact event time (UTC)",
            "normalized_fields":record.fields,"raw_source_value_disclosure":"not copied; normalized safe fields only"
        });
        if candidate.kind == SourceKind::AwsProfile {
            metadata["sensitive_value_disclosure"] = json!("withheld");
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
    use std::fs;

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
    fn linux_accounts_and_audit_timestamp_are_normalized() {
        let accounts = parse_passwd("alice:x:1000:1000:Alice:/home/alice:/bin/bash\n");
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].fields["username"], "alice");
        let events = parse_linux_log(
            "type=USER_LOGIN msg=audit(1785240000.250:10): pid=1 result=success",
            "audit.log",
        );
        assert_eq!(events.len(), 1);
        assert!(events[0].timestamp_utc.is_some());
    }

    #[test]
    fn candidate_classifier_respects_selected_families() {
        let linux_only = LinuxCloudArtifactFilter {
            linux_system_artifacts: true,
            aws_cloud_artifacts: false,
        };
        assert_eq!(
            classify_source("/etc/passwd", "passwd", linux_only),
            Some(SourceKind::LinuxPasswd)
        );
        assert_eq!(
            classify_source("/home/a/.aws/credentials", "credentials", linux_only),
            None
        );
    }

    #[test]
    fn folder_triage_is_parsed_and_persisted_without_secret_values() -> Result<()> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("kdft-linux-aws-{nonce}"));
        let case_path = root.with_extension("kdft");
        fs::create_dir_all(root.join("etc"))?;
        fs::create_dir_all(root.join("home/alice/.aws"))?;
        fs::write(
            root.join("etc/passwd"),
            b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
        )?;
        fs::write(
            root.join("home/alice/.aws/credentials"),
            b"[default]\naws_access_key_id=DO_NOT_PERSIST_ACCESS\naws_secret_access_key=DO_NOT_PERSIST_SECRET\nregion=eu-central-1\n",
        )?;
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Linux AWS test".to_string(),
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
        let result = parse_linux_cloud_artifacts(
            &case_path,
            evidence_id,
            LinuxCloudArtifactFilter::default(),
        )?;
        assert_eq!(result.linux_records_indexed, 1);
        assert_eq!(result.aws_records_indexed, 1);
        let conn = open_existing_case(&case_path)?;
        let metadata: String = conn.query_row(
            "SELECT group_concat(metadata_json, '') FROM filesystem_entries WHERE evidence_id=?1 AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1",
            [evidence_id],
            |row| row.get(0),
        )?;
        assert!(!metadata.contains("DO_NOT_PERSIST_ACCESS"));
        assert!(!metadata.contains("DO_NOT_PERSIST_SECRET"));
        assert!(metadata.contains("value_withheld"));
        drop(conn);
        let _ = fs::remove_file(&case_path);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
