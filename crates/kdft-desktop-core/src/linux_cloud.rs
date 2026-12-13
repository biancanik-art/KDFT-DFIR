#![forbid(unsafe_code)]

//! Stable, normalized CSV export for native Linux and AWS artifacts.

use anyhow::{bail, Context, Result};
use chrono::{SecondsFormat, Utc};
use kdft_case::{active_case_id, open_existing_case, AtomicOutput};
use rusqlite::TransactionBehavior;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};

const CSV_SCHEMA: &str = "kdft.linux-aws.normalized.v2";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxCloudCsvExportOptions {
    pub evidence_id: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinuxCloudCsvExport {
    pub destination: PathBuf,
    pub manifest_path: PathBuf,
    pub rows_exported: u64,
    pub linux_rows: u64,
    pub aws_rows: u64,
    #[serde(default)]
    pub diagnostic_rows: u64,
    pub exported_at_utc: String,
    pub schema: String,
}

pub struct NativeLinuxCloudExportService;

impl NativeLinuxCloudExportService {
    pub fn export_normalized_csv(
        case_path: &Path,
        destination: &Path,
        options: &LinuxCloudCsvExportOptions,
    ) -> Result<LinuxCloudCsvExport> {
        let manifest_path = manifest_path_for(destination)?;
        if manifest_path.exists() {
            bail!(
                "Linux/AWS export manifest already exists: {}",
                manifest_path.display()
            );
        }
        let mut conn = open_existing_case(case_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let case_id = active_case_id(&tx)?;
        let mut statement = tx.prepare(
            "SELECT id,evidence_id,logical_path,name,metadata_json
             FROM filesystem_entries
             WHERE case_id=?1 AND (?2 IS NULL OR evidence_id=?2)
               AND json_valid(metadata_json)=1
               AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1
             ORDER BY COALESCE(json_extract(metadata_json,'$.artifact_time_utc'),''),id",
        )?;
        let mut rows = statement.query(rusqlite::params![case_id, options.evidence_id])?;
        let mut csv = AtomicOutput::create(destination)?;
        csv.write_all(b"\xEF\xBB\xBF")?;
        write_csv_record(&mut csv, HEADERS.iter().copied())?;
        let mut count = 0_u64;
        let mut linux = 0_u64;
        let mut aws = 0_u64;
        let mut diagnostic = 0_u64;
        while let Some(row) = rows.next()? {
            let entry_id: i64 = row.get(0)?;
            let evidence_id: i64 = row.get(1)?;
            let logical_path: String = row.get(2)?;
            let name: String = row.get(3)?;
            let metadata_text: String = row.get(4)?;
            let metadata: Value = serde_json::from_str(&metadata_text)
                .with_context(|| format!("decoding Linux/AWS metadata for entry {entry_id}"))?;
            let fields = metadata
                .get("normalized_fields")
                .cloned()
                .unwrap_or(Value::Null);
            let family = string(&metadata, "linux_cloud_family");
            let artifact_kind = string(&metadata, "artifact_kind");
            let is_diagnostic = artifact_kind == "linux_unsupported_source"
                || metadata.get("diagnostic_only").and_then(Value::as_bool) == Some(true);
            if is_diagnostic {
                diagnostic += 1;
            } else if family == "linux" {
                linux += 1;
            } else if family == "aws" {
                aws += 1;
            }
            let cell = |key: &str| scalar(&fields, key);
            let secret_summary = fields
                .as_object()
                .map(|map| {
                    map.iter()
                        .filter(|(_, value)| {
                            value.get("value_withheld").and_then(Value::as_bool) == Some(true)
                        })
                        .map(|(key, value)| {
                            format!(
                                "{}:withheld,len={},sha256={}",
                                key,
                                value
                                    .get("value_length_bytes")
                                    .and_then(Value::as_u64)
                                    .unwrap_or(0),
                                value
                                    .get("value_sha256")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(";")
                })
                .unwrap_or_default();
            let cells = vec![
                string(&metadata, "artifact_time_utc"),
                cell("raw_timestamp"),
                string(&metadata, "artifact_kind"),
                name,
                string(&metadata, "category_main"),
                string(&metadata, "category_sub"),
                family,
                string(&metadata, "source_path_exact"),
                cell("hostname"),
                cell("facility"),
                cell("severity"),
                cell("program"),
                cell("pid"),
                cell("username"),
                cell("uid"),
                cell("auid"),
                cell("session"),
                cell("gid"),
                cell("home"),
                cell("shell"),
                cell("group_name"),
                cell("members"),
                cell("executable"),
                cell("command"),
                cell("action"),
                cell("result"),
                cell("package"),
                cell("version"),
                cell("architecture"),
                cell("repository"),
                cell("source_log"),
                cell("line_number"),
                cell("record_number"),
                cell("unsupported_reason"),
                cell("message"),
                cell("event_source"),
                cell("event_name"),
                cell("aws_region"),
                cell("source_ip_address"),
                cell("identity_arn"),
                cell("error_code"),
                cell("finding_type"),
                first_non_empty(&[cell("src_address"), cell("srcaddr")]),
                first_non_empty(&[cell("dst_address"), cell("dstaddr")]),
                cell("srcport"),
                cell("dstport"),
                cell("profile"),
                cell("region"),
                secret_summary,
                serde_json::to_string(&fields)?,
                string(&metadata, "linux_cloud_processor"),
                scalar(&metadata, "source_entry_id"),
                evidence_id.to_string(),
                entry_id.to_string(),
                logical_path,
            ];
            write_csv_record(&mut csv, cells.iter().map(String::as_str))?;
            count = count.saturating_add(1);
        }
        drop(rows);
        drop(statement);
        tx.commit()?;
        let exported_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let manifest = serde_json::json!({
            "schema":CSV_SCHEMA,"exported_at_utc":exported_at_utc,"case_path":case_path.display().to_string(),
            "evidence_id":options.evidence_id,"rows_exported":count,"linux_rows":linux,"aws_rows":aws,"diagnostic_rows":diagnostic,
            "limitations":[
                "Only persisted native normalized rows are exported; source completeness depends on processor coverage.",
                "AWS credential values are never exported. Field name, byte length, and SHA-256 are retained as a value-withheld summary.",
                "Traditional syslog and local package timestamps without a proven year and timezone remain in raw_timestamp with an empty timestamp_utc.",
                "Binary Linux wtmp/btmp/lastlog tables and systemd .journal files are recorded as linux_unsupported_source diagnostics rather than fabricated login/log records."
            ]
        });
        let mut manifest_output = AtomicOutput::create(&manifest_path)?;
        serde_json::to_writer_pretty(&mut manifest_output, &manifest)?;
        manifest_output.write_all(b"\n")?;
        manifest_output.commit()?;
        csv.commit()?;
        Ok(LinuxCloudCsvExport {
            destination: destination.to_path_buf(),
            manifest_path,
            rows_exported: count,
            linux_rows: linux,
            aws_rows: aws,
            diagnostic_rows: diagnostic,
            exported_at_utc,
            schema: CSV_SCHEMA.to_string(),
        })
    }
}

const HEADERS: [&str; 55] = [
    "timestamp_utc",
    "raw_timestamp",
    "artifact_type",
    "name",
    "category",
    "subcategory",
    "family",
    "source_path",
    "hostname",
    "facility",
    "severity",
    "program",
    "pid",
    "username",
    "uid",
    "auid",
    "session",
    "gid",
    "home",
    "shell",
    "group_name",
    "members",
    "executable",
    "command",
    "action",
    "result",
    "package",
    "version",
    "architecture",
    "repository",
    "source_log",
    "line_number",
    "record_number",
    "unsupported_reason",
    "message",
    "event_source",
    "event_name",
    "aws_region",
    "source_ip_address",
    "identity_arn",
    "error_code",
    "finding_type",
    "src_address",
    "dst_address",
    "src_port",
    "dst_port",
    "profile",
    "profile_region",
    "withheld_secret_fields",
    "normalized_fields_json",
    "parser",
    "source_entry_id",
    "evidence_id",
    "entry_id",
    "logical_path",
];

fn first_non_empty(values: &[String]) -> String {
    values
        .iter()
        .find(|v| !v.is_empty())
        .cloned()
        .unwrap_or_default()
}

fn string(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}
fn scalar(value: &Value, key: &str) -> String {
    match value.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(v)) => v.clone(),
        Some(v) => v.to_string(),
    }
}
fn manifest_path_for(destination: &Path) -> Result<PathBuf> {
    let name = destination
        .file_name()
        .and_then(|v| v.to_str())
        .context("CSV destination needs a filename")?;
    Ok(destination.with_file_name(format!("{name}.manifest.json")))
}
fn write_csv_record<'a>(
    writer: &mut dyn Write,
    fields: impl IntoIterator<Item = &'a str>,
) -> Result<()> {
    let mut first = true;
    for field in fields {
        if !first {
            writer.write_all(b",")?;
        }
        first = false;
        writer.write_all(b"\"")?;
        writer.write_all(field.replace('"', "\"\"").as_bytes())?;
        writer.write_all(b"\"")?;
    }
    writer.write_all(b"\r\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{LinuxCloudCsvExportOptions, NativeLinuxCloudExportService, HEADERS};
    use kdft_case::{create_case, CreateCaseOptions};
    use rusqlite::params;
    use std::fs;

    #[test]
    fn exports_normalized_linux_and_aws_rows_without_secret_values() {
        let temp = std::env::temp_dir().join(format!(
            "kdft-linux-aws-csv-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let case_path = temp.join("case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Linux AWS export test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: Some("normalized Linux/AWS CSV".to_string()),
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .unwrap();
        let conn = kdft_case::open_existing_case(&case_path).unwrap();
        conn.execute(
            "INSERT INTO evidence_sources(case_id, source_kind, source_path, display_name)
             VALUES (1, 'folder', 'triage', 'triage')",
            [],
        )
        .unwrap();
        let linux = serde_json::json!({
            "artifact_kind":"linux_account","linux_cloud_derived":true,
            "linux_cloud_processor":"kdft-linux-aws-artifacts-v2","linux_cloud_family":"linux",
            "source_entry_id":10,"source_path_exact":"/etc/passwd",
            "category_main":"Linux Artifacts","category_sub":"Accounts and Groups",
            "artifact_time_utc":null,
            "normalized_fields":{"username":"alice","uid":"1000","gid":"1000","home":"/home/alice","shell":"/bin/bash"}
        });
        let linux_audit = serde_json::json!({
            "artifact_kind":"linux_audit_event","linux_cloud_derived":true,
            "linux_cloud_processor":"kdft-linux-aws-artifacts-v2","linux_cloud_family":"linux",
            "source_entry_id":12,"source_path_exact":"/var/log/audit/audit.log",
            "category_main":"Linux Artifacts","category_sub":"Audit Logs",
            "artifact_time_utc":"2026-04-01T10:15:22.123Z",
            "normalized_fields":{
                "raw_timestamp":"audit(1775038522.123:42)",
                "hostname":"suse-app01",
                "program":"sudo",
                "pid":"4401",
                "username":"alice",
                "uid":"1000",
                "auid":"1000",
                "session":"7",
                "executable":"/usr/bin/sudo",
                "command":"/usr/bin/id \"quoted\"",
                "action":"EXECVE",
                "result":"success",
                "source_log":"audit.log",
                "line_number":1,
                "record_number":"42",
                "src_address":"10.1.2.3",
                "message":"type=EXECVE msg=audit(1775038522.123:42)"
            }
        });
        let linux_zypp = serde_json::json!({
            "artifact_kind":"linux_package_event","linux_cloud_derived":true,
            "linux_cloud_processor":"kdft-linux-aws-artifacts-v2","linux_cloud_family":"linux",
            "source_entry_id":13,"source_path_exact":"/var/log/zypp/history",
            "category_main":"Linux Artifacts","category_sub":"Package History",
            "artifact_time_utc":null,
            "normalized_fields":{
                "raw_timestamp":"2026-04-01 09:10:15",
                "action":"install",
                "program":"zypp",
                "package":"curl",
                "version":"8.6.0-1.1",
                "architecture":"x86_64",
                "repository":"oss-update",
                "username":"root",
                "hostname":"suse-app01",
                "source_log":"history",
                "line_number":2
            }
        });
        let linux_unsupported = serde_json::json!({
            "artifact_kind":"linux_unsupported_source","linux_cloud_derived":true,
            "linux_cloud_processor":"kdft-linux-aws-artifacts-v2","linux_cloud_family":"linux",
            "source_entry_id":14,"source_path_exact":"/var/log/wtmp",
            "category_main":"Linux Artifacts","category_sub":"Unsupported Binary Logs",
            "artifact_time_utc":null,
            "normalized_fields":{
                "source_log":"wtmp",
                "action":"unsupported_binary_source",
                "result":"unsupported",
                "unsupported_reason":"Detected binary Linux utmp/wtmp/btmp login log."
            }
        });
        let aws = serde_json::json!({
            "artifact_kind":"aws_profile","linux_cloud_derived":true,
            "linux_cloud_processor":"kdft-linux-aws-artifacts-v2","linux_cloud_family":"aws",
            "source_entry_id":11,"source_path_exact":"/home/alice/.aws/credentials",
            "category_main":"AWS Cloud Artifacts","category_sub":"AWS Profiles",
            "artifact_time_utc":null,
            "normalized_fields":{
                "profile":"default","region":"eu-central-1",
                "aws_access_key_id":{"value_withheld":true,"value_length_bytes":20,"value_sha256":"abc123"}
            }
        });
        for (path, name, metadata) in [
            ("/Parsed Artifacts/Linux/10/00000001.record", "alice", linux),
            (
                "/Parsed Artifacts/Linux/12/00000001.record",
                "EXECVE (alice)",
                linux_audit,
            ),
            (
                "/Parsed Artifacts/Linux/13/00000001.record",
                "install curl (8.6.0-1.1)",
                linux_zypp,
            ),
            (
                "/Parsed Artifacts/Linux/14/00000001.record",
                "Unsupported binary source: wtmp",
                linux_unsupported,
            ),
            ("/Parsed Artifacts/AWS/11/00000001.record", "default", aws),
        ] {
            conn.execute(
                "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,metadata_json)
                 VALUES(1,1,?1,?2,'record',?3)",
                params![path, name, metadata.to_string()],
            )
            .unwrap();
        }
        drop(conn);

        let destination = temp.join("Linux_AWS_Artifacts.csv");
        let export = NativeLinuxCloudExportService::export_normalized_csv(
            &case_path,
            &destination,
            &LinuxCloudCsvExportOptions::default(),
        )
        .unwrap();
        assert_eq!(export.rows_exported, 5);
        assert_eq!(export.linux_rows, 3);
        assert_eq!(export.aws_rows, 1);
        assert_eq!(export.diagnostic_rows, 1);
        assert_eq!(export.schema, "kdft.linux-aws.normalized.v2");
        let bytes = fs::read(&destination).unwrap();
        assert!(bytes.starts_with(b"\xEF\xBB\xBF"));
        let csv = String::from_utf8_lossy(&bytes);
        assert_eq!(
            csv.lines().next().unwrap().matches(',').count(),
            HEADERS.len() - 1
        );
        assert!(csv.contains("raw_timestamp"));
        assert!(csv.contains("audit(1775038522.123:42)"));
        assert!(csv.contains("2026-04-01T10:15:22.123Z"));
        assert!(csv.contains("suse-app01"));
        assert!(csv.contains("oss-update"));
        assert!(csv.contains("8.6.0-1.1"));
        assert!(csv.contains("x86_64"));
        assert!(csv.contains("Detected binary Linux utmp/wtmp/btmp login log."));
        assert!(csv.contains("/usr/bin/id \"\"quoted\"\""));
        assert!(csv.contains("aws_access_key_id:withheld,len=20,sha256=abc123"));
        assert!(!csv.contains("DO_NOT_EXPORT_SECRET"));
        let manifest_text = fs::read_to_string(&export.manifest_path).unwrap();
        assert!(!manifest_text.contains("DO_NOT_EXPORT_SECRET"));
        let manifest: serde_json::Value = serde_json::from_str(&manifest_text).unwrap();
        assert_eq!(manifest["schema"], "kdft.linux-aws.normalized.v2");
        assert_eq!(manifest["rows_exported"], 5);
        assert_eq!(manifest["linux_rows"], 3);
        assert_eq!(manifest["aws_rows"], 1);
        assert_eq!(manifest["diagnostic_rows"], 1);
        assert!(manifest["limitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("wtmp/btmp/lastlog")));
        assert_eq!(HEADERS.len(), 55);

        fs::remove_dir_all(temp).unwrap();
    }
}
