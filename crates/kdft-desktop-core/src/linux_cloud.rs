#![forbid(unsafe_code)]

//! Stable, normalized CSV export for native Linux and AWS artifacts.

use anyhow::{bail, Context, Result};
use chrono::{NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use kdft_case::{active_case_id, open_existing_case, AtomicOutput};
use rusqlite::{params, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};

const CSV_SCHEMA: &str = "kdft.linux-aws.normalized.v2";

/// Hard bound for one Linux/AWS CSV export, aligned with the generic
/// streaming category export cap in kdft-ui. Requests matching more rows
/// are rejected clearly instead of producing an unbounded file.
pub const MAX_LINUX_AWS_CSV_EXPORT_ROWS: u64 = 250_000;
const MAX_CATEGORY_FILTER_CHARS: usize = 128;
const MAX_NAME_FILTER_CHARS: usize = 512;

/// Filter options mirroring the visible artifact-table query semantics
/// (category, subcategory, name/extension/type contains-filters, UTC range
/// over the record's proven `artifact_time_utc`, deleted-only flags filter,
/// and evidence scope). Empty/`None` means "no filter" exactly as in the
/// paged table query.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxCloudCsvExportOptions {
    pub evidence_id: Option<i64>,
    #[serde(default)]
    pub category_main: Option<String>,
    #[serde(default)]
    pub category_sub: Option<String>,
    #[serde(default)]
    pub name_filter: Option<String>,
    #[serde(default)]
    pub extension_filter: Option<String>,
    #[serde(default)]
    pub entry_type_filter: Option<String>,
    #[serde(default)]
    pub date_from_utc: Option<String>,
    #[serde(default)]
    pub date_to_utc: Option<String>,
    #[serde(default)]
    pub deleted_only: bool,
}

struct ValidatedExportFilters {
    category_main: String,
    category_sub: Option<String>,
    name_filter: String,
    name_filter_norm: String,
    extension_filter: String,
    type_filter: String,
    date_active: i64,
    from_utc: String,
    to_utc: String,
    deleted_only: bool,
}

fn bounded_filter(value: &Option<String>, label: &str, max_chars: usize) -> Result<String> {
    let text = value.as_deref().unwrap_or("").trim().to_string();
    if text.chars().count() > max_chars {
        bail!("{label} filter exceeds {max_chars} characters");
    }
    Ok(text)
}

fn parse_export_datetime(value: &str, label: &str) -> Result<NaiveDateTime> {
    let trimmed = value.trim();
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Ok(parsed.naive_utc());
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(parsed) = NaiveDateTime::parse_from_str(trimmed, format) {
            return Ok(parsed);
        }
    }
    if let Ok(date) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
        return date
            .and_hms_opt(0, 0, 0)
            .context("normalizing the date filter to midnight UTC");
    }
    bail!("invalid {label} date filter '{trimmed}': expected RFC3339 or YYYY-MM-DD[ HH:MM:SS] UTC")
}

fn validate_export_filters(options: &LinuxCloudCsvExportOptions) -> Result<ValidatedExportFilters> {
    let category_main = bounded_filter(
        &options.category_main,
        "category",
        MAX_CATEGORY_FILTER_CHARS,
    )?;
    let category_sub_raw = bounded_filter(
        &options.category_sub,
        "subcategory",
        MAX_CATEGORY_FILTER_CHARS,
    )?;
    let category_sub = options.category_sub.as_ref().map(|_| category_sub_raw);
    let name_filter =
        bounded_filter(&options.name_filter, "name", MAX_NAME_FILTER_CHARS)?.to_ascii_lowercase();
    let extension_filter = bounded_filter(
        &options.extension_filter,
        "extension",
        MAX_CATEGORY_FILTER_CHARS,
    )?
    .trim_start_matches('.')
    .to_ascii_lowercase();
    let type_filter = bounded_filter(
        &options.entry_type_filter,
        "entry type",
        MAX_CATEGORY_FILTER_CHARS,
    )?
    .to_ascii_lowercase();
    let from_raw = options
        .date_from_utc
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_string();
    let to_raw = options
        .date_to_utc
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_string();
    let date_active = i64::from(!from_raw.is_empty() || !to_raw.is_empty());
    let from_parsed = if from_raw.is_empty() {
        None
    } else {
        Some(parse_export_datetime(&from_raw, "from")?)
    };
    let to_parsed = if to_raw.is_empty() {
        None
    } else {
        Some(parse_export_datetime(&to_raw, "to")?)
    };
    if let (Some(from), Some(to)) = (from_parsed, to_parsed) {
        if from > to {
            bail!("invalid date range filter: from_utc is after to_utc");
        }
    }
    Ok(ValidatedExportFilters {
        category_main,
        category_sub,
        name_filter: name_filter.clone(),
        name_filter_norm: name_filter.replace('\\', "/"),
        extension_filter,
        type_filter,
        date_active,
        from_utc: if from_raw.is_empty() {
            "0000-01-01T00:00:00Z".to_string()
        } else {
            from_raw
        },
        to_utc: if to_raw.is_empty() {
            "9999-12-31T23:59:59.999Z".to_string()
        } else {
            to_raw
        },
        deleted_only: options.deleted_only,
    })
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
        let filters = validate_export_filters(options)?;
        let mut conn = open_existing_case(case_path)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let case_id = active_case_id(&tx)?;
        // Filter predicates mirror the visible artifact-table query exactly
        // (category/subcategory equality, name/extension/type contains,
        // UTC range over the proven artifact timestamp, deleted flags), so
        // the export contains precisely the records the examiner sees,
        // across every page. Ordering stays the export's stable
        // (artifact_time_utc, id) order.
        const FILTER_WHERE: &str = "
               AND (?3 = '' OR COALESCE(json_extract(metadata_json,'$.category_main'),'Uncategorized') = ?3)
               AND (?4 = 1 OR COALESCE(json_extract(metadata_json,'$.category_sub'),'') = ?5)
               AND (?6 = ''
                    OR instr(lower(name), ?6) > 0
                    OR instr(lower(name), ?7) > 0
                    OR instr(lower(logical_path), ?6) > 0
                    OR instr(lower(logical_path), ?7) > 0)
               AND (?8 = ''
                    OR instr(lower(COALESCE(json_extract(metadata_json,'$.file_extension'),'')) , ?8) > 0
                    OR instr(lower(name), '.' || ?8) > 0)
               AND (?9 = ''
                    OR instr(lower(entry_kind), ?9) > 0
                    OR instr(lower(COALESCE(json_extract(metadata_json,'$.artifact_kind'),'')) , ?9) > 0
                    OR instr(lower(COALESCE(json_extract(metadata_json,'$.category_detail'),'')) , ?9) > 0)
               AND (?10 = 0 OR (datetime(json_extract(metadata_json,'$.artifact_time_utc')) BETWEEN datetime(?11) AND datetime(?12)))
               AND (?13 = 0 OR instr(lower(metadata_json), 'deleted') > 0)";
        let category_sub_is_null = i64::from(filters.category_sub.is_none());
        let category_sub_value = filters.category_sub.clone().unwrap_or_default();
        let deleted_only_flag = i64::from(filters.deleted_only);
        let count_sql = format!(
            "SELECT COUNT(*) FROM filesystem_entries
             WHERE case_id=?1 AND (?2 IS NULL OR evidence_id=?2)
               AND json_valid(metadata_json)=1
               AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1
               {FILTER_WHERE}"
        );
        let matching: u64 = tx
            .query_row(
                &count_sql,
                params![
                    case_id,
                    options.evidence_id,
                    filters.category_main,
                    category_sub_is_null,
                    category_sub_value,
                    filters.name_filter,
                    filters.name_filter_norm,
                    filters.extension_filter,
                    filters.type_filter,
                    filters.date_active,
                    filters.from_utc,
                    filters.to_utc,
                    deleted_only_flag
                ],
                |row| row.get::<_, i64>(0),
            )
            .map(|count| u64::try_from(count).unwrap_or(0))?;
        if matching > MAX_LINUX_AWS_CSV_EXPORT_ROWS {
            bail!(
                "Linux/AWS CSV export matched {matching} rows, exceeding the {MAX_LINUX_AWS_CSV_EXPORT_ROWS} row safety bound; narrow the filters"
            );
        }
        let mut statement = tx.prepare(&format!(
            "SELECT id,evidence_id,logical_path,name,metadata_json
             FROM filesystem_entries
             WHERE case_id=?1 AND (?2 IS NULL OR evidence_id=?2)
               AND json_valid(metadata_json)=1
               AND COALESCE(json_extract(metadata_json,'$.linux_cloud_derived'),0)=1
               {FILTER_WHERE}
             ORDER BY COALESCE(json_extract(metadata_json,'$.artifact_time_utc'),''),id"
        ))?;
        let mut rows = statement.query(params![
            case_id,
            options.evidence_id,
            filters.category_main,
            category_sub_is_null,
            category_sub_value,
            filters.name_filter,
            filters.name_filter_norm,
            filters.extension_filter,
            filters.type_filter,
            filters.date_active,
            filters.from_utc,
            filters.to_utc,
            deleted_only_flag
        ])?;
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
                                "{}:withheld,present={}",
                                key,
                                value
                                    .get("value_present")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false)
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
        if count != matching {
            bail!(
                "Linux/AWS CSV export wrote {count} rows but matched {matching}; refusing to commit an inconsistent export"
            );
        }
        drop(rows);
        drop(statement);
        tx.commit()?;
        let exported_at_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true);
        let manifest = serde_json::json!({
            "schema":CSV_SCHEMA,"exported_at_utc":exported_at_utc,"case_path":case_path.display().to_string(),
            "evidence_id":options.evidence_id,"rows_exported":count,"linux_rows":linux,"aws_rows":aws,"diagnostic_rows":diagnostic,
            "filters":{
                "category_main":filters.category_main,
                "category_sub":filters.category_sub,
                "name_filter":filters.name_filter,
                "extension_filter":filters.extension_filter,
                "entry_type_filter":filters.type_filter,
                "date_from_utc":options.date_from_utc,
                "date_to_utc":options.date_to_utc,
                "deleted_only":filters.deleted_only,
            },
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
                "aws_access_key_id":{"value_withheld":true,"value_present":true}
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
        assert!(csv.contains("aws_access_key_id:withheld,present=true"));
        assert!(!csv.contains("sha256="));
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

    #[test]
    fn filtered_export_matches_visible_table_filters_and_validates_input() {
        use super::LinuxCloudCsvExportOptions;

        let temp = std::env::temp_dir().join(format!(
            "kdft-linux-aws-csv-filtered-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&temp).unwrap();
        let case_path = temp.join("filtered_case.kdft");
        create_case(
            &case_path,
            CreateCaseOptions {
                name: "Linux AWS filtered export test".to_string(),
                examiner_name: None,
                case_number: None,
                case_type: None,
                description: None,
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .unwrap();
        let conn = kdft_case::open_existing_case(&case_path).unwrap();
        conn.execute(
            "INSERT INTO evidence_sources(case_id, source_kind, source_path, display_name)
             VALUES (1, 'folder', 'triage-a', 'A'), (1, 'folder', 'triage-b', 'B')",
            [],
        )
        .unwrap();
        let row = |kind: &str, family: &str, sub: &str, time: Option<&str>| {
            serde_json::json!({
                "artifact_kind": kind,
                "linux_cloud_derived": true,
                "linux_cloud_processor": "kdft-linux-aws-artifacts-v2",
                "linux_cloud_family": family,
                "source_entry_id": 99,
                "source_path_exact": "/synthetic/source.log",
                "category_main": if family == "aws" { "AWS Cloud Artifacts" } else { "Linux Artifacts" },
                "category_sub": sub,
                "artifact_time_utc": time,
                "normalized_fields": {
                    "message": if kind == "linux_audit_event" {
                        "synthetic row FILTERED_MARKER_SECRET".to_string()
                    } else {
                        format!("synthetic row {kind}")
                    },
                    "aws_secret_access_key": {
                        "value_withheld": true, "value_present": true
                    }
                }
            })
        };
        let fixtures: [(i64, &str, &str, serde_json::Value, Option<&str>); 5] = [
            (
                1,
                "/Parsed Artifacts/Linux/1/00000001.record",
                "agent.service",
                row(
                    "linux_service_unit",
                    "linux",
                    "Services",
                    Some("2026-04-03T00:00:00Z"),
                ),
                None,
            ),
            (
                1,
                "/Parsed Artifacts/Linux/1/00000002.record",
                "audit event",
                row(
                    "linux_audit_event",
                    "linux",
                    "Audit Logs",
                    Some("2026-04-02T00:00:00Z"),
                ),
                None,
            ),
            (
                1,
                "/Parsed Artifacts/AWS/1/00000001.record",
                "aws-profile-row",
                row("aws_profile", "aws", "AWS Profiles", None),
                None,
            ),
            (
                2,
                "/Parsed Artifacts/Linux/2/00000001.record",
                "agent.service",
                row(
                    "linux_service_unit",
                    "linux",
                    "Services",
                    Some("2026-04-03T00:00:00Z"),
                ),
                None,
            ),
            (
                1,
                "/Parsed Artifacts/Linux/1/00000003.record",
                "undated-row",
                row("linux_package_event", "linux", "Package History", None),
                None,
            ),
        ];
        for (evidence_id, path, name, metadata, _) in fixtures {
            conn.execute(
                "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,metadata_json)
                 VALUES(1,?1,?2,?3,'record',?4)",
                params![evidence_id, path, name, metadata.to_string()],
            )
            .unwrap();
        }
        drop(conn);

        let export = |label: &str, options: LinuxCloudCsvExportOptions| {
            let destination = temp.join(format!("{label}.csv"));
            let result = NativeLinuxCloudExportService::export_normalized_csv(
                &case_path,
                &destination,
                &options,
            );
            (destination, result)
        };

        // Category + subcategory + evidence scope: exactly the service row.
        let (dest, result) = export(
            "by-category",
            LinuxCloudCsvExportOptions {
                evidence_id: Some(1),
                category_main: Some("Linux Artifacts".to_string()),
                category_sub: Some("Services".to_string()),
                ..Default::default()
            },
        );
        let result = result.unwrap();
        assert_eq!(result.rows_exported, 1);
        let csv = fs::read_to_string(&dest).unwrap();
        assert!(csv.contains("agent.service"));
        assert!(!csv.contains("audit event"));
        assert!(!csv.contains("aws-profile-row"));
        assert!(csv.contains("aws_secret_access_key:withheld"));
        assert!(
            !csv.contains("FILTERED_MARKER_SECRET"),
            "filtered-out/plaintext secret leaked"
        );

        // Name filter matches name/logical path case-insensitively.
        let (_dest, result) = export(
            "by-name",
            LinuxCloudCsvExportOptions {
                name_filter: Some("AGENT.SERVICE".to_string()),
                ..Default::default()
            },
        );
        let result = result.unwrap();
        assert_eq!(
            result.rows_exported, 2,
            "both evidences' agent rows match name"
        );

        // UTC range over proven artifact_time_utc (undated rows excluded).
        let (dest, result) = export(
            "by-date",
            LinuxCloudCsvExportOptions {
                evidence_id: Some(1),
                date_from_utc: Some("2026-04-02".to_string()),
                date_to_utc: Some("2026-04-03T23:59:59Z".to_string()),
                ..Default::default()
            },
        );
        let result = result.unwrap();
        assert_eq!(result.rows_exported, 2, "audit + service in range");
        let csv = fs::read_to_string(&dest).unwrap();
        assert!(csv.contains("2026-04-03T00:00:00Z"));
        assert!(!csv.contains("undated-row"));

        // Zero-match export is a valid header-only CSV with a manifest.
        let (dest, result) = export(
            "zero-match",
            LinuxCloudCsvExportOptions {
                name_filter: Some("no-such-row-xyz".to_string()),
                ..Default::default()
            },
        );
        let result = result.unwrap();
        assert_eq!(result.rows_exported, 0);
        let csv = fs::read_to_string(&dest).unwrap();
        assert_eq!(csv.lines().count(), 1, "header only: {csv:?}");

        // Invalid and oversized filters are rejected clearly.
        let (_, result) = export(
            "bad-date",
            LinuxCloudCsvExportOptions {
                date_from_utc: Some("not-a-date".to_string()),
                ..Default::default()
            },
        );
        assert!(result.is_err(), "invalid date must be rejected");
        let (_, result) = export(
            "oversized-name",
            LinuxCloudCsvExportOptions {
                name_filter: Some("x".repeat(600)),
                ..Default::default()
            },
        );
        assert!(result.is_err(), "oversized name filter must be rejected");
        let (_, result) = export(
            "inverted-range",
            LinuxCloudCsvExportOptions {
                date_from_utc: Some("2026-04-03".to_string()),
                date_to_utc: Some("2026-04-01".to_string()),
                ..Default::default()
            },
        );
        assert!(result.is_err(), "inverted date range must be rejected");

        fs::remove_dir_all(temp).unwrap();
    }
}
