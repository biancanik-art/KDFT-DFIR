#![forbid(unsafe_code)]

//! Fixture-driven, offline acceptance test suite for KDFT's normalized EVTX model
//! and examiner export capabilities.
//!
//! Validates a stable column contract comparable to an EZ / EvtxECmd-style
//! examiner export,
//! verifying RFC 4180 compliance, header order, field normalization, deterministic
//! native/adapter field merging, bounded streaming, truthful missing-field handling,
//! manifest provenance limitations, and identifier semantics.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use kdft_case::{create_case, open_existing_case, CreateCaseOptions};
use kdft_desktop_core::{
    artifacts::{ArtifactPageQuery, NativeArtifactService},
    evtx::{EvtxCsvExportOptions, NativeEvtxExportService},
    ArtifactDetailQuery, BackendCommand, BackendResponse, DesktopBackend,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};

/// Expected 34-column CSV headers in canonical order.
const EXPECTED_EVTX_CSV_HEADERS: [&str; 34] = [
    "timestamp_utc",
    "event_id",
    "event_title",
    "level",
    "level_code",
    "provider",
    "provider_guid",
    "channel",
    "computer",
    "user",
    "user_sid",
    "system_user_id",
    "record_id",
    "version",
    "task",
    "opcode",
    "keywords",
    "process_id",
    "thread_id",
    "activity_id",
    "related_activity_id",
    "summary",
    "payload_summary",
    "payload_fields_json",
    "event_data_json",
    "user_data_json",
    "source_log",
    "source_path",
    "source_entry_id",
    "evidence_id",
    "entry_id",
    "parser_status",
    "logical_path",
    "raw_rendered_json",
];

/// Managed synthetic test fixture creating a disposable SQLite case.
struct TestFixture {
    temp_dir: PathBuf,
    case_path: PathBuf,
}

impl TestFixture {
    fn new(test_name: &str) -> Self {
        let temp_dir = std::env::temp_dir().join(format!(
            "kdft-evtx-acceptance-{}-{}-{}",
            test_name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time")
                .as_nanos()
        ));
        fs::create_dir_all(&temp_dir).expect("create temp dir");
        let case_path = temp_dir.join("case.kdft");

        create_case(
            &case_path,
            CreateCaseOptions {
                name: format!("EVTX Acceptance {test_name}"),
                examiner_name: Some("Lead Forensic Examiner".to_string()),
                case_number: Some("EVTX-ACCEPTANCE-2026".to_string()),
                case_type: Some("Synthetic Acceptance Suite".to_string()),
                description: Some("Offline EVTX acceptance testing".to_string()),
                default_export_folder: None,
                temporary_folder: None,
                index_folder: None,
            },
        )
        .expect("create synthetic case");

        Self {
            temp_dir,
            case_path,
        }
    }

    fn open(&self) -> Connection {
        open_existing_case(&self.case_path).expect("open test case connection")
    }

    fn insert_evidence(&self, id: i64, display_name: &str) {
        let conn = self.open();
        conn.execute(
            "INSERT OR REPLACE INTO evidence_sources(id, case_id, source_kind, source_path, display_name)
             VALUES (?1, 1, 'image', ?2, ?3)",
            params![id, format!("{display_name}.E01"), display_name],
        )
        .expect("insert evidence source");
    }

    fn insert_evtx_record(
        &self,
        evidence_id: i64,
        logical_path: &str,
        name: &str,
        metadata: &Value,
        raw_json_segment: Option<&str>,
    ) -> i64 {
        let mut metadata = metadata.clone();
        if let Some(object) = metadata.as_object_mut() {
            object
                .entry("category_main")
                .or_insert_with(|| json!("Operating System"));
            object
                .entry("category_sub")
                .or_insert_with(|| json!("Windows EVTX records"));
        }
        let conn = self.open();
        conn.execute(
            "INSERT INTO filesystem_entries(
                 case_id, evidence_id, logical_path, name, entry_kind, metadata_json
             ) VALUES (1, ?1, ?2, ?3, 'record', ?4)",
            params![evidence_id, logical_path, name, metadata.to_string()],
        )
        .expect("insert filesystem entry");
        let entry_id = conn.last_insert_rowid();

        if let Some(raw_json) = raw_json_segment {
            conn.execute(
                "INSERT INTO filesystem_entry_text_segments(
                     entry_id, parser_name, segment_index, part_name, content, content_encoding
                 ) VALUES (?1, 'kdft-windows-artifacts-v2', 0, 'record', ?2, 'utf-8')",
                params![entry_id, raw_json.as_bytes()],
            )
            .expect("insert raw json text segment");
        }

        // Add audit event to ensure generation > 0
        conn.execute(
            "INSERT INTO audit_events(case_id, event_type, actor, object_type, object_id, details_json)
             VALUES (1, 'populate', 'examiner', 'filesystem_entries', ?1, '{}')",
            params![entry_id],
        )
        .expect("insert audit event");

        entry_id
    }

    fn export_csv(
        &self,
        destination_name: &str,
        options: &EvtxCsvExportOptions,
    ) -> (PathBuf, PathBuf) {
        let destination = self.temp_dir.join(destination_name);
        let export_result =
            NativeEvtxExportService::export_normalized_csv(&self.case_path, &destination, options)
                .expect("export normalized EVTX CSV");
        (export_result.destination, export_result.manifest_path)
    }
}

impl Drop for TestFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

/// Character-by-character RFC 4180 CSV parser supporting multiline fields,
/// escaped quotes (`""`), commas, CRLF / LF line endings, and Unicode.
fn parse_rfc4180_csv(raw: &str) -> Vec<Vec<String>> {
    let input = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    // Escaped double quote ("")
                    chars.next();
                    current_field.push('"');
                } else {
                    // Closing quote
                    in_quotes = false;
                }
            } else {
                current_field.push(c);
            }
        } else {
            match c {
                '"' => {
                    in_quotes = true;
                }
                ',' => {
                    current_row.push(current_field);
                    current_field = String::new();
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    current_row.push(current_field);
                    current_field = String::new();
                    rows.push(current_row);
                    current_row = Vec::new();
                }
                '\n' => {
                    current_row.push(current_field);
                    current_field = String::new();
                    rows.push(current_row);
                    current_row = Vec::new();
                }
                other => {
                    current_field.push(other);
                }
            }
        }
    }

    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field);
        rows.push(current_row);
    }

    rows
}

// -------------------------------------------------------------------------
// Acceptance Tests
// -------------------------------------------------------------------------

#[test]
fn test_evtx_csv_header_order_and_normalized_columns() {
    let fixture = TestFixture::new("header-order");
    fixture.insert_evidence(1, "disk_img");

    let (csv_path, manifest_path) = fixture.export_csv(
        "empty_headers.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let raw_bytes = fs::read(&csv_path).expect("read raw csv bytes");
    assert!(
        raw_bytes.starts_with(b"\xEF\xBB\xBF"),
        "CSV export must begin with a UTF-8 BOM (\u{feff}) for forensic and spreadsheet compatibility"
    );

    let csv_text = fs::read_to_string(&csv_path).expect("read csv text");
    let rows = parse_rfc4180_csv(&csv_text);
    assert!(
        !rows.is_empty(),
        "CSV export must contain at least the header row"
    );

    let headers = &rows[0];
    assert_eq!(
        headers.len(),
        EXPECTED_EVTX_CSV_HEADERS.len(),
        "EVTX CSV header count must be exactly 34"
    );

    for (index, expected) in EXPECTED_EVTX_CSV_HEADERS.iter().enumerate() {
        assert_eq!(
            &headers[index], expected,
            "Header at index {index} must exactly match '{expected}'"
        );
    }

    assert!(manifest_path.exists(), "Sidecar manifest must exist");
}

#[test]
fn test_evtx_full_normalization_has_ez_ecmd_comparable_columns() {
    let fixture = TestFixture::new("full-normalization");
    fixture.insert_evidence(1, "evidence1");

    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 462401,
        "evtx_logged_utc": "2026-07-28T18:38:02.123Z",
        "evtx_event_id": 4624,
        "evtx_event_title": "Successful Logon",
        "evtx_level": "Information",
        "evtx_level_code": 4,
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_provider_guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
        "evtx_channel": "Security",
        "evtx_computer": "WIN-FORENSIC-01.corp.local",
        "evtx_user": "DOMAIN\\ExaminerAlice",
        "evtx_user_sid": "S-1-5-21-1234567890-123456789-123456789-1001",
        "evtx_system_user_id": "S-1-5-18",
        "evtx_version": "2",
        "evtx_task": "12544",
        "evtx_opcode": "0",
        "evtx_keywords": "0x8020000000000000",
        "evtx_process_id": "4",
        "evtx_thread_id": "280",
        "evtx_activity_id": "{11111111-2222-3333-4444-555555555555}",
        "evtx_related_activity_id": "{66666666-7777-8888-9999-000000000000}",
        "evtx_summary": "An account was successfully logged on: DOMAIN\\ExaminerAlice",
        "evtx_fields": {
            "IpAddress": "192.168.1.50",
            "IpPort": 49152,
            "LogonType": 2,
            "TargetDomainName": "CORP",
            "TargetUserName": "ExaminerAlice"
        },
        "evtx_event_data": {
            "IpAddress": "192.168.1.50",
            "TargetUserName": "ExaminerAlice"
        },
        "evtx_user_data": {
            "CustomContext": "Corporate Investigation Alpha"
        },
        "source_path_exact": "Windows/System32/winevt/Logs/Security.evtx",
        "windows_artifact_source_entry_id": 99,
        "category_main": "Operating System",
        "category_sub": "Windows EVTX records"
    });

    let raw_rendered_json = r#"{"Event":{"System":{"EventID":4624,"EventRecordID":462401}}}"#;
    let entry_id = fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/99/evtx/00000000000000000001-462401.record",
        "Successful Logon (event 4624, record 462401)",
        &metadata,
        Some(raw_rendered_json),
    );

    let (csv_path, _) = fixture.export_csv(
        "full_evtx.csv",
        &EvtxCsvExportOptions {
            evidence_id: Some(1),
            include_raw_rendered_json: true,
        },
    );

    let csv_text = fs::read_to_string(&csv_path).expect("read csv");
    let rows = parse_rfc4180_csv(&csv_text);
    assert_eq!(rows.len(), 2, "Expected 1 header row and 1 data row");

    let row = &rows[1];
    assert_eq!(row[0], "2026-07-28T18:38:02.123Z", "timestamp_utc");
    assert_eq!(row[1], "4624", "event_id");
    assert_eq!(row[2], "Successful Logon", "event_title");
    assert_eq!(row[3], "Information", "level");
    assert_eq!(row[4], "4", "level_code");
    assert_eq!(row[5], "Microsoft-Windows-Security-Auditing", "provider");
    assert_eq!(
        row[6], "{54849625-5478-4994-A5BA-3E3B0328C30D}",
        "provider_guid"
    );
    assert_eq!(row[7], "Security", "channel");
    assert_eq!(row[8], "WIN-FORENSIC-01.corp.local", "computer");
    assert_eq!(row[9], "DOMAIN\\ExaminerAlice", "user");
    assert_eq!(
        row[10], "S-1-5-21-1234567890-123456789-123456789-1001",
        "user_sid"
    );
    assert_eq!(row[11], "S-1-5-18", "system_user_id");
    assert_eq!(row[12], "462401", "record_id");
    assert_eq!(row[13], "2", "version");
    assert_eq!(row[14], "12544", "task");
    assert_eq!(row[15], "0", "opcode");
    assert_eq!(row[16], "0x8020000000000000", "keywords");
    assert_eq!(row[17], "4", "process_id");
    assert_eq!(row[18], "280", "thread_id");
    assert_eq!(
        row[19], "{11111111-2222-3333-4444-555555555555}",
        "activity_id"
    );
    assert_eq!(
        row[20], "{66666666-7777-8888-9999-000000000000}",
        "related_activity_id"
    );
    assert_eq!(
        row[21], "An account was successfully logged on: DOMAIN\\ExaminerAlice",
        "summary"
    );

    // payload_summary is formatted as sorted key=value fragments joined by ' | '
    assert!(
        row[22].contains("IpAddress=192.168.1.50"),
        "payload_summary must include IpAddress"
    );
    assert!(
        row[22].contains("LogonType=2"),
        "payload_summary must include LogonType"
    );
    assert!(
        row[22].contains("TargetUserName=ExaminerAlice"),
        "payload_summary must include TargetUserName"
    );

    // payload_fields_json, event_data_json, user_data_json
    let parsed_payload_json: Value =
        serde_json::from_str(&row[23]).expect("parse payload_fields_json");
    assert_eq!(parsed_payload_json["TargetUserName"], "ExaminerAlice");
    assert_eq!(parsed_payload_json["LogonType"], 2);

    let parsed_event_data_json: Value =
        serde_json::from_str(&row[24]).expect("parse event_data_json");
    assert_eq!(parsed_event_data_json["IpAddress"], "192.168.1.50");

    let parsed_user_data_json: Value =
        serde_json::from_str(&row[25]).expect("parse user_data_json");
    assert_eq!(
        parsed_user_data_json["CustomContext"],
        "Corporate Investigation Alpha"
    );

    assert_eq!(row[26], "Security.evtx", "source_log");
    assert_eq!(
        row[27], "Windows/System32/winevt/Logs/Security.evtx",
        "source_path"
    );
    assert_eq!(row[28], "99", "source_entry_id");
    assert_eq!(row[29], "1", "evidence_id");
    assert_eq!(row[30], entry_id.to_string(), "entry_id");
    assert_eq!(row[31], "parsed", "parser_status");
    assert_eq!(
        row[32], "/Windows Artifacts/99/evtx/00000000000000000001-462401.record",
        "logical_path"
    );
    assert_eq!(row[33], raw_rendered_json, "raw_rendered_json");
}

#[test]
fn test_record_id_is_event_identifier_not_byte_offset() {
    let fixture = TestFixture::new("record-id-semantics");
    fixture.insert_evidence(1, "test_img");

    // Event Record ID 1 in one log and 99999999 in another log.
    // They are sequence numbers / identifiers within the log stream, NEVER byte offsets.
    let record_id: u64 = 99_999_999;
    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Application.evtx",
        "evtx_record_id": record_id,
        "evtx_logged_utc": "2026-01-01T00:00:00.000Z",
        "evtx_event_id": 1000,
        "evtx_provider": "Application Error",
        "evtx_channel": "Application",
        "evtx_computer": "SERVER01",
        "source_path_exact": "Windows/System32/winevt/Logs/Application.evtx",
        "category_main": "Operating System",
        "category_sub": "Windows EVTX records"
    });

    let entry_id = fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-99999999.record",
        "Application Error (event 1000, record 99999999)",
        &metadata,
        None,
    );

    let (csv_path, _) = fixture.export_csv(
        "record_id_test.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    assert_eq!(rows.len(), 2);
    let record_id_cell = &rows[1][12];
    assert_eq!(
        record_id_cell, "99999999",
        "record_id must be formatted as the exact event sequence identifier"
    );

    // Verify Inspector projection: record ID is treated as metadata/field, not a byte coordinate
    let backend = DesktopBackend::open(&fixture.case_path).expect("open backend");
    let summary = match backend.dispatch(BackendCommand::CaseSummary) {
        BackendResponse::CaseSummary { summary } => summary,
        other => panic!("expected CaseSummary response, got {other:?}"),
    };

    let detail = backend
        .artifact_detail(ArtifactDetailQuery {
            entry_id,
            expected_generation: summary.generation,
        })
        .expect("query artifact detail");

    // Assert no byte coordinate is named 'evtx_record_id' or asserts byte offset semantics
    for coordinate in &detail.coordinates {
        assert_ne!(
            coordinate.name, "evtx_record_id",
            "Event record ID must never be modeled as a physical or container byte coordinate"
        );
    }

    // Verify field projection carries the record ID as a stable forensic identifier
    let record_id_field = detail
        .fields
        .iter()
        .find(|f| f.name == "evtx_record_id")
        .expect("evtx_record_id field in inspector detail");
    assert_eq!(record_id_field.value, "99999999");
    assert_eq!(record_id_field.label, "EVTX record ID");
}

#[test]
fn test_rfc4180_csv_escaping_quotes_commas_crlf_and_unicode() {
    let fixture = TestFixture::new("rfc4180-escaping");
    fixture.insert_evidence(1, "evidence");

    let complex_summary =
        "Login failed: \"User attempted root\"\r\nReason: Bad password\nLocation: Lab, Station 5";
    let unicode_user = "EXAMINER\\Журнал_事件ログ_äöü_🛡️";
    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 77,
        "evtx_logged_utc": "2026-05-15T12:00:00.000Z",
        "evtx_event_id": 4625,
        "evtx_event_title": "Logon Failure, Special \"Escaped\"",
        "evtx_level": "Warning, Critical",
        "evtx_provider": "Microsoft-Windows-Security-Auditing, Custom",
        "evtx_channel": "Security, Audit",
        "evtx_computer": "PC-\"TEST\",01",
        "evtx_user": unicode_user,
        "evtx_summary": complex_summary,
        "evtx_fields": {
            "QuoteField": "Text with \"nested quotes\" and commas, plus newline\r\nnext line",
            "UnicodeField": "中文测试 / 日本語 / العربية / 🔍"
        },
        "source_path_exact": "Windows/System32/winevt/Logs/Security.evtx"
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-77.record",
        "Logon Failure",
        &metadata,
        None,
    );

    let (csv_path, _) = fixture.export_csv(
        "rfc4180.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let raw_text = fs::read_to_string(&csv_path).expect("read csv");
    let rows = parse_rfc4180_csv(&raw_text);
    assert_eq!(rows.len(), 2, "Expected header and single data row");

    let row = &rows[1];
    assert_eq!(row[1], "4625");
    assert_eq!(row[2], "Logon Failure, Special \"Escaped\"");
    assert_eq!(row[3], "Warning, Critical");
    assert_eq!(row[5], "Microsoft-Windows-Security-Auditing, Custom");
    assert_eq!(row[7], "Security, Audit");
    assert_eq!(row[8], "PC-\"TEST\",01");
    assert_eq!(
        row[9], unicode_user,
        "Unicode username must roundtrip byte-accurately"
    );
    assert_eq!(
        row[21], complex_summary,
        "Multiline summary with quotes and commas must roundtrip accurately"
    );

    let payload_fields: Value = serde_json::from_str(&row[23]).expect("parse payload json");
    assert_eq!(
        payload_fields["QuoteField"],
        "Text with \"nested quotes\" and commas, plus newline\r\nnext line"
    );
    assert_eq!(
        payload_fields["UnicodeField"],
        "中文测试 / 日本語 / العربية / 🔍"
    );
}

#[test]
fn test_truthful_handling_of_absent_and_null_fields() {
    let fixture = TestFixture::new("absent-fields");
    fixture.insert_evidence(1, "evidence");

    // Minimal record with only mandatory identifier fields, everything else null or omitted
    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "System.evtx",
        "evtx_record_id": 501,
        "evtx_logged_utc": "2026-03-01T10:00:00.000Z",
        "evtx_event_id": 7036,
        "evtx_provider": "Service Control Manager",
        "evtx_channel": "System",
        "evtx_computer": "SRV",
        "evtx_user": null,
        "evtx_user_sid": null,
        "evtx_system_user_id": null,
        "evtx_level": null,
        "evtx_level_code": null,
        "evtx_provider_guid": null,
        "evtx_version": null,
        "evtx_task": null,
        "evtx_opcode": null,
        "evtx_keywords": null,
        "evtx_process_id": null,
        "evtx_thread_id": null,
        "evtx_activity_id": null,
        "evtx_related_activity_id": null,
        "evtx_event_data": null,
        "evtx_user_data": null
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-501.record",
        "Service Control Manager",
        &metadata,
        None,
    );

    let (csv_path, _) = fixture.export_csv(
        "sparse.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    let row = &rows[1];

    // Verify absent/null fields produce empty strings, NOT "null", "0", "None", or fabricated values
    assert_eq!(row[2], "", "event_title must be empty when omitted");
    assert_eq!(row[3], "", "level must be empty when null");
    assert_eq!(row[4], "", "level_code must be empty when null");
    assert_eq!(row[6], "", "provider_guid must be empty when null");
    assert_eq!(row[9], "", "user must be empty when null");
    assert_eq!(row[10], "", "user_sid must be empty when null");
    assert_eq!(row[11], "", "system_user_id must be empty when null");
    assert_eq!(row[13], "", "version must be empty when null");
    assert_eq!(row[14], "", "task must be empty when null");
    assert_eq!(row[15], "", "opcode must be empty when null");
    assert_eq!(row[16], "", "keywords must be empty when null");
    assert_eq!(row[17], "", "process_id must be empty when null");
    assert_eq!(row[18], "", "thread_id must be empty when null");
    assert_eq!(row[19], "", "activity_id must be empty when null");
    assert_eq!(row[20], "", "related_activity_id must be empty when null");
    assert_eq!(
        row[24], "",
        "event_data_json must be empty string when null"
    );
    assert_eq!(row[25], "", "user_data_json must be empty string when null");
    assert_eq!(row[27], "", "source_path must be empty when omitted");
    assert_eq!(row[28], "", "source_entry_id must be empty when omitted");
    assert_eq!(
        row[33], "",
        "raw_rendered_json must be empty when opt-in is false"
    );
}

#[test]
fn test_native_and_optional_adapter_fields_merge_precedence() {
    let fixture = TestFixture::new("adapter-merge-precedence");
    fixture.insert_evidence(1, "evidence");

    // Native fields and external adapter (EvtxECmd) fields where one key collides
    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 100,
        "evtx_logged_utc": "2026-07-28T18:38:02.000Z",
        "evtx_event_id": 4624,
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_channel": "Security",
        "evtx_computer": "HOST",
        "evtx_fields": {
            "CollisionKey": "NATIVE_AUTHORITATIVE_VALUE",
            "NativeOnlyKey": "NativePayloadValue"
        },
        "evtxecmd_fields": {
            "CollisionKey": "ADAPTER_OVERWRITE_ATTEMPT",
            "AdapterEnrichedKey": "AdapterEnrichedValue"
        }
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-100.record",
        "Event 4624",
        &metadata,
        None,
    );

    let (csv_path, _) = fixture.export_csv(
        "merge_test.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    let row = &rows[1];

    let merged_fields: BTreeMap<String, Value> =
        serde_json::from_str(&row[23]).expect("parse payload_fields_json");

    assert_eq!(
        merged_fields.get("CollisionKey"),
        Some(&json!("NATIVE_AUTHORITATIVE_VALUE")),
        "Native fields must take precedence; adapter fields must NEVER overwrite native fields"
    );
    assert_eq!(
        merged_fields.get("NativeOnlyKey"),
        Some(&json!("NativePayloadValue")),
        "Native-only fields must be retained"
    );
    assert_eq!(
        merged_fields.get("AdapterEnrichedKey"),
        Some(&json!("AdapterEnrichedValue")),
        "External adapter enrichment fields must be merged"
    );

    // Verify payload summary reflects the merged fields in sorted order
    let payload_summary = &row[22];
    assert!(payload_summary.contains("CollisionKey=NATIVE_AUTHORITATIVE_VALUE"));
    assert!(payload_summary.contains("AdapterEnrichedKey=AdapterEnrichedValue"));
    assert!(payload_summary.contains("NativeOnlyKey=NativePayloadValue"));
}

#[test]
fn test_duplicate_field_names_handling_in_payload() {
    let fixture = TestFixture::new("duplicate-field-names");
    fixture.insert_evidence(1, "evidence");

    // In EVTX XML, repeated Data elements like <Data Name="Data">val1</Data><Data Name="Data">val2</Data>
    // are serialized into arrays or structured sub-objects by the native parser.
    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Microsoft-Windows-Sysmon/Operational.evtx",
        "evtx_record_id": 2048,
        "evtx_logged_utc": "2026-08-01T15:30:00.000Z",
        "evtx_event_id": 1,
        "evtx_provider": "Microsoft-Windows-Sysmon",
        "evtx_channel": "Microsoft-Windows-Sysmon/Operational",
        "evtx_computer": "DESKTOP-1",
        "evtx_fields": {
            "DuplicateNamedField": ["occurrence_1", "occurrence_2", "occurrence_3"],
            "SingleField": "value"
        }
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-2048.record",
        "Sysmon Process Create",
        &metadata,
        None,
    );

    let (csv_path, _) = fixture.export_csv(
        "dup_fields.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    let row = &rows[1];

    let payload: Value = serde_json::from_str(&row[23]).expect("parse payload json");
    assert!(
        payload["DuplicateNamedField"].is_array(),
        "Repeated/duplicate named payload fields must be structured without data loss"
    );
    assert_eq!(payload["DuplicateNamedField"][0], "occurrence_1");
    assert_eq!(payload["DuplicateNamedField"][1], "occurrence_2");
    assert_eq!(payload["DuplicateNamedField"][2], "occurrence_3");
}

#[test]
fn test_incomplete_and_partial_parser_status_visibility() {
    let fixture = TestFixture::new("partial-status");
    fixture.insert_evidence(1, "evidence");

    // Record 1: explicit partial parser status
    let metadata_partial = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "partial",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 10,
        "evtx_logged_utc": "2026-06-01T00:00:00.000Z",
        "evtx_event_id": 4624,
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_channel": "Security",
        "evtx_computer": "HOST"
    });
    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-10.record",
        "Partial Record 10",
        &metadata_partial,
        None,
    );

    // Record 2: parsed status, but missing essential field 'evtx_computer' (triggers incomplete classification)
    let metadata_missing_core = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 11,
        "evtx_logged_utc": "2026-06-01T00:01:00.000Z",
        "evtx_event_id": 4624,
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_channel": "Security"
        // evtx_computer omitted
    });
    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-11.record",
        "Incomplete Record 11",
        &metadata_missing_core,
        None,
    );

    // Record 3: fully parsed, complete
    let metadata_complete = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 12,
        "evtx_logged_utc": "2026-06-01T00:02:00.000Z",
        "evtx_event_id": 4624,
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_channel": "Security",
        "evtx_computer": "HOST"
    });
    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-12.record",
        "Complete Record 12",
        &metadata_complete,
        None,
    );

    let (csv_path, manifest_path) = fixture.export_csv(
        "incomplete_check.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    assert_eq!(rows.len(), 4, "Header + 3 data rows");

    assert_eq!(
        rows[1][31], "partial",
        "Row 1 must retain explicit 'partial' status"
    );
    assert_eq!(
        rows[2][31], "parsed",
        "Row 2 preserves stored parser status"
    );
    assert_eq!(rows[3][31], "parsed", "Row 3 complete status");

    let manifest: Value = serde_json::from_slice(&fs::read(&manifest_path).expect("read manifest"))
        .expect("parse manifest");
    assert_eq!(manifest["rows_exported"], 3);
    assert_eq!(
        manifest["incomplete_rows"], 2,
        "Manifest must truthfully report 2 incomplete rows (1 partial status + 1 missing core field)"
    );
}

#[test]
fn test_bounded_payload_summary_preserves_structured_payload() {
    let fixture = TestFixture::new("bounded-summary");
    fixture.insert_evidence(1, "evidence");

    // Generate an oversized payload exceeding 32 KB
    let mut large_fields = serde_json::Map::new();
    for i in 0..1000 {
        large_fields.insert(
            format!("Key_{i:04}"),
            json!(format!(
                "LargeValue_{i:04}_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
            )),
        );
    }

    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Oversized.evtx",
        "evtx_record_id": 9001,
        "evtx_logged_utc": "2026-04-01T00:00:00.000Z",
        "evtx_event_id": 900,
        "evtx_provider": "TestProvider",
        "evtx_channel": "TestChannel",
        "evtx_computer": "HOST",
        "evtx_fields": large_fields
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-9001.record",
        "Oversized Event",
        &metadata,
        None,
    );

    let (csv_path, _) = fixture.export_csv(
        "bounded.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    let row = &rows[1];

    let payload_summary = &row[22];
    assert!(
        payload_summary.contains("…[summary bounded; see payload_fields_json]"),
        "Oversized payload summary must terminate with the truncation disclaimer"
    );
    // Bounded to 32 * 1024 chars + truncation marker
    assert!(
        payload_summary.len() <= 33 * 1024,
        "payload_summary must remain strictly bounded"
    );

    // Full JSON must remain complete without arbitrary truncation
    let full_fields: Value = serde_json::from_str(&row[23]).expect("parse payload json");
    assert_eq!(
        full_fields.as_object().expect("map").len(),
        1000,
        "Full structured payload JSON must retain all 1000 fields without truncation"
    );
}

#[test]
fn test_raw_rendered_json_explicit_opt_in_toggle() {
    let fixture = TestFixture::new("raw-json-toggle");
    fixture.insert_evidence(1, "evidence");

    let raw_payload = r#"{"Event":{"System":{"EventID":100,"Computer":"LAB"}}}"#;
    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "App.evtx",
        "evtx_record_id": 55,
        "evtx_logged_utc": "2026-02-01T00:00:00.000Z",
        "evtx_event_id": 100,
        "evtx_provider": "App",
        "evtx_channel": "Application",
        "evtx_computer": "LAB"
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-55.record",
        "Event 100",
        &metadata,
        Some(raw_payload),
    );

    // 1. Opt-out (default)
    let (csv_no_raw, manifest_no_raw) = fixture.export_csv(
        "no_raw.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );
    let rows_no_raw = parse_rfc4180_csv(&fs::read_to_string(&csv_no_raw).expect("read csv"));
    assert_eq!(
        rows_no_raw[1][33], "",
        "raw_rendered_json must be empty when include_raw_rendered_json is false"
    );
    let manifest_no_raw_data: Value =
        serde_json::from_slice(&fs::read(&manifest_no_raw).expect("read manifest"))
            .expect("parse manifest");
    assert_eq!(manifest_no_raw_data["include_raw_rendered_json"], false);

    // 2. Opt-in
    let (csv_raw, manifest_raw) = fixture.export_csv(
        "with_raw.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: true,
        },
    );
    let rows_raw = parse_rfc4180_csv(&fs::read_to_string(&csv_raw).expect("read csv"));
    assert_eq!(
        rows_raw[1][33], raw_payload,
        "raw_rendered_json must contain the exact raw text segment when opted-in"
    );
    let manifest_raw_data: Value =
        serde_json::from_slice(&fs::read(&manifest_raw).expect("read manifest"))
            .expect("parse manifest");
    assert_eq!(manifest_raw_data["include_raw_rendered_json"], true);
}

#[test]
fn test_manifest_provenance_and_completeness_limitations() {
    let fixture = TestFixture::new("manifest-provenance");
    fixture.insert_evidence(1, "evidence_primary");

    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 1,
        "evtx_logged_utc": "2026-01-01T00:00:00.000Z",
        "evtx_event_id": 1102,
        "evtx_provider": "Microsoft-Windows-Eventlog",
        "evtx_channel": "Security",
        "evtx_computer": "PRIMARY"
    });
    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-1.record",
        "Audit Log Cleared",
        &metadata,
        None,
    );

    let (_, manifest_path) = fixture.export_csv(
        "manifest_test.csv",
        &EvtxCsvExportOptions {
            evidence_id: Some(1),
            include_raw_rendered_json: false,
        },
    );

    let manifest_bytes = fs::read(&manifest_path).expect("read manifest");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("parse manifest json");

    assert_eq!(manifest["schema"], "kdft.evtx.normalized.v1");
    assert_eq!(manifest["evidence_id"], 1);
    assert_eq!(manifest["rows_exported"], 1);
    assert_eq!(manifest["source_logs"], 1);
    assert_eq!(manifest["source_log_names"][0], "Security.evtx");
    assert_eq!(manifest["parser_names"][0], "evtx 0.12.2");
    assert_eq!(manifest["payload_summary_max_chars"], 32768);

    // Verify explicit forensic limitations disclaimers
    let limitations = manifest["limitations"]
        .as_array()
        .expect("manifest limitations array");
    assert!(
        limitations.iter().any(|v| v
            .as_str()
            .unwrap_or_default()
            .contains("Provider message-template expansion is not claimed")),
        "Manifest must explicitly disclose that provider message-template expansion is not claimed"
    );
    assert!(
        limitations.iter().any(|v| v
            .as_str()
            .unwrap_or_default()
            .contains("payload_summary is a bounded convenience projection")),
        "Manifest must explicitly disclose that payload_summary is bounded"
    );
    assert!(
        limitations.iter().any(|v| v
            .as_str()
            .unwrap_or_default()
            .contains("A CSV row proves a persisted parsed record, not completeness")),
        "Manifest must explicitly disclose that rows prove parsed records, not overall job completeness"
    );
}

#[test]
fn test_deterministic_ordering_by_timestamp_log_record_id() {
    let fixture = TestFixture::new("ordering");
    fixture.insert_evidence(1, "evidence");

    // Insert records out of chronological and record order
    let records = vec![
        ("2026-03-01T12:00:00.000Z", "Security.evtx", 100),
        ("2026-01-01T08:00:00.000Z", "System.evtx", 50),
        ("2026-01-01T08:00:00.000Z", "Application.evtx", 200),
        ("2026-01-01T08:00:00.000Z", "Application.evtx", 10),
    ];

    for (timestamp, log, rec_id) in records {
        let metadata = json!({
            "artifact_kind": "evtx_event_record",
            "evtx_parser": "evtx 0.12.2",
            "evtx_parser_status": "parsed",
            "evtx_source_log": log,
            "evtx_record_id": rec_id,
            "evtx_logged_utc": timestamp,
            "evtx_event_id": 1,
            "evtx_provider": "Test",
            "evtx_channel": log.trim_end_matches(".evtx"),
            "evtx_computer": "HOST"
        });
        fixture.insert_evtx_record(
            1,
            &format!("/Windows Artifacts/1/evtx/{rec_id}.record"),
            &format!("Event {rec_id}"),
            &metadata,
            None,
        );
    }

    let (csv_path, _) = fixture.export_csv(
        "ordered.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );

    let rows = parse_rfc4180_csv(&fs::read_to_string(&csv_path).expect("read csv"));
    assert_eq!(rows.len(), 5); // 1 header + 4 rows

    // Expected order:
    // 1. 2026-01-01, Application.evtx, record 10
    // 2. 2026-01-01, Application.evtx, record 200
    // 3. 2026-01-01, System.evtx, record 50
    // 4. 2026-03-01, Security.evtx, record 100
    assert_eq!(rows[1][0], "2026-01-01T08:00:00.000Z");
    assert_eq!(rows[1][26], "Application.evtx");
    assert_eq!(rows[1][12], "10");

    assert_eq!(rows[2][0], "2026-01-01T08:00:00.000Z");
    assert_eq!(rows[2][26], "Application.evtx");
    assert_eq!(rows[2][12], "200");

    assert_eq!(rows[3][0], "2026-01-01T08:00:00.000Z");
    assert_eq!(rows[3][26], "System.evtx");
    assert_eq!(rows[3][12], "50");

    assert_eq!(rows[4][0], "2026-03-01T12:00:00.000Z");
    assert_eq!(rows[4][26], "Security.evtx");
    assert_eq!(rows[4][12], "100");
}

#[test]
fn test_evidence_id_scoping() {
    let fixture = TestFixture::new("evidence-scoping");
    fixture.insert_evidence(1, "Evidence_One");
    fixture.insert_evidence(2, "Evidence_Two");

    let meta1 = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 1,
        "evtx_logged_utc": "2026-01-01T00:00:00.000Z",
        "evtx_event_id": 4624,
        "evtx_provider": "Auditing",
        "evtx_channel": "Security",
        "evtx_computer": "PC1"
    });
    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/1.record",
        "Event E1",
        &meta1,
        None,
    );

    let meta2 = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 2,
        "evtx_logged_utc": "2026-01-02T00:00:00.000Z",
        "evtx_event_id": 4624,
        "evtx_provider": "Auditing",
        "evtx_channel": "Security",
        "evtx_computer": "PC2"
    });
    fixture.insert_evtx_record(
        2,
        "/Windows Artifacts/2/evtx/2.record",
        "Event E2",
        &meta2,
        None,
    );

    // Scoped to Evidence 1
    let (csv_scoped, manifest_scoped) = fixture.export_csv(
        "evidence_1_only.csv",
        &EvtxCsvExportOptions {
            evidence_id: Some(1),
            include_raw_rendered_json: false,
        },
    );
    let rows_scoped = parse_rfc4180_csv(&fs::read_to_string(&csv_scoped).expect("read csv"));
    assert_eq!(rows_scoped.len(), 2);
    assert_eq!(rows_scoped[1][29], "1", "evidence_id must be 1");
    let manifest_scoped_data: Value =
        serde_json::from_slice(&fs::read(&manifest_scoped).expect("read manifest"))
            .expect("parse json");
    assert_eq!(manifest_scoped_data["evidence_id"], 1);
    assert_eq!(manifest_scoped_data["rows_exported"], 1);

    // Unscoped (all evidence)
    let (csv_all, manifest_all) = fixture.export_csv(
        "evidence_all.csv",
        &EvtxCsvExportOptions {
            evidence_id: None,
            include_raw_rendered_json: false,
        },
    );
    let rows_all = parse_rfc4180_csv(&fs::read_to_string(&csv_all).expect("read csv"));
    assert_eq!(rows_all.len(), 3);
    let manifest_all_data: Value =
        serde_json::from_slice(&fs::read(&manifest_all).expect("read manifest"))
            .expect("parse json");
    assert_eq!(manifest_all_data["evidence_id"], Value::Null);
    assert_eq!(manifest_all_data["rows_exported"], 2);
}

#[test]
fn test_desktop_backend_artifact_detail_evtx_projection() {
    let fixture = TestFixture::new("backend-detail");
    fixture.insert_evidence(1, "evidence");

    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 5050,
        "evtx_logged_utc": "2026-07-28T18:38:02.000Z",
        "evtx_event_id": 4624,
        "evtx_event_title": "Successful Logon",
        "evtx_level": "Information",
        "evtx_level_code": 4,
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_provider_guid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
        "evtx_channel": "Security",
        "evtx_computer": "DESKTOP-EXAMINER",
        "evtx_user": "Alice",
        "evtx_message_template_resolution": "evtx crate rendered JSON only; custom provider message template expansion is deferred",
        "source_path_exact": "Windows/System32/winevt/Logs/Security.evtx",
        "category_main": "Operating System",
        "category_sub": "Windows EVTX records"
    });

    let entry_id = fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-5050.record",
        "Event 4624 (record 5050)",
        &metadata,
        Some(r#"{"Event":{"System":{"EventID":4624}}}"#),
    );

    let backend = DesktopBackend::open(&fixture.case_path).expect("open backend");
    let summary = match backend.dispatch(BackendCommand::CaseSummary) {
        BackendResponse::CaseSummary { summary } => summary,
        other => panic!("expected CaseSummary, got {other:?}"),
    };

    let detail = backend
        .artifact_detail(ArtifactDetailQuery {
            entry_id,
            expected_generation: summary.generation,
        })
        .expect("query artifact detail");

    assert_eq!(detail.entry_id, entry_id);
    assert_eq!(detail.evidence_id, 1);

    // Verify fields projected for the Inspector
    let field_map: BTreeMap<String, &str> = detail
        .fields
        .iter()
        .map(|f| (f.name.clone(), f.value.as_str()))
        .collect();

    assert_eq!(field_map.get("evtx_event_id"), Some(&"4624"));
    assert_eq!(field_map.get("evtx_event_title"), Some(&"Successful Logon"));
    assert_eq!(field_map.get("evtx_level"), Some(&"Information"));
    assert_eq!(field_map.get("evtx_level_code"), Some(&"4"));
    assert_eq!(
        field_map.get("evtx_provider"),
        Some(&"Microsoft-Windows-Security-Auditing")
    );
    assert_eq!(field_map.get("evtx_channel"), Some(&"Security"));
    assert_eq!(field_map.get("evtx_computer"), Some(&"DESKTOP-EXAMINER"));
    assert_eq!(field_map.get("evtx_record_id"), Some(&"5050"));

    // Verify fields explicitly disclose template expansion deferral
    let template_resolution = field_map
        .get("evtx_message_template_resolution")
        .copied()
        .unwrap_or_default();
    assert!(
        template_resolution.contains("custom provider message template expansion is deferred"),
        "Inspector fields must truthfully disclose that provider message templates are deferred"
    );

    // Verify provenance fields contain exact source path
    let prov_map: BTreeMap<String, &str> = detail
        .provenance
        .iter()
        .map(|p| (p.name.clone(), p.value.as_str()))
        .collect();

    assert_eq!(
        prov_map.get("source_path_exact"),
        Some(&"Windows/System32/winevt/Logs/Security.evtx")
    );
}

#[test]
fn test_category_tree_and_page_snapshot_evtx_taxonomy() {
    let fixture = TestFixture::new("taxonomy-and-paging");
    fixture.insert_evidence(1, "evidence");

    let metadata = json!({
        "artifact_kind": "evtx_event_record",
        "evtx_parser": "evtx 0.12.2",
        "evtx_parser_status": "parsed",
        "evtx_source_log": "Security.evtx",
        "evtx_record_id": 999,
        "evtx_logged_utc": "2026-07-28T18:38:02.000Z",
        "evtx_event_id": 4624,
        "evtx_event_title": "Successful Logon",
        "evtx_level": "Information",
        "evtx_provider": "Microsoft-Windows-Security-Auditing",
        "evtx_channel": "Security",
        "evtx_computer": "CORP-PC",
        "evtx_user": "bob",
        "category_main": "Operating System",
        "category_sub": "Windows EVTX records"
    });

    fixture.insert_evtx_record(
        1,
        "/Windows Artifacts/1/evtx/00000000000000000001-999.record",
        "Successful Logon (event 4624, record 999)",
        &metadata,
        None,
    );

    let backend = DesktopBackend::open(&fixture.case_path).expect("open backend");
    let summary = match backend.dispatch(BackendCommand::CaseSummary) {
        BackendResponse::CaseSummary { summary } => summary,
        other => panic!("expected CaseSummary, got {other:?}"),
    };

    // 1. Category Tree Snapshot
    let tree_snapshot = NativeArtifactService::get_category_tree_snapshot(
        &fixture.case_path,
        Some(1),
        u64::try_from(summary.generation).expect("generation to u64"),
    )
    .expect("get category tree snapshot");

    let os_node = tree_snapshot
        .tree
        .iter()
        .find(|n| n.label == "Operating System")
        .expect("must contain Operating System category");
    let evtx_subnode = os_node
        .children
        .iter()
        .find(|c| c.label == "Windows EVTX records")
        .expect("must contain Windows EVTX records subcategory");
    assert_eq!(evtx_subnode.count, 1);

    // 2. Query Artifacts Page Snapshot
    let page_query = ArtifactPageQuery {
        case_path: fixture.case_path.clone(),
        evidence_id: Some(1),
        request_id: 1,
        category_main: "Operating System".to_string(),
        category_sub: Some("Windows EVTX records".to_string()),
        name_filter: None,
        extension_filter: None,
        entry_type_filter: None,
        deleted_only: false,
        date_from_utc: None,
        date_to_utc: None,
        cursor: None,
        limit: 50,
    };

    let page_snapshot = NativeArtifactService::query_artifacts_page_snapshot(&page_query)
        .expect("query artifacts page snapshot");
    assert_eq!(page_snapshot.rows.len(), 1);

    let row = &page_snapshot.rows[0];
    assert_eq!(row.category_main, "Operating System");
    assert_eq!(row.category_sub, "Windows EVTX records");
    assert_eq!(
        row.evtx_timestamp_utc,
        Some("2026-07-28T18:38:02.000Z".to_string())
    );
    assert_eq!(row.evtx_event_id, Some("4624".to_string()));
    assert_eq!(row.evtx_event_title, Some("Successful Logon".to_string()));
    assert_eq!(row.evtx_level, Some("Information".to_string()));
    assert_eq!(
        row.evtx_provider,
        Some("Microsoft-Windows-Security-Auditing".to_string())
    );
    assert_eq!(row.evtx_channel, Some("Security".to_string()));
    assert_eq!(row.evtx_computer, Some("CORP-PC".to_string()));
    assert_eq!(row.evtx_user, Some("bob".to_string()));
}
