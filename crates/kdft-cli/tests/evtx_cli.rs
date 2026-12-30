#![forbid(unsafe_code)]

//! Native EVTX CLI parity checks against synthetic, disposable case records.

use kdft_case::{create_case, open_existing_case, sha256_hex, CreateCaseOptions};
use rusqlite::params;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture {
    root: PathBuf,
    case: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "kdft-cli-evtx-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let case = root.join("synthetic.kdft");
        create_case(
            &case,
            CreateCaseOptions {
                name: "Synthetic EVTX CLI".to_string(),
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
        let conn = open_existing_case(&case).unwrap();
        for id in [1, 2] {
            conn.execute(
                "INSERT INTO evidence_sources(id, case_id, source_kind, source_path, display_name)
                 VALUES (?1, 1, 'image', ?2, ?3)",
                params![
                    id,
                    format!("nonexistent-synthetic-{id}.E01"),
                    format!("Synthetic evidence {id}")
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO filesystem_entries(id, case_id, evidence_id, logical_path, name, entry_kind, size_bytes, metadata_json)
                 VALUES (?1, 1, ?2, ?3, 'Security.evtx', 'file', 69632, '{}')",
                params![9 + id, id, format!("/Synthetic/{id}/Security.evtx")],
            ).unwrap();
        }
        for (index, event_id, record_id, evidence_id) in [
            (0, 4624, 42, 1),
            (1, 4625, 42, 1),
            (2, 4688, 44, 1),
            (3, 7036, 1, 2),
        ] {
            let entry_id = 100 + index;
            let source_id = 9 + evidence_id;
            let time = format!("2026-07-28T12:0{index}:00Z");
            let source = format!("/Synthetic/{evidence_id}/Security.evtx");
            let mut metadata = json!({
                "category_main":"Operating System", "category_sub":"Windows EVTX records",
                "artifact_kind":"evtx_event_record", "evtx_parser":"evtx 0.15.1",
                "evtx_parser_status":"parsed", "supported_scope_complete":true,
                "canonical_event_proven":true, "evtx_source_log":"Security.evtx",
                "evtx_record_id":record_id, "evtx_event_id":event_id, "evtx_logged_utc":time,
                "evtx_provider":"Synthetic Provider", "evtx_channel":"Security",
                "evtx_computer":"SYNTHETIC-PC", "evtx_level":"Information",
                "evtx_user":"synthetic-user", "source_entry_id":source_id,
                "source_logical_path_exact":source, "source_path_exact":source,
                "evtx_fields":{"Message":"comma, newline\nquoted \"value\""},
            });
            if index != 2 {
                metadata["evtx_record_file_offset"] = json!(4608 + index * 100);
                metadata["evtx_record_length"] = json!(80);
                metadata["evtx_record_offset_exact"] = json!(true);
                metadata["evtx_record_offset_basis"] = json!("byte offset within original logical EVTX file; not filesystem/media/container offset");
            }
            conn.execute(
                "INSERT INTO filesystem_entries(id, case_id, evidence_id, logical_path, name, entry_kind, metadata_json)
                 VALUES (?1, 1, ?2, ?3, ?4, 'record', ?5)",
                params![entry_id, evidence_id, format!("/Windows Artifacts/{source_id}/evtx/{index:020}-{record_id}.record"),
                    format!("Synthetic event {event_id} (record {record_id})"), metadata.to_string()],
            ).unwrap();
            let raw = json!({"Event":{"System":{"EventID":event_id,"EventRecordID":record_id},
                "EventData":{"Message":"comma, newline\nquoted \"value\""}}})
            .to_string();
            conn.execute(
                "INSERT INTO filesystem_entry_text_segments(entry_id, parser_name, segment_index, part_name, content, content_encoding)
                 VALUES (?1, 'kdft-windows-artifacts-v3', 0, 'record', ?2, 'utf-8')",
                params![entry_id, raw.as_bytes()],
            ).unwrap();
        }
        // Even old rows incorrectly stamped into the native category must not leak.
        for (id, kind) in [
            (200, "evtx_adapter_observation"),
            (201, "evtx_external_record"),
        ] {
            conn.execute(
                "INSERT INTO filesystem_entries(id, case_id, evidence_id, logical_path, name, entry_kind, metadata_json)
                 VALUES (?1, 1, 1, ?2, 'Adapter-only 4624', 'artifact', ?3)",
                params![id, format!("/Windows Artifacts/10/evtx-external/{id}.record"), json!({
                    "category_main":"Operating System", "category_sub":"Windows EVTX records",
                    "artifact_kind":kind,"canonical_event_proven":false,"evtx_event_id":4624,
                    "evtx_logged_utc":"2026-07-28T12:04:00Z"
                }).to_string()],
            ).unwrap();
        }
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(conn);
        Self { root, case }
    }

    fn case_arg(&self) -> &str {
        self.case.to_str().unwrap()
    }
    fn hash(&self) -> String {
        sha256_hex(&fs::read(&self.case).unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kdft"))
        .args(args)
        .output()
        .unwrap()
}

fn successful_json(output: Output) -> Value {
    assert!(
        matches!(output.status.code(), Some(0 | 3)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "JSON stdout must remain separate from diagnostics"
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn evtx_list_is_native_bounded_cursor_paged_and_read_only() {
    let fixture = Fixture::new();
    let before = fixture.hash();
    let first = successful_json(run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--evidence-id",
        "1",
        "--limit",
        "1",
        "--json",
    ]));
    assert_eq!(first["schema"], "kdft.evtx.query.v1");
    assert_eq!(first["rows_returned"], 1);
    assert_eq!(first["has_more"], true);
    let row = &first["rows"][0];
    assert_eq!(row["entry_id"], 100);
    assert_eq!(row["record_id"], "42");
    assert_eq!(row["event_id"], "4624");
    assert_eq!(row["provider"], "Synthetic Provider");
    assert_eq!(row["channel"], "Security");
    assert_eq!(row["computer"], "SYNTHETIC-PC");
    assert_eq!(row["record_file_offset"], 4608);
    assert_eq!(row["record_length"], 80);
    assert_eq!(row["record_offset_exact"], true);
    let cursor = first["next_cursor"].to_string();
    let second = successful_json(run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--evidence-id",
        "1",
        "--limit",
        "1",
        "--cursor",
        &cursor,
        "--format",
        "jsonl",
    ]));
    assert_eq!(second["rows"][0]["entry_id"], 101);
    assert_eq!(second["rows"][0]["record_id"], "42");
    assert_ne!(
        second["rows"][0]["record_file_offset"],
        row["record_file_offset"]
    );
    let all = successful_json(run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--limit",
        "1000",
        "--json",
    ]));
    assert_eq!(all["rows_returned"], 4);
    assert_eq!(all["has_more"], false);
    assert!(all["rows"][2]["record_file_offset"].is_null());
    assert_eq!(all["rows"][2]["record_offset_exact"], false);
    let filtered = successful_json(run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--evidence-id",
        "1",
        "--from-utc",
        "2026-07-28T12:00:30Z",
        "--to-utc",
        "2026-07-28T12:02:00Z",
        "--json",
    ]));
    assert_eq!(filtered["rows_returned"], 2);
    let human = run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--name",
        "4688",
    ]);
    assert!(matches!(human.status.code(), Some(0 | 3)));
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains("unavailable/unproven"));
    assert!(human.contains("not filesystem/media/container offsets"));
    assert_eq!(fixture.hash(), before);
}

fn csv_records(text: &str) -> Vec<Vec<String>> {
    let mut records = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut field)),
            '\r' if !quoted => {}
            '\n' if !quoted => {
                row.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut row));
            }
            _ => field.push(ch),
        }
    }
    assert!(!quoted);
    records
}

#[test]
fn evtx_export_reuses_v1_native_csv_and_manifest_without_clobber_or_case_writes() {
    let fixture = Fixture::new();
    let before = fixture.hash();
    let output = fixture.root.join("native.csv");
    let output_arg = output.to_str().unwrap();
    let report = successful_json(run(&[
        "evtx",
        "export",
        "--case",
        fixture.case_arg(),
        "--evidence-id",
        "1",
        "--output",
        output_arg,
        "--json",
    ]));
    assert_eq!(report["schema"], "kdft.evtx.normalized.v1");
    assert_eq!(report["rows_exported"], 3);
    let csv_bytes = fs::read(&output).unwrap();
    let rows = csv_records(&String::from_utf8(csv_bytes.clone()).unwrap());
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows[0].len(),
        34,
        "shared v1 column contract must not silently change"
    );
    let column = |name| rows[0].iter().position(|header| header == name).unwrap();
    assert_eq!(rows[1][column("provider")], "Synthetic Provider");
    assert_eq!(rows[1][column("record_id")], "42");
    assert!(rows[1][column("event_data_json")].contains("newline\\n"));
    assert_eq!(rows[1][column("raw_rendered_json")], "");
    let manifest = output.with_file_name("native.csv.manifest.json");
    let manifest_bytes = fs::read(&manifest).unwrap();
    let manifest_json: Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest_json["rows_exported"], 3);
    assert_eq!(manifest_json["include_raw_rendered_json"], false);
    let repeat = run(&[
        "evtx",
        "export",
        "--case",
        fixture.case_arg(),
        "--output",
        output_arg,
        "--json",
    ]);
    assert_eq!(repeat.status.code(), Some(8));
    assert!(repeat.stdout.is_empty());
    assert_eq!(fs::read(&output).unwrap(), csv_bytes);
    assert_eq!(fs::read(&manifest).unwrap(), manifest_bytes);
    let raw = fixture.root.join("native-raw.csv");
    let raw_report = successful_json(run(&[
        "evtx",
        "export",
        "--case",
        fixture.case_arg(),
        "--evidence-id",
        "2",
        "--output",
        raw.to_str().unwrap(),
        "--include-raw-rendered-json",
        "--json",
    ]));
    assert_eq!(raw_report["rows_exported"], 1);
    let raw_rows = csv_records(&fs::read_to_string(raw).unwrap());
    assert!(raw_rows[1][column("raw_rendered_json")].contains("EventRecordID"));
    assert_eq!(fixture.hash(), before);
}

#[test]
fn evtx_help_and_invalid_bounds_are_actionable_and_do_not_create_outputs() {
    let help = run(&["evtx", "list", "--help"]);
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    for text in [
        "--limit",
        "--cursor",
        "--evidence-id",
        "--from-utc",
        "--to-utc",
        "--name",
    ] {
        assert!(help.contains(text));
    }
    for extra in [
        vec!["--limit", "0"],
        vec!["--limit", "1001"],
        vec!["--limit", "-1"],
        vec!["--from-utc", "2026-07-28"],
        vec!["--evidence-id", "0"],
        vec!["--evidence-id", "-1"],
        vec!["--evidence-id"],
        vec!["--cursor", "{}"],
    ] {
        let mut args = vec!["evtx", "list", "--case", "missing.kdft"];
        args.extend(extra);
        let output = run(&args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let fixture = Fixture::new();
    let reversed = run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--from-utc",
        "2026-07-29T00:00:00Z",
        "--to-utc",
        "2026-07-28T00:00:00Z",
        "--json",
    ]);
    assert_eq!(reversed.status.code(), Some(2));
    assert!(reversed.stdout.is_empty());
    let bad_export = fixture.root.join("bad-scope.csv");
    let unknown = run(&[
        "evtx",
        "export",
        "--case",
        fixture.case_arg(),
        "--evidence-id",
        "999",
        "--output",
        bad_export.to_str().unwrap(),
        "--json",
    ]);
    assert!(!unknown.status.success());
    assert!(!Path::new(&bad_export).exists());
    assert!(!bad_export
        .with_file_name("bad-scope.csv.manifest.json")
        .exists());
}

#[test]
fn evtx_fractional_bounds_keep_100ns_neighbors_and_timezone_second_edges_distinct() {
    let fixture = Fixture::new();
    let conn = open_existing_case(&fixture.case).unwrap();
    for (id, timestamp) in [
        (100, "2026-07-28T12:00:00.1234567Z"),
        (101, "2026-07-28T12:00:00.1234568Z"),
        (102, "2026-07-28T12:00:00.9999999Z"),
        (103, "2026-07-28T14:00:00.9999999+02:00"),
    ] {
        conn.execute(
            "UPDATE filesystem_entries SET metadata_json = json_set(metadata_json, '$.evtx_logged_utc', ?1) WHERE id = ?2",
            params![timestamp, id],
        ).unwrap();
    }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(conn);
    let before = fixture.hash();
    for (timestamp, expected_id) in [
        ("2026-07-28T14:00:00.1234567+02:00", 100),
        ("2026-07-28T12:00:00.1234568Z", 101),
    ] {
        let page = successful_json(run(&[
            "evtx",
            "list",
            "--case",
            fixture.case_arg(),
            "--from-utc",
            timestamp,
            "--to-utc",
            timestamp,
            "--json",
        ]));
        assert_eq!(page["rows_returned"], 1, "exact bound {timestamp}");
        assert_eq!(page["rows"][0]["entry_id"], expected_id);
        let output = fixture.root.join(format!("fraction-{expected_id}.csv"));
        let export = successful_json(run(&[
            "evtx",
            "export",
            "--case",
            fixture.case_arg(),
            "--from-utc",
            timestamp,
            "--to-utc",
            timestamp,
            "--output",
            output.to_str().unwrap(),
            "--json",
        ]));
        assert_eq!(export["rows_exported"], 1, "export exact bound {timestamp}");
        let rows = csv_records(&fs::read_to_string(output).unwrap());
        let id_column = rows[0].iter().position(|name| name == "entry_id").unwrap();
        assert_eq!(rows[1][id_column], expected_id.to_string());
    }
    let boundary = "2026-07-28T14:00:00.9999999+02:00";
    let page = successful_json(run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--from-utc",
        boundary,
        "--to-utc",
        boundary,
        "--json",
    ]));
    assert_eq!(
        page["rows_returned"], 2,
        "fraction must not round into the next second"
    );
    assert_eq!(page["rows"][0]["entry_id"], 102);
    assert_eq!(page["rows"][1]["entry_id"], 103);
    assert_eq!(fixture.hash(), before);
}

#[test]
fn evtx_all_evidence_export_rejects_non_kdft_database_without_outputs() {
    let fixture = Fixture::new();
    let conn = rusqlite::Connection::open(&fixture.case).unwrap();
    conn.pragma_update(None, "application_id", 0x554E_4B4E_i64)
        .unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(conn);
    let before = fixture.hash();
    let output = fixture.root.join("wrong-application.csv");
    let result = run(&[
        "evtx",
        "export",
        "--case",
        fixture.case_arg(),
        "--output",
        output.to_str().unwrap(),
        "--json",
    ]);
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(!output.exists());
    assert!(!output
        .with_file_name("wrong-application.csv.manifest.json")
        .exists());
    assert_eq!(fixture.hash(), before);
}

#[test]
fn evtx_partial_native_rows_report_parser_status_and_diagnostics_exit_code() {
    let fixture = Fixture::new();
    let conn = open_existing_case(&fixture.case).unwrap();
    conn.execute(
        "UPDATE filesystem_entries SET metadata_json = json_remove(json_set(metadata_json, '$.evtx_parser_status', 'partial', '$.supported_scope_complete', json('false')), '$.warnings') WHERE id = 102",
        [],
    ).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    drop(conn);
    let before = fixture.hash();
    let listed = run(&[
        "evtx",
        "list",
        "--case",
        fixture.case_arg(),
        "--name",
        "4688",
        "--json",
    ]);
    assert_eq!(listed.status.code(), Some(3));
    let page = successful_json(listed);
    assert_eq!(page["rows_returned"], 1);
    assert_eq!(page["rows"][0]["parser_status"], "partial");
    assert_eq!(page["rows"][0]["has_warnings"], true);
    let output = fixture.root.join("partial.csv");
    let exported = run(&[
        "evtx",
        "export",
        "--case",
        fixture.case_arg(),
        "--name",
        "4688",
        "--output",
        output.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(exported.status.code(), Some(3));
    let report = successful_json(exported);
    assert_eq!(report["rows_exported"], 1);
    assert_eq!(report["incomplete_rows"], 1);
    assert_eq!(fixture.hash(), before);
}
