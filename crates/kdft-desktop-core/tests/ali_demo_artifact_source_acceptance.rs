#![forbid(unsafe_code)]

//! Manual, local-only acceptance checks against the examiner's ali-demo case.
//!
//! The test is ignored by default because the case is not a repository
//! fixture. Run it with `KDFT_ALI_DEMO_CASE` set to the local `.kdft` path.

use kdft_desktop_core::{
    artifacts::{ArtifactPageQuery, NativeArtifactService},
    bytes::{BoundedByteRequest, ByteSourceNamespace, NativeByteService},
    evtx::{EvtxCsvExportOptions, NativeEvtxExportService},
    BackendCommand, BackendResponse, DesktopBackend, EntryPageQuery, EvidenceListRequest,
    NativeProcessingService, NativeWorkflowService,
};
use rusqlite::{Connection, OpenFlags};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn ali_demo_case_path() -> PathBuf {
    let case_path = PathBuf::from(
        std::env::var_os("KDFT_ALI_DEMO_CASE")
            .expect("KDFT_ALI_DEMO_CASE must name the local ali-demo .kdft case"),
    );
    assert!(case_path.is_file(), "ali-demo case path does not exist");
    case_path
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn stalled_lnk_source_documents_canonical_content_capture_state() {
    let case_path = ali_demo_case_path();
    let conn = Connection::open_with_flags(case_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open ali-demo read-only for captured-source acceptance");
    let (logical_path, size_bytes, captured_bytes): (String, Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT logical_path, size_bytes, length(content_head)
             FROM filesystem_entries
             WHERE id = 228465",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("find the ali-demo LNK source that exposed the Stage-3 stall");

    assert!(logical_path.to_ascii_lowercase().contains(".lnk"));
    assert!(size_bytes.is_some_and(|size| size > 0));
    eprintln!(
        "ali-demo stalled LNK capture state: path={logical_path}, size={size_bytes:?}, captured={captured_bytes:?}"
    );
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn derived_browser_preference_reads_its_original_source_entry() {
    let case_path = ali_demo_case_path();

    let page = NativeArtifactService::query_artifacts_page_snapshot(&ArtifactPageQuery {
        case_path: case_path.clone(),
        evidence_id: Some(1),
        request_id: 1,
        category_main: "Accounts and Identity".to_string(),
        category_sub: Some("Browser profile settings".to_string()),
        name_filter: Some("Downloads".to_string()),
        extension_filter: None,
        entry_type_filter: None,
        deleted_only: false,
        date_from_utc: None,
        date_to_utc: None,
        cursor: None,
        limit: 10,
    })
    .expect("query browser preference findings");

    let derived = page
        .rows
        .iter()
        .find(|row| row.logical_path.contains("Preferences/Downloads.record"))
        .expect("derived Downloads preference finding");
    assert!(derived.logical_path.starts_with("/Parsed Artifacts/"));

    let source_entry_id = derived
        .source_entry_id
        .expect("derived finding must retain its source entry ID");
    assert_ne!(source_entry_id, derived.id);
    let source_path = derived
        .source_logical_path
        .clone()
        .expect("derived finding must retain its exact source path");
    assert!(source_path.ends_with("/Preferences"));

    let response = NativeByteService::read_bytes(
        &BoundedByteRequest::simple(
            case_path,
            derived.evidence_id,
            derived.source_volume_index.unwrap_or(0),
            Some(source_path),
            Some(source_entry_id),
            ByteSourceNamespace::LogicalFile,
            0,
            64,
            false,
        ),
        None,
    )
    .expect("read original browser Preferences bytes through source entry");

    assert!(!response.bytes.is_empty());
    assert!(response.total_logical_size.is_some_and(|size| size >= 64));
    assert_eq!(
        response.provenance,
        format!("Indexed file entry #{source_entry_id}")
    );
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn ntfs_boot_logical_stream_reads_real_boot_sector_at_lcn_zero() {
    let case_path = ali_demo_case_path();
    let conn = Connection::open_with_flags(&case_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open ali-demo read-only for $Boot acceptance");
    let (entry_id, evidence_id, logical_path, volume_index): (i64, i64, String, i64) = conn
        .query_row(
            "SELECT id, evidence_id, logical_path,
                    COALESCE(json_extract(metadata_json, '$.volume_index'), 0)
               FROM filesystem_entries
              WHERE name = '$Boot' AND is_deleted = 0
              ORDER BY id
              LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .expect("find the allocated ali-demo NTFS $Boot entry");
    drop(conn);

    let response = NativeByteService::read_bytes(
        &BoundedByteRequest::simple(
            case_path,
            evidence_id,
            usize::try_from(volume_index).expect("non-negative volume index"),
            Some(logical_path),
            Some(entry_id),
            ByteSourceNamespace::LogicalFile,
            0,
            512,
            false,
        ),
        None,
    )
    .expect("read ali-demo NTFS $Boot through the indexed logical-file reader");

    assert_eq!(response.bytes.len(), 512);
    assert_eq!(&response.bytes[3..11], b"NTFS    ");
    assert!(response.bytes.iter().any(|byte| *byte != 0));
    assert_eq!(response.requested_offset, 0);
    assert_eq!(response.returned_offset, 0);
    assert!(response.total_logical_size.is_some_and(|size| size >= 512));
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn prepared_read_only_open_is_bounded_on_ali_demo() {
    let case_path = ali_demo_case_path();
    let total_started = Instant::now();

    let started = Instant::now();
    let backend = DesktopBackend::open(&case_path).expect("open read-only backend");
    let backend_open = started.elapsed();

    let started = Instant::now();
    assert!(matches!(
        backend.dispatch(BackendCommand::CaseSummary),
        BackendResponse::CaseSummary { .. }
    ));
    let summary = started.elapsed();

    let started = Instant::now();
    assert!(matches!(
        backend.dispatch(BackendCommand::EntryPage {
            query: EntryPageQuery {
                evidence_id: None,
                cursor: None,
                limit: Some(200),
            },
        }),
        BackendResponse::EntryPage { .. }
    ));
    let entry_page = started.elapsed();

    let started = Instant::now();
    let evidence = NativeWorkflowService::list_evidence_prepared(EvidenceListRequest {
        case_path,
        after_id: None,
        limit: Some(50),
        expected_generation: None,
    })
    .expect("read prepared evidence page");
    let evidence_page = started.elapsed();

    assert!(!evidence.items.is_empty());
    eprintln!(
        "ali-demo prepared open timings: backend={backend_open:?}, summary={summary:?}, entries={entry_page:?}, evidence={evidence_page:?}, total={:?}",
        total_started.elapsed()
    );
    assert!(
        total_started.elapsed() < Duration::from_secs(15),
        "prepared read-only open exceeded the 15-second acceptance bound"
    );
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn startup_recovery_is_bounded_on_ali_demo() {
    let case_path = ali_demo_case_path();
    let started = Instant::now();
    let reconciled = NativeProcessingService::reconcile_orphaned_jobs_in_case(&case_path)
        .expect("reconcile orphaned jobs before desktop open");
    let elapsed = started.elapsed();

    assert_eq!(
        reconciled, 0,
        "ali-demo must not contain a dangling live job"
    );
    eprintln!("ali-demo startup recovery timing: {elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(15),
        "startup recovery exceeded the 15-second acceptance bound"
    );
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn indexed_processor_coverage_is_bounded_on_ali_demo() {
    let case_path = ali_demo_case_path();
    let started = Instant::now();
    let records = NativeProcessingService::get_coverage_records(&case_path, Some(1))
        .expect("project ali-demo processor coverage");
    let elapsed = started.elapsed();

    assert!(!records.is_empty());
    eprintln!(
        "ali-demo indexed coverage timing: {elapsed:?}; rows={}",
        records.len()
    );
    assert!(
        elapsed < Duration::from_secs(15),
        "indexed coverage projection exceeded the 15-second acceptance bound"
    );
}

#[test]
#[ignore = "requires the local ali-demo case named by KDFT_ALI_DEMO_CASE"]
fn normalized_evtx_csv_export_is_bounded_on_ali_demo() {
    let case_path = ali_demo_case_path();
    let output_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("ali-demo-acceptance");
    std::fs::create_dir_all(&output_dir).expect("create local ali-demo acceptance output folder");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let destination = output_dir.join(format!("ali-demo-evtx-normalized-{nonce}.csv"));

    let started = Instant::now();
    let export = NativeEvtxExportService::export_normalized_csv_prepared(
        &case_path,
        &destination,
        &EvtxCsvExportOptions::default(),
    )
    .expect("export normalized ali-demo EVTX CSV");
    let elapsed = started.elapsed();

    assert!(
        export.rows_exported > 0,
        "ali-demo must contain EVTX records"
    );
    assert!(export.destination.is_file());
    assert!(export.manifest_path.is_file());
    eprintln!(
        "ali-demo normalized EVTX export: elapsed={elapsed:?}, rows={}, csv={}, manifest={}",
        export.rows_exported,
        export.destination.display(),
        export.manifest_path.display()
    );
    assert!(
        elapsed < Duration::from_secs(90),
        "normalized EVTX export exceeded the 90-second examiner acceptance bound"
    );
}
