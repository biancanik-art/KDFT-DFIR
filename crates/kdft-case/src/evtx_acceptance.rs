//! Opt-in local examiner acceptance. No evidence identities or payload values
//! belong in this module or its console output. All writes use a new directory.
use super::*;
use anyhow::ensure;
use std::collections::BTreeMap;

fn scalar(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Number(value) => Some(value.to_string()),
        serde_json::Value::Object(value) => value.get("#text").and_then(scalar),
        _ => None,
    }
}

fn attribute(system: &serde_json::Value, element: &str, name: &str) -> Option<String> {
    system
        .get(element)
        .and_then(|value| value.get("#attributes"))
        .and_then(|value| value.get(name))
        .and_then(scalar)
        .or_else(|| {
            system
                .get(format!("{element}_attributes"))
                .and_then(|value| value.get(name))
                .and_then(scalar)
        })
}

/// Count the live record chain from each physical chunk's declared used range,
/// independently of the BinXML decoder. Never count strings, ID differences,
/// trailer copies, unused space, or recovered/slack signatures as extra events.
fn header_records(bytes: &[u8]) -> Result<BTreeMap<u64, u64>> {
    ensure!(bytes.starts_with(b"ElfFile\0"), "not an EVTX file");
    let mut records = BTreeMap::new();
    for (number, chunk) in bytes
        .get(4096..)
        .unwrap_or_default()
        .chunks(65536)
        .enumerate()
    {
        if !chunk.starts_with(b"ElfChnk\0") {
            continue;
        }
        ensure!(chunk.len() >= 512, "short chunk header");
        let used = u32::from_le_bytes(chunk[48..52].try_into()?) as usize;
        ensure!(used <= chunk.len(), "used chunk range exceeds file");
        let mut at = 512;
        while at < used {
            ensure!(at + 28 <= used, "short record header/trailer");
            ensure!(
                chunk[at..at + 4] == [0x2a, 0x2a, 0, 0],
                "bad live record magic"
            );
            let size = u32::from_le_bytes(chunk[at + 4..at + 8].try_into()?) as usize;
            ensure!(
                size >= 28 && at.checked_add(size).is_some_and(|end| end <= used),
                "bad live record length"
            );
            ensure!(
                u32::from_le_bytes(chunk[at + size - 4..at + size].try_into()?) as usize == size,
                "record trailer mismatch"
            );
            let id = u64::from_le_bytes(chunk[at + 8..at + 16].try_into()?);
            ensure!(
                records
                    .insert(4096 + number as u64 * 65536 + at as u64, id)
                    .is_none(),
                "duplicate physical record offset"
            );
            at += size;
        }
    }
    Ok(records)
}

#[test]
fn standalone_native_count_guard_rejects_repeated_offsets_without_dropping_data() -> Result<()> {
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(
        "CREATE TABLE filesystem_entries(case_id INTEGER,evidence_id INTEGER,metadata_json TEXT);",
    )?;
    for offset in [4608, 4700] {
        conn.execute("INSERT INTO filesystem_entries VALUES(1,1,?1)",[serde_json::json!({"artifact_kind":"evtx_event_record","evtx_record_id":7,"evtx_record_offset_exact":true,"evtx_record_file_offset":offset}).to_string()])?;
    }
    verify_standalone_evtx_native_counts(&conn, 1, 1, 2)?;
    conn.execute("INSERT INTO filesystem_entries VALUES(1,1,?1)",[serde_json::json!({"artifact_kind":"evtx_event_record","evtx_record_id":99,"evtx_record_offset_exact":false}).to_string()])?;
    verify_standalone_evtx_native_counts(&conn, 1, 1, 3)?;
    conn.execute("INSERT INTO filesystem_entries VALUES(1,1,?1)",[serde_json::json!({"artifact_kind":"evtx_event_record","evtx_record_id":999,"evtx_record_offset_exact":true,"evtx_record_file_offset":4608}).to_string()])?;
    assert!(verify_standalone_evtx_native_counts(&conn, 1, 1, 4).is_err());
    assert_eq!(
        conn.query_row("SELECT count(*) FROM filesystem_entries", [], |row| row
            .get::<_, i64>(0))?,
        4
    );
    Ok(())
}

#[test]
fn independent_header_count_ignores_slack_and_preserves_distinct_duplicate_ids() -> Result<()> {
    let (mut bytes, _) = evtx_records::tests::synthetic_event_log();
    let used = u32::from_le_bytes(bytes[4096 + 48..4096 + 52].try_into()?) as usize;
    // A signature beyond the declared live range is not another live event.
    bytes[4096 + used..4096 + used + 4].copy_from_slice(&[0x2a, 0x2a, 0, 0]);
    assert_eq!(header_records(&bytes)?.len(), 3);
    let repeated_ids_at_other_offsets = bytes[4096..].to_vec();
    bytes.extend_from_slice(&repeated_ids_at_other_offsets);
    let records = header_records(&bytes)?;
    assert_eq!(records.len(), 6);
    assert_eq!(records.values().filter(|id| **id == 1).count(), 2);
    Ok(())
}

#[test]
#[ignore = "requires KDFT_ACCEPTANCE_SOURCE_CASE and a new KDFT_ACCEPTANCE_SCRATCH directory"]
fn native_evtx_local_examiner_acceptance() -> Result<()> {
    let source_case = PathBuf::from(
        std::env::var_os("KDFT_ACCEPTANCE_SOURCE_CASE")
            .context("source case environment missing")?,
    );
    let scratch = PathBuf::from(
        std::env::var_os("KDFT_ACCEPTANCE_SCRATCH").context("scratch environment missing")?,
    );
    fs::create_dir(&scratch).context("scratch directory must be new; nothing is overwritten")?;
    let source = open_existing_case_read_only(&source_case, 2_000)?;
    let source_id: i64 = source.query_row("SELECT evidence_id FROM filesystem_entries WHERE entry_kind='file' AND lower(name)='security.evtx' ORDER BY id LIMIT 1", [], |row| row.get(0))?;
    let evidence_path: String = source.query_row(
        "SELECT source_path FROM evidence_sources WHERE id=?1",
        [source_id],
        |row| row.get(0),
    )?;
    let case_path = scratch.join("case.kdft");
    create_case(
        &case_path,
        CreateCaseOptions {
            name: "Local native EVTX acceptance".into(),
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
            path: evidence_path.into(),
            kind: EvidenceKind::Image,
            read_file_system_requested: true,
            notes: None,
        },
    )?;
    let conn = open_existing_case(&case_path)?;
    let mut sources = Vec::new();
    let mut statement = source.prepare("SELECT logical_path,name,size_bytes,is_deleted,metadata_json FROM filesystem_entries WHERE evidence_id=?1 AND entry_kind='file' AND lower(name) LIKE '%.evtx' ORDER BY id")?;
    let mut rows = statement.query([source_id])?;
    while let Some(row) = rows.next()? {
        let logical_path: String = row.get(0)?;
        let name: String = row.get(1)?;
        let size: Option<i64> = row.get(2)?;
        let deleted: i64 = row.get(3)?;
        let mut metadata: serde_json::Value = serde_json::from_str(&row.get::<_, String>(4)?)?;
        if let Some(object) = metadata.as_object_mut() {
            object.retain(|key, _| {
                !key.starts_with("windows_artifact_parser")
                    && key != "evtx_native_source_already_parsed"
            });
        }
        conn.execute("INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,size_bytes,is_deleted,metadata_json) VALUES(1,?1,?2,?3,'file',?4,?5,?6)", params![evidence_id,logical_path,name,size,deleted,metadata.to_string()])?;
        sources.push((conn.last_insert_rowid(), name));
    }
    drop(rows);
    drop(statement);
    drop(source);
    drop(conn);
    let filter = windows_artifacts::WindowsArtifactFilter {
        lnk_jump_lists: false,
        prefetch: false,
        windows_event_logs: true,
        scheduled_tasks: false,
    };
    let result =
        windows_artifacts::parse_windows_artifacts_with_filter(&case_path, evidence_id, filter)?;
    ensure!(
        result.failed_sources == 0,
        "native source recovery/parsing failures: {}",
        result.failed_sources
    );
    let conn = open_existing_case_read_only(&case_path, 2_000)?;
    let mut total = 0_u64;
    let mut logs = Vec::new();
    for (entry_id, name) in sources {
        let path = scratch.join(format!("source-{entry_id}.evtx"));
        recover_filesystem_entry(
            &case_path,
            RecoverEntryOptions {
                entry_id,
                output_path: path.clone(),
            },
        )?;
        let bytes = fs::read(&path)?;
        let headers = header_records(&bytes)?;
        let mut seen_offsets = HashSet::new();
        let mut parser = EvtxParser::from_path(&path)?;
        let mut statement = conn.prepare("SELECT metadata_json,id FROM filesystem_entries WHERE json_extract(metadata_json,'$.windows_artifact_derived')=1 AND json_extract(metadata_json,'$.artifact_kind')='evtx_event_record' AND CAST(json_extract(metadata_json,'$.windows_artifact_source_entry_id') AS INTEGER)=?1 ORDER BY logical_path")?;
        let mut persisted = statement.query([entry_id])?;
        let mut decoded = 0_u64;
        let mut decoder_errors = 0_u64;
        let mut field_checks = 0_u64;
        for record in parser.records_json_value() {
            let record = match record {
                Ok(record) => record,
                Err(_) => {
                    decoder_errors += 1;
                    continue;
                }
            };
            decoded += 1;
            let row = persisted
                .next()?
                .context("native decoder event missing from persisted results")?;
            let metadata: serde_json::Value = serde_json::from_str(&row.get::<_, String>(0)?)?;
            let persisted_id: i64 = row.get(1)?;
            let id = metadata["evtx_record_id"]
                .as_u64()
                .context("missing native record ID")?;
            let offset = metadata["evtx_record_file_offset"]
                .as_u64()
                .context("missing exact source offset")?;
            ensure!(
                id == record.event_record_id,
                "native/persisted record ID mismatch"
            );
            ensure!(
                headers.get(&offset) == Some(&id),
                "persisted offset/ID does not match binary record header"
            );
            ensure!(
                seen_offsets.insert(offset),
                "same source byte offset was persisted twice"
            );
            let system = &record.data["Event"]["System"];
            for (key, expected) in [
                ("evtx_event_id", system.get("EventID").and_then(scalar)),
                ("evtx_provider", attribute(system, "Provider", "Name")),
                ("evtx_channel", system.get("Channel").and_then(scalar)),
                ("evtx_computer", system.get("Computer").and_then(scalar)),
                (
                    "evtx_process_id",
                    attribute(system, "Execution", "ProcessID"),
                ),
                ("evtx_thread_id", attribute(system, "Execution", "ThreadID")),
                (
                    "evtx_activity_id",
                    attribute(system, "Correlation", "ActivityID"),
                ),
                (
                    "evtx_system_user_id",
                    attribute(system, "Security", "UserID"),
                ),
            ] {
                if let Some(expected) = expected {
                    ensure!(
                        metadata.get(key).and_then(scalar).as_deref() == Some(expected.as_str()),
                        "persisted System field mismatch: {key}"
                    );
                    field_checks += 1;
                }
            }
            let xml_time = attribute(system, "TimeCreated", "SystemTime");
            let expected_time = xml_time
                .as_deref()
                .map(DateTime::parse_from_rfc3339)
                .transpose()?
                .map(|time| {
                    time.with_timezone(&Utc)
                        .to_rfc3339_opts(SecondsFormat::AutoSi, true)
                })
                .unwrap_or_else(|| record.timestamp.to_string());
            ensure!(
                metadata["evtx_logged_utc"].as_str() == Some(expected_time.as_str()),
                "timestamp mismatch (including fractional precision)"
            );
            ensure!(
                metadata["evtx_record_header_time_utc"].as_str()
                    == Some(record.timestamp.to_string().as_str()),
                "binary header time mismatch"
            );
            ensure!(
                metadata["evtx_xml_time_utc_raw"].as_str() == xml_time.as_deref(),
                "original XML time changed"
            );
            let raw:Vec<u8> = conn.query_row("SELECT content FROM filesystem_entry_text_segments WHERE entry_id=?1 AND parser_name LIKE 'kdft-windows-artifacts-v%' LIMIT 1", [persisted_id], |row| row.get(0))?;
            ensure!(
                serde_json::from_slice::<serde_json::Value>(&raw)? == record.data,
                "persisted raw System/payload JSON differs from native decode"
            );
        }
        ensure!(
            persisted.next()?.is_none(),
            "persisted results contain extra native events"
        );
        ensure!(
            decoded + decoder_errors == headers.len() as u64,
            "binary header/native decoder count mismatch"
        );
        if name.eq_ignore_ascii_case("Security.evtx") {
            ensure!(
                decoded > 0 && decoder_errors == 0,
                "Security must decode without missing events"
            );
        }
        total += decoded;
        logs.push(serde_json::json!({"source_entry_id":entry_id,"source_name":name,"binary_headers":headers.len(),"native_decoded":decoded,"decoder_errors":decoder_errors,"persisted":seen_offsets.len(),"system_field_checks":field_checks}));
    }
    drop(conn);
    // Force one real source through replacement, rather than only testing the
    // up-to-date cache. This mutation is strictly inside the new scratch case.
    let conn = open_existing_case(&case_path)?;
    conn.execute("UPDATE filesystem_entries SET metadata_json=json_remove(metadata_json,'$.windows_artifact_parser_committed') WHERE entry_kind='file' AND lower(name)='security.evtx'",[])?;
    drop(conn);
    let rerun =
        windows_artifacts::parse_windows_artifacts_with_filter(&case_path, evidence_id, filter)?;
    let conn = open_existing_case_read_only(&case_path, 2_000)?;
    let count:i64 = conn.query_row("SELECT count(*) FROM filesystem_entries WHERE json_extract(metadata_json,'$.artifact_kind')='evtx_event_record'",[],|row|row.get(0))?;
    ensure!(
        u64::try_from(count)? == total,
        "reprocessing appended native events"
    );
    let summary = serde_json::json!({"case_path":case_path,"native_records":total,"logs":logs,"rerun_reused_sources":rerun.up_to_date_sources_skipped,"partial_sources":result.partial_sources});
    let mut output = AtomicOutput::create(&scratch.join("native-acceptance.json"))?;
    serde_json::to_writer_pretty(&mut output, &summary)?;
    output.commit()?;
    println!("Native EVTX acceptance: {} source logs, {total} native events; counts, timestamps, System fields, payloads, offsets and replay verified. Outputs retained.",summary["logs"].as_array().map_or(0,Vec::len));
    Ok(())
}

#[test]
#[ignore = "requires KDFT_ACCEPTANCE_RESULT_CASE from completed local acceptance"]
fn native_evtx_local_forced_reprocessing() -> Result<()> {
    let path = PathBuf::from(
        std::env::var_os("KDFT_ACCEPTANCE_RESULT_CASE").context("result case missing")?,
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(path.with_file_name("native-acceptance.json"))?)?;
    ensure!(
        manifest["case_path"].as_str() == path.to_str(),
        "not the case owned by the acceptance manifest"
    );
    let conn = open_existing_case(&path)?;
    let (source,evidence):(i64,i64)=conn.query_row("SELECT id,evidence_id FROM filesystem_entries WHERE entry_kind='file' AND lower(name)='security.evtx'",[],|row|Ok((row.get(0)?,row.get(1)?)))?;
    let before:i64=conn.query_row("SELECT count(*) FROM filesystem_entries WHERE json_extract(metadata_json,'$.artifact_kind')='evtx_event_record'",[],|row|row.get(0))?;
    conn.execute("UPDATE filesystem_entries SET metadata_json=json_remove(metadata_json,'$.windows_artifact_parser_committed') WHERE id=?1",[source])?;
    drop(conn);
    let result = windows_artifacts::parse_windows_artifacts_with_filter(
        &path,
        evidence,
        windows_artifacts::WindowsArtifactFilter {
            lnk_jump_lists: false,
            prefetch: false,
            windows_event_logs: true,
            scheduled_tasks: false,
        },
    )?;
    ensure!(
        result.parsed_sources >= 1 && result.failed_sources == 0,
        "forced source was not parsed successfully"
    );
    let conn = open_existing_case_read_only(&path, 2_000)?;
    let after:i64=conn.query_row("SELECT count(*) FROM filesystem_entries WHERE json_extract(metadata_json,'$.artifact_kind')='evtx_event_record'",[],|row|row.get(0))?;
    ensure!(before == after, "forced replay changed the native total");
    let (rows,offsets):(i64,i64)=conn.query_row("SELECT count(*),count(DISTINCT json_extract(metadata_json,'$.evtx_record_file_offset')) FROM filesystem_entries WHERE json_extract(metadata_json,'$.artifact_kind')='evtx_event_record' AND json_extract(metadata_json,'$.windows_artifact_source_entry_id')=?1",[source],|row|Ok((row.get(0)?,row.get(1)?)))?;
    ensure!(
        rows > 0 && rows == offsets,
        "forced replay duplicated source byte ranges"
    );
    println!("Forced native Security replay: {rows} records, {offsets} unique source offsets; case-wide native total unchanged at {after}; {} sources passed the current processor. Outputs retained.",result.parsed_sources);
    Ok(())
}
