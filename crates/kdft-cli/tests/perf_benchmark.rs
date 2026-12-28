#![forbid(unsafe_code)]

//! Reproducible synthetic benchmark harness for KDFT CLI / shared processing engine.
//!
//! Uses scratch synthetic fixtures only (never touches real user evidence or cases).
//! Run with:
//!   KDFT_BENCHMARK_OUT_DIR=<scratch_dir> cargo test -p kdft-cli --release --test perf_benchmark -- --ignored --nocapture

use anyhow::{Context, Result};
use flate2::write::GzEncoder;
use flate2::Compression;
use kdft_case::progress::JobProgressTracker;
use kdft_case::test_fixtures::{build_lvm_btrfs_vmdk, build_lvm_ext_vmdk};
use kdft_case::{
    add_evidence, create_case, open_existing_case, sha256_hex, AddEvidenceOptions,
    CreateCaseOptions, EvidenceKind,
};
use kdft_desktop_core::{
    NativePerformanceExportService, NativeProcessingService, ProcessingPreset,
    ProcessorGroupSelection,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize)]
struct StageBenchMetric {
    stage_index: u32,
    processor_name: String,
    status: String,
    elapsed_ms: u64,
    candidates_discovered: usize,
    candidates_completed: usize,
    candidates_partial: usize,
    candidates_failed: usize,
    candidates_skipped: usize,
    rows_produced: usize,
    bytes_read: u64,
}

#[derive(Debug, Serialize)]
struct BenchmarkRunRecord {
    scenario: String,
    preset: String,
    wall_ms: u64,
    job_id: i64,
    terminal_status: String,
    cancelled: bool,
    partial: bool,
    entries_indexed: usize,
    total_candidates_discovered: usize,
    total_candidates_completed: usize,
    total_candidates_partial: usize,
    total_candidates_failed: usize,
    total_candidates_skipped: usize,
    total_rows_produced: usize,
    total_bytes_read: u64,
    case_db_bytes: u64,
    artifact_family_counts: BTreeMap<String, i64>,
    coverage_counts: BTreeMap<String, usize>,
    stages: Vec<StageBenchMetric>,
    evidence_unchanged: bool,
}

#[derive(Debug, Serialize)]
struct BenchmarkSuiteReport {
    label: String,
    recorded_at_utc: String,
    runs: Vec<BenchmarkRunRecord>,
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, bytes)?;
    Ok(())
}

fn gzip_bytes(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

fn build_prefetch_bytes(exe_name: &str) -> Vec<u8> {
    let mut pf = vec![0_u8; 304];
    pf[0..4].copy_from_slice(&26_u32.to_le_bytes());
    pf[4..8].copy_from_slice(b"SCCA");
    pf[12..16].copy_from_slice(&304_u32.to_le_bytes());
    for (idx, u) in exe_name.encode_utf16().take(29).enumerate() {
        pf[16 + idx * 2..18 + idx * 2].copy_from_slice(&u.to_le_bytes());
    }
    pf
}

fn build_chromium_history_db(path: &Path, visit_count: usize) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let conn = rusqlite::Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
         CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);",
    )?;
    let tx = conn.unchecked_transaction()?;
    for i in 1..=visit_count {
        let ts = 133_500_000_000_000_000_i64 + (i as i64) * 1_000_000;
        tx.execute(
            "INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES (?1, ?2, ?3, 1, 0, ?4, 0)",
            rusqlite::params![i as i64, format!("https://bench{i}.example.test/page"), format!("Bench Page {i}"), ts],
        )?;
        tx.execute(
            "INSERT INTO visits(id, url, visit_time, transition) VALUES (?1, ?1, ?2, 1)",
            rusqlite::params![i as i64, ts],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn build_scaled_linux_triage_folder(root: &Path) -> Result<()> {
    write_file(
        root,
        "etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/zsh\n",
    )?;
    write_file(
        root,
        "etc/group",
        b"root:x:0:\nwheel:x:10:alice,bob\nusers:x:100:alice,bob\n",
    )?;
    write_file(
        root,
        "etc/os-release",
        b"NAME=\"openSUSE Leap\"\nVERSION=\"15.6\"\nID=opensuse-leap\nPRETTY_NAME=\"openSUSE Leap 15.6\"\n",
    )?;
    write_file(root, "etc/hostname", b"suse-bench-01\n")?;
    write_file(
        root,
        "etc/hosts",
        b"127.0.0.1 localhost\n10.0.0.10 suse-bench-01\n",
    )?;

    // 40 realistic Linux log files (auth, audit, syslog, zypp, dpkg, cloud-init, rotated gz)
    let mut auth_buf = String::new();
    for i in 0..400 {
        auth_buf.push_str(&format!(
            "2026-04-01T10:{:02}:{:02}Z suse-bench-01 sshd[{}]: Accepted publickey for alice from 10.0.0.{} port {} ssh2\n",
            (i / 60) % 60,
            i % 60,
            4000 + i,
            (i % 200) + 1,
            50000 + i
        ));
    }
    write_file(root, "var/log/auth.log", auth_buf.as_bytes())?;
    for rot in 1..=8 {
        write_file(
            root,
            &format!("var/log/auth.log.{rot}.gz"),
            &gzip_bytes(auth_buf.as_bytes())?,
        )?;
    }

    let mut audit_buf = String::new();
    for i in 0..400 {
        audit_buf.push_str(&format!(
            "type=EXECVE msg=audit(1775038522.{:03}:{}): argc=2 a0=\"/usr/bin/id\" a1=\"-a\" uid=1000 auid=1000 ses=7 res=success\n",
            i % 1000,
            1000 + i
        ));
    }
    write_file(root, "var/log/audit/audit.log", audit_buf.as_bytes())?;
    for rot in 1..=8 {
        write_file(
            root,
            &format!("var/log/audit/audit.log.{rot}.gz"),
            &gzip_bytes(audit_buf.as_bytes())?,
        )?;
    }

    let mut syslog_buf = String::new();
    for i in 0..400 {
        syslog_buf.push_str(&format!(
            "Apr  1 10:{:02}:{:02} suse-bench-01 systemd[1]: Started benchmark service unit {i}.\n",
            (i / 60) % 60,
            i % 60
        ));
    }
    write_file(root, "var/log/messages", syslog_buf.as_bytes())?;
    for rot in 1..=6 {
        write_file(
            root,
            &format!("var/log/messages.{rot}.gz"),
            &gzip_bytes(syslog_buf.as_bytes())?,
        )?;
    }

    let mut zypp_buf = String::new();
    for i in 0..300 {
        zypp_buf.push_str(&format!(
            "2026-04-01 09:{:02}:{:02}|install|pkg-{i}|1.{i}.0-1.1|x86_64|root@suse-bench-01|oss-update\n",
            (i / 60) % 60,
            i % 60
        ));
    }
    write_file(root, "var/log/zypp/history", zypp_buf.as_bytes())?;
    write_file(
        root,
        "var/log/cloud-init.log",
        b"2026-04-01 08:00:01,123 - util.py[INFO]: Cloud-init v. 23.3 running\n",
    )?;
    write_file(root, "var/log/wtmp", &vec![0x07u8; 384])?;
    write_file(
        root,
        "var/log/journal/abc123/system.journal",
        b"LPKSHHRH00000000",
    )?;

    // 10 user home shell histories + AWS profile
    for u in 0..10 {
        let mut hist = String::new();
        for c in 0..120 {
            hist.push_str(&format!("#{}\ncmd_{u}_{c} --flag\n", 1785240000 + c * 10));
        }
        write_file(
            root,
            &format!("home/user{u}/.bash_history"),
            hist.as_bytes(),
        )?;
    }
    write_file(
        root,
        "home/alice/.aws/credentials",
        b"[default]\naws_access_key_id = AKIAFAKEBENCH0000001\naws_secret_access_key = BENCH_SECRET_NEVER_STORED\nregion = eu-central-1\n",
    )?;

    // 2,500 background system files (realistic filesystem walk load)
    for dir_idx in 0..25 {
        for file_idx in 0..100 {
            write_file(
                root,
                &format!("usr/share/doc/pkg-{dir_idx:02}/file-{file_idx:03}.txt"),
                format!("Synthetic system doc {dir_idx}-{file_idx}\n").as_bytes(),
            )?;
        }
    }
    Ok(())
}

fn build_collected_windows_triage_bundle(root: &Path) -> Result<()> {
    write_file(root, "2026-04-01_CopyLog.csv", b"Source,Dest\r\n")?;
    for i in 0..50 {
        let exe = format!("TOOL{i:02}.EXE");
        write_file(
            root,
            &format!("C/Windows/Prefetch/{exe}-{:08X}.pf", 0x1000_0000 + i),
            &build_prefetch_bytes(&exe),
        )?;
    }
    for i in 0..20 {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Actions><Exec><Command>C:\\Tools\\task{i}.exe</Command><Arguments>--run {i}</Arguments></Exec></Actions></Task>"
        );
        write_file(
            root,
            &format!("C/Windows/System32/Tasks/BenchTask{i:02}"),
            xml.as_bytes(),
        )?;
    }
    build_chromium_history_db(
        &root.join("C/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/History"),
        200,
    )?;
    // Unrelated background files inside collection
    for dir_idx in 0..15 {
        for file_idx in 0..80 {
            write_file(
                root,
                &format!("C/ProgramData/Noise/dir-{dir_idx:02}/item-{file_idx:03}.bin"),
                b"noise-payload",
            )?;
        }
    }
    Ok(())
}

fn build_mixed_windows_corpus(root: &Path) -> Result<()> {
    for i in 0..40 {
        let exe = format!("APP{i:02}.EXE");
        write_file(
            root,
            &format!("Windows/Prefetch/{exe}-{:08X}.pf", 0x2000_0000 + i),
            &build_prefetch_bytes(&exe),
        )?;
    }
    for i in 0..15 {
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Task><Actions><Exec><Command>C:\\Windows\\System32\\cmd.exe</Command><Arguments>/c echo {i}</Arguments></Exec></Actions></Task>"
        );
        write_file(
            root,
            &format!("Windows/System32/Tasks/WinTask{i:02}"),
            xml.as_bytes(),
        )?;
    }
    build_chromium_history_db(
        &root.join("Users/Alice/AppData/Local/Google/Chrome/User Data/Default/History"),
        200,
    )?;
    for i in 0..20 {
        write_file(
            root,
            &format!("Users/Alice/Mail/msg-{i:02}.eml"),
            format!(
                "From: sender{i}@example.test\r\nTo: alice@example.test\r\nSubject: Bench {i}\r\nDate: Wed, 01 Apr 2026 10:00:00 +0000\r\n\r\nSynthetic email body {i}.\r\n"
            )
            .as_bytes(),
        )?;
    }
    for dir_idx in 0..20 {
        for file_idx in 0..100 {
            write_file(
                root,
                &format!("Users/Alice/Documents/folder-{dir_idx:02}/doc-{file_idx:03}.txt"),
                format!("Document line {dir_idx}-{file_idx} with sample forensic text.\n")
                    .as_bytes(),
            )?;
        }
    }
    Ok(())
}

fn db_total_bytes(case_path: &Path) -> u64 {
    let mut total = fs::metadata(case_path).map(|m| m.len()).unwrap_or(0);
    let wal = PathBuf::from(format!("{}-wal", case_path.display()));
    total += fs::metadata(&wal).map(|m| m.len()).unwrap_or(0);
    total
}

fn run_single_benchmark(
    scratch: &Path,
    scenario: &str,
    source_path: &Path,
    kind: EvidenceKind,
    preset: ProcessingPreset,
) -> Result<BenchmarkRunRecord> {
    let case_path = scratch.join(format!("{scenario}__{}.kdft", preset.as_str()));
    let before_hash = if source_path.is_file() {
        Some(sha256_hex(&fs::read(source_path)?))
    } else {
        None
    };

    create_case(
        &case_path,
        CreateCaseOptions {
            name: format!("Bench {scenario} {}", preset.as_str()),
            examiner_name: Some("Benchmark".to_string()),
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
            path: source_path.to_path_buf(),
            kind,
            read_file_system_requested: true,
            notes: None,
        },
    )?;

    let mut config = NativeProcessingService::inspect_evidence(&case_path, evidence_id, None)?;
    config.preset = preset;
    let mut processors = ProcessorGroupSelection::default();
    preset.apply(&mut processors);
    config.processors = processors;
    config.max_entries = 0;

    let tracker = JobProgressTracker::new(
        format!("bench-{scenario}-{}", preset.as_str()),
        "analysis",
        None,
    );
    let started = Instant::now();
    let result = NativeProcessingService::execute_analysis(&config, &tracker, None)?;
    let wall_ms = started.elapsed().as_millis() as u64;

    let summary =
        NativePerformanceExportService::summarize_job_performance(&case_path, Some(result.job_id))?;
    let coverage = NativeProcessingService::get_coverage_records(&case_path, Some(evidence_id))?;

    let conn = open_existing_case(&case_path)?;
    let mut artifact_family_counts = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT COALESCE(json_extract(metadata_json, '$.category_main'), 'Uncategorized') AS cat, COUNT(*)
           FROM filesystem_entries
          WHERE evidence_id = ?1
          GROUP BY cat
          ORDER BY cat",
    )?;
    let rows = stmt.query_map([evidence_id], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })?;
    for row in rows {
        let (cat, cnt) = row?;
        artifact_family_counts.insert(cat, cnt);
    }
    drop(stmt);
    drop(conn);

    let coverage_counts: BTreeMap<String, usize> = coverage
        .into_iter()
        .map(|c| (c.group_name, c.count))
        .collect();

    let stages = summary
        .stages
        .into_iter()
        .map(|s| StageBenchMetric {
            stage_index: s.stage_index,
            processor_name: s.processor_name,
            status: s.status,
            elapsed_ms: s.elapsed_ms,
            candidates_discovered: s.candidates_discovered,
            candidates_completed: s.candidates_completed,
            candidates_partial: s.candidates_partial,
            candidates_failed: s.candidates_failed,
            candidates_skipped: s.candidates_skipped,
            rows_produced: s.rows_produced,
            bytes_read: s.bytes_read,
        })
        .collect();

    let after_hash = if source_path.is_file() {
        Some(sha256_hex(&fs::read(source_path)?))
    } else {
        None
    };

    Ok(BenchmarkRunRecord {
        scenario: scenario.to_string(),
        preset: preset.as_str().to_string(),
        wall_ms,
        job_id: result.job_id,
        terminal_status: summary.status,
        cancelled: result.cancelled,
        partial: result.partial,
        entries_indexed: result.entries_indexed,
        total_candidates_discovered: summary.total_candidates_discovered,
        total_candidates_completed: summary.total_candidates_completed,
        total_candidates_partial: summary.total_candidates_partial,
        total_candidates_failed: summary.total_candidates_failed,
        total_candidates_skipped: summary.total_candidates_skipped,
        total_rows_produced: summary.total_rows_produced,
        total_bytes_read: summary.total_bytes_read,
        case_db_bytes: db_total_bytes(&case_path),
        artifact_family_counts,
        coverage_counts,
        stages,
        evidence_unchanged: before_hash == after_hash,
    })
}

fn write_benchmark_csv(path: &Path, runs: &[BenchmarkRunRecord]) -> Result<()> {
    let mut f = fs::File::create(path)?;
    writeln!(
        f,
        "scenario,preset,wall_ms,terminal_status,entries_indexed,candidates_discovered,candidates_completed,candidates_failed,candidates_skipped,rows_produced,bytes_read,case_db_bytes,stage_breakdown"
    )?;
    for r in runs {
        let stage_str = r
            .stages
            .iter()
            .map(|s| {
                format!(
                    "{}:{}ms(rows={})",
                    s.processor_name, s.elapsed_ms, s.rows_produced
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        writeln!(
            f,
            "\"{}\",\"{}\",{},\"{}\",{},{},{},{},{},{},{},{},\"{}\"",
            r.scenario,
            r.preset,
            r.wall_ms,
            r.terminal_status,
            r.entries_indexed,
            r.total_candidates_discovered,
            r.total_candidates_completed,
            r.total_candidates_failed,
            r.total_candidates_skipped,
            r.total_rows_produced,
            r.total_bytes_read,
            r.case_db_bytes,
            stage_str.replace('"', "\"\"")
        )?;
    }
    Ok(())
}

#[test]
#[ignore]
fn benchmark_baseline_suite() -> Result<()> {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let scratch =
        std::env::temp_dir().join(format!("kdft-cli-bench-{}-{unique}", std::process::id()));
    fs::create_dir_all(&scratch)?;

    let out_dir = std::env::var("KDFT_BENCHMARK_OUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| scratch.join("out"));
    fs::create_dir_all(&out_dir)?;
    let label = std::env::var("KDFT_BENCHMARK_LABEL").unwrap_or_else(|_| "baseline".to_string());

    // Build deterministic synthetic fixtures
    let linux_folder = scratch.join("fixture_linux_triage");
    build_scaled_linux_triage_folder(&linux_folder)?;
    let collected_win = scratch.join("fixture_collected_win");
    build_collected_windows_triage_bundle(&collected_win)?;
    let mixed_win = scratch.join("fixture_mixed_win");
    build_mixed_windows_corpus(&mixed_win)?;
    let lvm_ext_dir = scratch.join("fixture_lvm_ext");
    fs::create_dir_all(&lvm_ext_dir)?;
    let lvm_ext = build_lvm_ext_vmdk(&lvm_ext_dir)?;
    let lvm_btrfs_dir = scratch.join("fixture_lvm_btrfs");
    fs::create_dir_all(&lvm_btrfs_dir)?;
    let lvm_btrfs = build_lvm_btrfs_vmdk(
        &lvm_btrfs_dir,
        "BENCH-BTRFS",
        b"bench-note.txt",
        b"KDFT benchmark Btrfs payload\n",
    )?;

    let mut runs = Vec::new();
    let cases_dir = scratch.join("cases");
    fs::create_dir_all(&cases_dir)?;

    // 1. Scaled Linux Triage folder: metadata-only, ir-triage, full-forensic
    for preset in [
        ProcessingPreset::FilesystemMetadataOnly,
        ProcessingPreset::IncidentResponseTriage,
        ProcessingPreset::FullForensicAnalysis,
    ] {
        runs.push(run_single_benchmark(
            &cases_dir,
            "linux_triage_folder",
            &linux_folder,
            EvidenceKind::Folder,
            preset,
        )?);
    }

    // 2. Linux LVM2 + EXT4 VMDK: metadata-only, ir-triage, full-forensic
    for preset in [
        ProcessingPreset::FilesystemMetadataOnly,
        ProcessingPreset::IncidentResponseTriage,
        ProcessingPreset::FullForensicAnalysis,
    ] {
        runs.push(run_single_benchmark(
            &cases_dir,
            "linux_lvm_ext_vmdk",
            &lvm_ext.vmdk_path,
            EvidenceKind::Image,
            preset,
        )?);
    }

    // 3. Linux LVM2 + Btrfs VMDK: metadata-only, ir-triage
    for preset in [
        ProcessingPreset::FilesystemMetadataOnly,
        ProcessingPreset::IncidentResponseTriage,
    ] {
        runs.push(run_single_benchmark(
            &cases_dir,
            "linux_lvm_btrfs_vmdk",
            &lvm_btrfs.vmdk_path,
            EvidenceKind::Image,
            preset,
        )?);
    }

    // 4. Collected Windows Triage Bundle (KAPE/Binalyze-style): collected-triage
    runs.push(run_single_benchmark(
        &cases_dir,
        "collected_windows_triage",
        &collected_win,
        EvidenceKind::CollectedTriage,
        ProcessingPreset::CollectedTriage,
    )?);

    // 5. Mixed Windows Corpus: metadata-only, ir-triage, full-forensic
    for preset in [
        ProcessingPreset::FilesystemMetadataOnly,
        ProcessingPreset::IncidentResponseTriage,
        ProcessingPreset::FullForensicAnalysis,
    ] {
        runs.push(run_single_benchmark(
            &cases_dir,
            "mixed_windows_corpus",
            &mixed_win,
            EvidenceKind::Folder,
            preset,
        )?);
    }

    let report = BenchmarkSuiteReport {
        label: label.clone(),
        recorded_at_utc: chrono::Utc::now().to_rfc3339(),
        runs,
    };

    let json_path = out_dir.join(format!("benchmark_{label}.json"));
    let csv_path = out_dir.join(format!("benchmark_{label}.csv"));
    fs::write(&json_path, serde_json::to_string_pretty(&report)?)?;
    write_benchmark_csv(&csv_path, &report.runs)?;

    println!("\n=== KDFT BENCHMARK SUMMARY ({label}) ===");
    for r in &report.runs {
        println!(
            "{:<26} | {:<24} | wall={:>6}ms | entries={:>6} | rows={:>6} | db={:>8}B | status={}",
            r.scenario,
            r.preset,
            r.wall_ms,
            r.entries_indexed,
            r.total_rows_produced,
            r.case_db_bytes,
            r.terminal_status
        );
        for s in &r.stages {
            println!(
                "    stage #{:<2} {:<26} elapsed={:>5}ms disc={:>5} comp={:>5} fail={:>3} skip={:>3} rows={:>6} bytes={}",
                s.stage_index,
                s.processor_name,
                s.elapsed_ms,
                s.candidates_discovered,
                s.candidates_completed,
                s.candidates_failed,
                s.candidates_skipped,
                s.rows_produced,
                s.bytes_read
            );
        }
    }
    println!("Exported JSON: {}", json_path.display());
    println!("Exported CSV:  {}", csv_path.display());

    let _ = fs::remove_dir_all(&scratch);
    Ok(())
}

/// Deterministic synthetic fixture exporter used by `scripts/benchmark-cli-compare.ps1`
/// so both the base commit (`571da82`) and candidate builds benchmark the exact same
/// on-disk synthetic evidence without mutating any repository or user files.
#[test]
#[ignore]
fn export_benchmark_fixtures() -> Result<()> {
    let out_dir = std::env::var("KDFT_FIXTURE_OUT_DIR")
        .map(PathBuf::from)
        .context("KDFT_FIXTURE_OUT_DIR must be set to a scratch directory")?;
    fs::create_dir_all(&out_dir)?;

    let linux_folder = out_dir.join("linux_triage_folder");
    build_scaled_linux_triage_folder(&linux_folder)?;
    let collected_win = out_dir.join("collected_windows_triage");
    build_collected_windows_triage_bundle(&collected_win)?;
    let mixed_win = out_dir.join("mixed_windows_corpus");
    build_mixed_windows_corpus(&mixed_win)?;
    let lvm_ext_dir = out_dir.join("linux_lvm_ext_vmdk");
    fs::create_dir_all(&lvm_ext_dir)?;
    let lvm_ext = build_lvm_ext_vmdk(&lvm_ext_dir)?;
    let lvm_btrfs_dir = out_dir.join("linux_lvm_btrfs_vmdk");
    fs::create_dir_all(&lvm_btrfs_dir)?;
    let lvm_btrfs = build_lvm_btrfs_vmdk(
        &lvm_btrfs_dir,
        "BENCH-BTRFS",
        b"bench-note.txt",
        b"KDFT benchmark Btrfs payload\n",
    )?;

    let manifest = serde_json::json!({
        "linux_triage_folder": linux_folder,
        "collected_windows_triage": collected_win,
        "mixed_windows_corpus": mixed_win,
        "linux_lvm_ext_vmdk": lvm_ext.vmdk_path,
        "linux_lvm_btrfs_vmdk": lvm_btrfs.vmdk_path,
    });
    let manifest_path = out_dir.join("fixtures_manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;
    println!(
        "Exported deterministic benchmark fixtures to {}",
        out_dir.display()
    );
    Ok(())
}
