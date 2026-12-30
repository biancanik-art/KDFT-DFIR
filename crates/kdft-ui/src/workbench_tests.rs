#![forbid(unsafe_code)]

use super::*;
use kdft_case::case_lock::CaseJobLock;
use kdft_case::{
    add_evidence, create_case, open_existing_case, sha256_hex, AddEvidenceOptions,
    CreateCaseOptions, EvidenceKind,
};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Result<Self> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let path = std::env::temp_dir().join(format!(
            "kdft-ui-wb-test-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TestServer {
    port: u16,
    config: Arc<ServerConfig>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl TestServer {
    fn start(case_path: Option<&Path>) -> Result<Self> {
        let config = Arc::new(ServerConfig::new(case_path)?);
        let (listener, port) = bind_listener("127.0.0.1", 0)?;
        listener.set_nonblocking(true)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_cfg = Arc::clone(&config);
        let thread_shutdown = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            while !thread_shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let cfg = Arc::clone(&thread_cfg);
                        thread::spawn(move || {
                            let _ = handle_connection(stream, &cfg);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            port,
            config,
            shutdown,
            handle: Some(handle),
        })
    }

    fn auth_cookie(&self) -> String {
        format!("KDFT-Auth={}", self.config.auth_token)
    }

    fn raw_request(&self, raw: &str) -> Result<(u16, HashMap<String, String>, Vec<u8>)> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port))?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        stream.write_all(raw.as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response)?;
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .context("malformed HTTP response: missing header terminator")?;
        let head = std::str::from_utf8(&response[..split])?;
        let body = response[split + 4..].to_vec();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().context("missing status line")?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .context("missing status code")?
            .parse()?;
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        Ok((status, headers, body))
    }

    fn get_json(&self, target: &str) -> Result<(u16, Value)> {
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {}\r\n\r\n",
            self.port,
            self.auth_cookie()
        );
        let (status, _, body) = self.raw_request(&req)?;
        let parsed: Value = serde_json::from_slice(&body).with_context(|| {
            format!(
                "non-JSON body ({status}): {}",
                String::from_utf8_lossy(&body)
            )
        })?;
        let unwrapped = if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
            parsed.get("data").cloned().unwrap_or(parsed)
        } else {
            parsed
        };
        Ok((status, unwrapped))
    }

    fn post_json(&self, target: &str, payload: &Value) -> Result<(u16, Value)> {
        let body_bytes = serde_json::to_vec(payload)?;
        let req = format!(
            "POST {target} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nCookie: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            self.port,
            self.port,
            self.auth_cookie(),
            body_bytes.len(),
            String::from_utf8_lossy(&body_bytes)
        );
        let (status, _, body) = self.raw_request(&req)?;
        let parsed: Value = serde_json::from_slice(&body).with_context(|| {
            format!(
                "non-JSON body ({status}): {}",
                String::from_utf8_lossy(&body)
            )
        })?;
        let unwrapped = if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
            parsed.get("data").cloned().unwrap_or(parsed)
        } else {
            parsed
        };
        Ok((status, unwrapped))
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn url_enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn make_case(dir: &ScratchDir, name: &str) -> Result<PathBuf> {
    let path = dir.join(&format!("{name}.kdft.sqlite"));
    create_case(
        &path,
        CreateCaseOptions {
            name: name.to_string(),
            examiner_name: Some("Examiner".to_string()),
            case_number: Some("WB-001".to_string()),
            case_type: None,
            description: None,
            default_export_folder: None,
            temporary_folder: None,
            index_folder: None,
        },
    )?;
    Ok(path)
}

fn add_ev(case_path: &Path, kind: EvidenceKind, path: PathBuf) -> Result<i64> {
    add_evidence(
        case_path,
        AddEvidenceOptions {
            path,
            kind,
            read_file_system_requested: true,
            notes: None,
        },
    )
}

fn write_rel(root: &Path, rel: &str, bytes: &[u8]) -> Result<()> {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(p, bytes)?;
    Ok(())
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
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
         CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, transition INTEGER);",
    )?;
    for i in 1..=visit_count {
        let ts = 133_500_000_000_000_000_i64 + (i as i64) * 1_000_000;
        conn.execute(
            "INSERT INTO urls(id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES (?1, ?2, ?3, 1, 0, ?4, 0)",
            params![i as i64, format!("https://visit{i}.example.test/item"), format!("Visit Title {i}"), ts],
        )?;
        conn.execute(
            "INSERT INTO visits(id, url, visit_time, transition) VALUES (?1, ?1, ?2, 1)",
            params![i as i64, ts],
        )?;
    }
    Ok(())
}

fn poll_job_until_terminal(server: &TestServer, job_token: &str) -> Result<Value> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let (status, body) = server.get_json(&format!(
            "/api/workbench/process/status?job_token={}",
            url_enc(job_token)
        ))?;
        assert_eq!(status, 200, "status poll failed: {body}");
        let state = body["status"].as_str().unwrap_or_default();
        if matches!(
            state,
            "completed" | "completed_with_diagnostics" | "partial" | "cancelled" | "failed"
        ) {
            return Ok(body);
        }
        if Instant::now() > deadline {
            bail!("timed out polling job {job_token}; last body: {body}");
        }
        thread::sleep(Duration::from_millis(50));
    }
}

// ---------------------------------------------------------------------------
// Acceptance 1, 2, 3, 4, 5: Loopback, Auth, Cross-Origin, Bounds, Path Escape
// ---------------------------------------------------------------------------

#[test]
fn acceptance_01_02_03_04_05_security_loopback_auth_csrf_bounds_and_exports() -> Result<()> {
    // Non-loopback rejected
    assert!(bind_listener("0.0.0.0", 0).is_err());

    let dir = ScratchDir::new("sec")?;
    let secret_file = dir.join("unapproved-host-file.txt");
    fs::write(&secret_file, b"DO_NOT_SERVE_UNAPPROVED_FILE")?;

    let server = TestServer::start(None)?;
    assert_ne!(server.port, 0);

    // 1. GET / serves HTML on loopback with restrictive CSP, HttpOnly cookie, no wildcard CORS, no token leak
    let (status, headers, body) = server.raw_request(&format!(
        "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        server.port
    ))?;
    assert_eq!(status, 200);
    let html = String::from_utf8(body)?;
    assert!(html.contains("KDFT-DFIR Local Workbench"));
    assert!(
        !html.contains(&server.config.auth_token),
        "session auth token must never appear in HTML"
    );
    assert!(
        !html.contains("\"workspaceRoot\""),
        "unauthenticated HTML must not expose workspaceRoot"
    );
    let csp = headers
        .get("content-security-policy")
        .cloned()
        .unwrap_or_default();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!headers.contains_key("access-control-allow-origin"));
    let set_cookie = headers.get("set-cookie").cloned().unwrap_or_default();
    assert!(set_cookie.contains("KDFT-Auth="));
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));

    // 2. Auth required on protected routes
    let (unauth_status, _, unauth_body) = server.raw_request(&format!(
        "GET /api/workbench/case/summary?case_path=foo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        server.port
    ))?;
    assert_eq!(unauth_status, 403);
    assert!(!String::from_utf8_lossy(&unauth_body).contains(&server.config.auth_token));

    // 3. Cross-origin mutation rejected (Origin mismatch + Sec-Fetch-Site: cross-site)
    let (xo_status, _, _) = server.raw_request(&format!(
        "POST /api/workbench/case/reconcile HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: https://attacker.example\r\nCookie: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        server.port,
        server.auth_cookie()
    ))?;
    assert_eq!(xo_status, 403);

    let (sfs_status, _, _) = server.raw_request(&format!(
        "POST /api/workbench/case/reconcile HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\nCookie: {}\r\nContent-Length: 2\r\n\r\n{{}}",
        server.port,
        server.auth_cookie()
    ))?;
    assert_eq!(sfs_status, 403);

    // 4. Oversized request rejected
    let (big_status, _, _) = server.raw_request(&format!(
        "POST /api/workbench/search/deep HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {}\r\nContent-Length: {}\r\n\r\n",
        server.port,
        server.auth_cookie(),
        MAX_REQUEST_BODY_BYTES + 1
    ))?;
    assert_eq!(big_status, 400);

    // 5. Unapproved export path & path escape rejected
    let (dl_status, dl_body) = server.get_json(&format!(
        "/api/workbench/exports/download?path={}",
        url_enc(&secret_file.to_string_lossy())
    ))?;
    assert_eq!(
        dl_status, 403,
        "unapproved file must be forbidden: {dl_body}"
    );
    assert!(!dl_body.to_string().contains("DO_NOT_SERVE_UNAPPROVED_FILE"));

    let escape = format!("{}\\..\\unapproved-host-file.txt", dir.path.display());
    let (esc_status, _) = server.get_json(&format!(
        "/api/workbench/exports/download?path={}",
        url_enc(&escape)
    ))?;
    assert!(matches!(esc_status, 400 | 403));

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 6 & 7: Read-Only Routes Leave Current & Legacy Cases Unchanged
// ---------------------------------------------------------------------------

#[test]
fn acceptance_06_07_read_only_routes_preserve_current_and_legacy_cases_byte_for_byte() -> Result<()>
{
    let dir = ScratchDir::new("ro")?;
    let current_case = make_case(&dir, "current-ro")?;
    let sample_dir = dir.join("ev-ro");
    write_rel(&sample_dir, "hello.txt", b"Hello KDFT read-only proof")?;
    let ev_id = add_ev(&current_case, EvidenceKind::Folder, sample_dir.clone())?;

    // Seed one entry so every read-only endpoint exercises real SQL rows.
    {
        let conn = open_existing_case(&current_case)?;
        let case_id = kdft_case::active_case_id(&conn)?;
        conn.execute(
            "INSERT INTO filesystem_entries (
                case_id, evidence_id, logical_path, name, entry_kind, size_bytes,
                is_deleted, metadata_json
             ) VALUES (?1, ?2, '/hello.txt', 'hello.txt', 'file', 26,
                0, '{\"category_main\":\"Documents\",\"category_sub\":\"Text\",\"modified_at\":\"2026-04-01T10:00:00Z\",\"created_at\":\"2026-04-01T10:00:00Z\"}')",
            params![case_id, ev_id],
        )?;
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA wal_checkpoint(TRUNCATE);")?;
    }
    // Remove any WAL/SHM left from setup before taking baseline snapshot.
    for ext in ["-wal", "-shm", "-journal", ".joblock"] {
        let sidecar = PathBuf::from(format!("{}{ext}", current_case.display()));
        let _ = fs::remove_file(sidecar);
    }

    // Create a legacy copy with PRAGMA application_id = 0
    let legacy_case = dir.join("legacy-ro.kdft.sqlite");
    fs::copy(&current_case, &legacy_case)?;
    {
        let conn = Connection::open(&legacy_case)?;
        conn.execute_batch("PRAGMA journal_mode = DELETE; PRAGMA application_id = 0;")?;
    }
    for ext in ["-wal", "-shm", "-journal", ".joblock"] {
        let sidecar = PathBuf::from(format!("{}{ext}", legacy_case.display()));
        let _ = fs::remove_file(sidecar);
    }

    let server = TestServer::start(None)?;

    for (label, case_path) in [("current", &current_case), ("legacy", &legacy_case)] {
        let before_sha = sha256_hex(&fs::read(case_path)?);
        let cp = case_path.to_string_lossy().into_owned();
        let cp_enc = url_enc(&cp);

        let (s, _) = server.get_json(&format!("/api/workbench/case/summary?case_path={cp_enc}"))?;
        assert_eq!(s, 200, "{label}: case/summary failed");

        let (s, _) = server.get_json(&format!(
            "/api/workbench/evidence/volumes?case_path={cp_enc}&evidence_id={ev_id}"
        ))?;
        assert_eq!(s, 200, "{label}: evidence/volumes failed");

        let (s, _) = server.post_json(
            "/api/workbench/process/plan",
            &json!({ "case_path": cp, "evidence_id": ev_id, "preset": "ir_triage" }),
        )?;
        assert_eq!(s, 200, "{label}: process/plan failed");

        let (s, _) = server.get_json(&format!(
            "/api/workbench/process/history?case_path={cp_enc}"
        ))?;
        assert_eq!(s, 200, "{label}: process/history failed");

        let (s, _) =
            server.get_json(&format!("/api/workbench/artifacts/tree?case_path={cp_enc}"))?;
        assert_eq!(s, 200, "{label}: artifacts/tree failed");

        let (s, _) = server.post_json(
            "/api/workbench/artifacts/page",
            &json!({ "case_path": cp, "category_main": "Documents", "limit": 50 }),
        )?;
        assert_eq!(s, 200, "{label}: artifacts/page failed");

        let (s, _) = server.post_json(
            "/api/workbench/search/deep",
            &json!({ "case_path": cp, "query": "hello", "include_content": true, "limit": 50 }),
        )?;
        assert_eq!(s, 200, "{label}: search/deep failed");

        let (s, _) = server.get_json(&format!(
            "/api/workbench/timeline/facets?case_path={cp_enc}"
        ))?;
        assert_eq!(s, 200, "{label}: timeline/facets failed");

        let (s, _) = server.post_json(
            "/api/workbench/timeline/query",
            &json!({ "case_path": cp, "page": 0, "page_size": 50 }),
        )?;
        assert_eq!(s, 200, "{label}: timeline/query failed");

        let (s, _) = server.get_json(&format!(
            "/api/workbench/reports/preview?case_path={cp_enc}"
        ))?;
        assert_eq!(s, 200, "{label}: reports/preview failed");

        let (s, _) = server.get_json(&format!(
            "/api/workbench/entry/detail?case_path={cp_enc}&entry_id=1"
        ))?;
        assert_eq!(s, 200, "{label}: entry/detail failed");

        let (s, _) = server.post_json(
            "/api/workbench/bytes/read",
            &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "logical_path": "hello.txt", "offset": 0, "length": 64 }),
        )?;
        assert_eq!(s, 200, "{label}: bytes/read failed");

        let after_sha = sha256_hex(&fs::read(case_path)?);
        assert_eq!(
            before_sha, after_sha,
            "{label} case bytes were mutated by read-only routes!"
        );

        for ext in ["-wal", "-shm", "-journal", ".joblock"] {
            let sidecar = PathBuf::from(format!("{}{ext}", case_path.display()));
            assert!(
                !sidecar.exists(),
                "{label} read-only routes created sidecar: {}",
                sidecar.display()
            );
        }
    }

    // Verify legacy application_id is STILL 0
    let legacy_conn = Connection::open_with_flags(
        &legacy_case,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let app_id: i32 = legacy_conn.query_row("PRAGMA application_id", [], |r| r.get(0))?;
    assert_eq!(
        app_id, 0,
        "legacy application_id must remain 0 after read-only access"
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 8: Busy Mutation Returns Bounded 409 Conflict
// ---------------------------------------------------------------------------

#[test]
fn acceptance_08_busy_mutation_returns_bounded_409_conflict() -> Result<()> {
    let dir = ScratchDir::new("busy")?;
    let case_path = make_case(&dir, "busy-case")?;
    let ev_dir = dir.join("ev");
    write_rel(&ev_dir, "a.txt", b"busy test")?;
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, ev_dir)?;

    let _lock = CaseJobLock::try_acquire(&case_path, ev_id, "kdft-desktop-simulated-worker")?;
    let server = TestServer::start(None)?;

    let started = Instant::now();
    let (status, body) = server.post_json(
        "/api/workbench/process/start",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": ev_id,
            "preset": "filesystem_metadata_only"
        }),
    )?;
    assert_eq!(status, 409, "busy case must return 409 Conflict: {body}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "busy rejection must be prompt"
    );

    // Read-only summary remains responsive while locked
    let (ro_status, _) = server.get_json(&format!(
        "/api/workbench/case/summary?case_path={}",
        url_enc(&case_path.to_string_lossy())
    ))?;
    assert_eq!(ro_status, 200);

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 9: Windows Collected-Triage Processing & CSV Export
// ---------------------------------------------------------------------------

#[test]
fn acceptance_09_windows_collected_triage_produces_artifacts_and_csv_exports() -> Result<()> {
    let dir = ScratchDir::new("win-triage")?;
    let case_path = make_case(&dir, "win-triage")?;
    let bundle = dir.join("kape-win");
    write_rel(&bundle, "2026-04-01_CopyLog.csv", b"Source,Dest\r\n")?;
    write_rel(
        &bundle,
        "C/Windows/Prefetch/CMD.EXE-12345678.pf",
        &build_prefetch_bytes("CMD.EXE"),
    )?;
    write_rel(
        &bundle,
        "C/Windows/System32/Tasks/UpdateCheck",
        br#"<?xml version="1.0" encoding="UTF-16"?><Task><Actions><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c whoami</Arguments></Exec></Actions></Task>"#,
    )?;
    build_chromium_history_db(
        &bundle.join("C/Users/Alice/AppData/Local/Google/Chrome/User Data/Default/History"),
        5,
    )?;

    let ev_id = add_ev(&case_path, EvidenceKind::CollectedTriage, bundle)?;

    let server = TestServer::start(None)?;
    let (s, start_resp) = server.post_json(
        "/api/workbench/process/start",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": ev_id,
            "preset": "collected_triage"
        }),
    )?;
    assert_eq!(s, 200, "start collected_triage failed: {start_resp}");
    let token = start_resp["job_token"].as_str().unwrap();
    let final_status = poll_job_until_terminal(&server, token)?;
    assert!(
        matches!(
            final_status["status"].as_str().unwrap_or_default(),
            "completed" | "completed_with_diagnostics"
        ),
        "unexpected terminal status: {final_status}"
    );

    let (ts, tree) = server.get_json(&format!(
        "/api/workbench/artifacts/tree?case_path={}",
        url_enc(&case_path.to_string_lossy())
    ))?;
    assert_eq!(ts, 200);
    assert!(
        tree["total_records"].as_i64().unwrap_or(0) > 0,
        "collected triage should persist parsed entries: {tree}"
    );

    let csv_dest = dir.join("exports/triage-out.csv");
    let (es, export_resp) = server.post_json(
        "/api/workbench/artifacts/export-csv",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": ev_id,
            "family": "collected_triage",
            "destination": csv_dest.to_string_lossy()
        }),
    )?;
    assert_eq!(es, 200, "CSV export failed: {export_resp}");
    assert_eq!(export_resp["mode"], "native_collected_triage_bundle");
    let out_csv = PathBuf::from(
        export_resp["export"]["windows_artifacts_csv"]
            .as_str()
            .unwrap(),
    );
    let out_manifest = PathBuf::from(export_resp["export"]["manifest_csv"].as_str().unwrap());
    assert!(out_csv.is_file());
    assert!(out_manifest.is_file());

    // Approved export download succeeds
    let req = format!(
        "GET /api/workbench/exports/download?path={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nCookie: {}\r\n\r\n",
        url_enc(&out_csv.to_string_lossy()),
        server.port,
        server.auth_cookie()
    );
    let (dl_s, dl_h, dl_b) = server.raw_request(&req)?;
    assert_eq!(dl_s, 200);
    assert!(dl_h
        .get("content-disposition")
        .is_some_and(|v| v.contains("attachment")));
    assert!(!dl_b.is_empty());

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 10 & 22: Linux Triage Normalized Rows + Zero AWS Secret Leakage
// ---------------------------------------------------------------------------

#[test]
fn acceptance_10_22_linux_triage_normalized_rows_and_no_secret_leak() -> Result<()> {
    const SYNTH_SECRET: &str = "SYNTH_AWS_SECRET_KEY_MUST_NEVER_APPEAR_987654321";

    let dir = ScratchDir::new("linux-triage")?;
    let case_path = make_case(&dir, "linux-triage")?;
    let root = dir.join("binalyze-linux");
    write_rel(
        &root,
        "etc/passwd",
        b"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
    )?;
    write_rel(&root, "etc/group", b"root:x:0:\nwheel:x:10:alice\n")?;
    write_rel(&root, "etc/hostname", b"suse-ui-host\n")?;
    write_rel(
        &root,
        "etc/os-release",
        b"NAME=\"openSUSE Leap\"\nVERSION=\"15.6\"\nID=opensuse-leap\n",
    )?;
    write_rel(
        &root,
        "var/log/auth.log",
        b"2026-04-01T11:22:33Z suse-ui-host sshd[4242]: Accepted publickey for alice from 10.20.30.40 port 51234 ssh2\n",
    )?;
    write_rel(
        &root,
        "var/log/zypp/history",
        b"2026-04-01 09:10:15|install|curl|8.6.0-1.1|x86_64|root@suse-ui-host|oss-update\n",
    )?;
    write_rel(
        &root,
        "home/alice/.bash_history",
        b"#1775040000\nid\nwhoami\n",
    )?;
    write_rel(&root, "var/log/wtmp", &vec![0x07_u8; 384])?;
    write_rel(
        &root,
        "home/alice/.aws/credentials",
        format!(
            "[default]\naws_access_key_id = AKIAFAKEUI0000000001\naws_secret_access_key = {SYNTH_SECRET}\nregion = eu-central-1\n"
        )
        .as_bytes(),
    )?;

    let ev_id = add_ev(&case_path, EvidenceKind::Folder, root)?;

    let server = TestServer::start(None)?;
    let (s, start_resp) = server.post_json(
        "/api/workbench/process/start",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": ev_id,
            "preset": "ir_triage"
        }),
    )?;
    assert_eq!(s, 200, "start linux ir_triage failed: {start_resp}");
    let final_status = poll_job_until_terminal(&server, start_resp["job_token"].as_str().unwrap())?;
    assert!(
        matches!(
            final_status["status"].as_str().unwrap_or_default(),
            "completed" | "completed_with_diagnostics"
        ),
        "unexpected terminal status: {final_status}"
    );

    let (ps, page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "category_main": "",
            "limit": 200
        }),
    )?;
    assert_eq!(ps, 200, "linux artifacts page failed: {page}");
    let rows = page["rows"].as_array().unwrap();
    assert!(
        rows.iter().any(|r| {
            r["linux_actor"].is_string()
                || r["linux_action"].is_string()
                || r["linux_host_or_process"].is_string()
                || r["is_synthetic_record"].as_bool() == Some(true)
        }),
        "expected normalized Linux/AWS rows in {page}"
    );
    assert!(
        !page.to_string().contains(SYNTH_SECRET),
        "AWS secret leaked into artifacts/page JSON!"
    );

    // Export Linux/AWS CSV and verify no secret value leaks
    let csv_dest = dir.join("exports/linux-aws.csv");
    let (es, exp) = server.post_json(
        "/api/workbench/artifacts/export-csv",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "family": "linux_aws",
            "destination": csv_dest.to_string_lossy()
        }),
    )?;
    assert_eq!(es, 200, "linux_aws CSV export failed: {exp}");
    let csv_text = fs::read_to_string(exp["destination"].as_str().unwrap())?;
    let manifest_text = fs::read_to_string(exp["manifest_path"].as_str().unwrap())?;
    assert!(
        !csv_text.contains(SYNTH_SECRET),
        "AWS secret leaked into CSV!"
    );
    assert!(
        !manifest_text.contains(SYNTH_SECRET),
        "AWS secret leaked into manifest!"
    );

    // Deep search and report preview must never expose the AWS secret
    let (_, search_resp) = server.post_json(
        "/api/workbench/search/deep",
        &json!({ "case_path": case_path.to_string_lossy(), "query": SYNTH_SECRET, "include_content": true, "limit": 50 }),
    )?;
    assert!(!search_resp.to_string().contains(SYNTH_SECRET));

    let (_, rep_resp) = server.get_json(&format!(
        "/api/workbench/reports/preview?case_path={}",
        url_enc(&case_path.to_string_lossy())
    ))?;
    assert!(!rep_resp.to_string().contains(SYNTH_SECRET));

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 11: LVM/EXT and LVM/Btrfs Volume Inspection & Browsing
// ---------------------------------------------------------------------------

#[test]
fn acceptance_11_lvm_ext_and_lvm_btrfs_inspection_and_browsing() -> Result<()> {
    let dir = ScratchDir::new("lvm-vmdk")?;
    let case_path = make_case(&dir, "lvm-case")?;

    let ext_dir = dir.join("ext-fixture");
    fs::create_dir_all(&ext_dir)?;
    let ext_vmdk = kdft_case::test_fixtures::build_lvm_ext_vmdk(&ext_dir)?;
    let btrfs_dir = dir.join("btrfs-fixture");
    fs::create_dir_all(&btrfs_dir)?;
    let btrfs_vmdk = kdft_case::test_fixtures::build_lvm_btrfs_vmdk(
        &btrfs_dir,
        "suse-btrfs",
        b"proof.txt",
        b"BTRFS_LVM_UI_PROOF_BYTES",
    )?;

    let ext_ev = add_ev(&case_path, EvidenceKind::Image, ext_vmdk.vmdk_path.clone())?;
    let btrfs_ev = add_ev(
        &case_path,
        EvidenceKind::Image,
        btrfs_vmdk.vmdk_path.clone(),
    )?;

    let server = TestServer::start(None)?;

    for (label, ev_id, expected_fs) in
        [("LVM/EXT", ext_ev, "ext"), ("LVM/Btrfs", btrfs_ev, "btrfs")]
    {
        let (vs, vols_resp) = server.get_json(&format!(
            "/api/workbench/evidence/volumes?case_path={}&evidence_id={ev_id}",
            url_enc(&case_path.to_string_lossy())
        ))?;
        assert_eq!(vs, 200, "{label} volumes inspection failed: {vols_resp}");
        let vols = vols_resp["volumes"].as_array().unwrap();
        let has_pv = vols
            .iter()
            .any(|v| v["role"].as_str() == Some("lvm_physical_volume"));
        let lv = vols
            .iter()
            .find(|v| v["role"].as_str() == Some("lvm_logical_volume"))
            .unwrap_or_else(|| panic!("{label}: missing LVM logical volume in {vols_resp}"));
        assert!(has_pv, "{label}: missing LVM2 PV container in {vols_resp}");
        assert!(
            lv["filesystem"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains(expected_fs),
            "{label}: unexpected LV filesystem: {lv}"
        );
        assert!(
            lv["lvm"].is_object(),
            "{label}: structured lvm metadata missing"
        );
        let lv_index = lv["volume_index"].as_u64().unwrap() as usize;

        // Plan shows deduplicated physical targets & LVM coordinate limitation
        let (ps, plan) = server.post_json(
            "/api/workbench/process/plan",
            &json!({
                "case_path": case_path.to_string_lossy(),
                "evidence_id": ev_id,
                "preset": "ir_triage",
                "selected_volumes": [lv_index]
            }),
        )?;
        assert_eq!(ps, 200, "{label} plan failed: {plan}");
        assert!(!plan["deduplicated_physical_targets"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(plan["limitations"]
            .to_string()
            .to_ascii_lowercase()
            .contains("unavailable"));

        // Live Browse on the LVM logical volume succeeds
        let (bs, browse) = server.post_json(
            "/api/workbench/browse/dir",
            &json!({
                "case_path": case_path.to_string_lossy(),
                "evidence_id": ev_id,
                "volume_index": lv_index,
                "path": "/",
                "limit": 100
            }),
        )?;
        assert_eq!(bs, 200, "{label} live browse failed: {browse}");
        assert!(
            !browse["entries"].as_array().unwrap().is_empty(),
            "{label}: expected root entries in live browse: {browse}"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 12 & 13: Responsive Concurrent Reads & Cooperative Cancellation
// ---------------------------------------------------------------------------

#[test]
fn acceptance_12_13_concurrent_reads_during_processing_and_cancellation() -> Result<()> {
    let dir = ScratchDir::new("async-cancel")?;
    let case_path = make_case(&dir, "async-cancel")?;
    let folder = dir.join("files");
    for i in 0..80 {
        write_rel(
            &folder,
            &format!("sub{}/item_{i:03}.txt", i % 5),
            format!("File content payload {i}").as_bytes(),
        )?;
    }
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;

    let server = TestServer::start(None)?;
    let (s, start_resp) = server.post_json(
        "/api/workbench/process/start",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": ev_id,
            "preset": "filesystem_metadata_only"
        }),
    )?;
    assert_eq!(s, 200);
    let token = start_resp["job_token"].as_str().unwrap().to_string();

    // Concurrent read-only requests succeed immediately while job runs
    let (rs1, _) = server.get_json(&format!(
        "/api/workbench/case/summary?case_path={}",
        url_enc(&case_path.to_string_lossy())
    ))?;
    let (rs2, _) = server.get_json(&format!(
        "/api/workbench/artifacts/tree?case_path={}",
        url_enc(&case_path.to_string_lossy())
    ))?;
    assert_eq!(rs1, 200);
    assert_eq!(rs2, 200);

    // Issue cooperative cancel and verify terminal recoverable state
    let (cs, cancel_resp) = server.post_json(
        "/api/workbench/process/cancel",
        &json!({ "job_token": token }),
    )?;
    assert_eq!(cs, 200, "cancel call failed: {cancel_resp}");
    let terminal = poll_job_until_terminal(&server, &token)?;
    let st = terminal["status"].as_str().unwrap_or_default();
    assert!(
        matches!(st, "cancelled" | "completed" | "completed_with_diagnostics"),
        "expected clean terminal state after cancel: {terminal}"
    );
    assert!(terminal["case_generation"].as_i64().is_some());

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 14, 15, 16, 17: Normalized Columns, Synthetic Guard, Hex/Text/Strings/Properties
// ---------------------------------------------------------------------------

#[test]
fn acceptance_14_15_16_17_artifacts_synthetic_guard_hex_text_strings_properties() -> Result<()> {
    let dir = ScratchDir::new("inspect")?;
    let case_path = make_case(&dir, "inspect-case")?;
    let ev_dir = dir.join("ev");
    write_rel(
        &ev_dir,
        "sample.bin",
        b"KDFT-HEX-PROOF-0123456789\x00\x01\x02HELLO_STRINGS_TEST",
    )?;
    let mut utf16_bytes = vec![0xFF_u8, 0xFE_u8];
    for u in "UTF16_PREVIEW_OK".encode_utf16() {
        utf16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    write_rel(&ev_dir, "wide.txt", &utf16_bytes)?;

    let ev_id = add_ev(&case_path, EvidenceKind::Folder, ev_dir)?;

    let (source_file_id, wide_file_id, evtx_id, reg_id, browser_id, linux_id, aws_id) = {
        let conn = open_existing_case(&case_path)?;
        let case_id = kdft_case::active_case_id(&conn)?;
        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, 'sample.bin', 'sample.bin', 'file', 46, 0, '{\"category_main\":\"Documents\",\"category_sub\":\"Binary\",\"modified_at\":\"2026-04-01T10:00:00Z\"}')",
            params![case_id, ev_id],
        )?;
        let src_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, 'wide.txt', 'wide.txt', 'file', ?3, 0, '{\"category_main\":\"Documents\",\"category_sub\":\"Text\",\"modified_at\":\"2026-04-01T10:00:01Z\"}')",
            params![case_id, ev_id, utf16_bytes.len() as i64],
        )?;
        let w_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, '/Parsed Artifacts/evtx/Security/4624/1', 'Event 4624', 'record', 0, 0, ?3)",
            params![
                case_id,
                ev_id,
                json!({
                    "category_main": "Windows Artifacts",
                    "category_sub": "Event Logs",
                    "event_id": 4624,
                    "evtx_event_id": 4624,
                    "event_record_id": 99,
                    "channel": "Security",
                    "evtx_channel": "Security",
                    "provider": "Microsoft-Windows-Security-Auditing",
                    "computer": "WS-01",
                    "evtx_computer": "WS-01",
                    "user_sid": "S-1-5-21-1001",
                    "level": "Information",
                    "rendered_message": "An account was successfully logged on.",
                    "source_entry_id": src_id,
                    "source_artifact_path": "C/Windows/System32/winevt/Logs/Security.evtx"
                })
                .to_string()
            ],
        )?;
        let e_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, '/Parsed Artifacts/registry/SOFTWARE/Run/Updater', 'Updater', 'record', 0, 0, ?3)",
            params![
                case_id,
                ev_id,
                json!({
                    "category_main": "Windows Artifacts",
                    "category_sub": "Registry",
                    "source_hive_name": "SOFTWARE",
                    "registry_hive": "SOFTWARE",
                    "registry_key_path": "Microsoft\\Windows\\CurrentVersion\\Run",
                    "registry_value_name": "Updater",
                    "registry_value_type": "REG_SZ",
                    "registry_value_data": "C:\\ProgramData\\upd.exe",
                    "source_entry_id": src_id
                })
                .to_string()
            ],
        )?;
        let r_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, '/Parsed Artifacts/browser/chrome/visit/1', 'Visit 1', 'record', 0, 0, ?3)",
            params![
                case_id,
                ev_id,
                json!({
                    "category_main": "Internet & Browser",
                    "category_sub": "History",
                    "browser_family": "Chrome",
                    "browser_profile": "Default",
                    "url": "https://forensics.example.test/case",
                    "title": "Forensic Reference",
                    "referrer": "https://search.example.test/",
                    "source_entry_id": src_id
                })
                .to_string()
            ],
        )?;
        let b_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, '/Parsed Artifacts/linux/auth/1', 'sshd login', 'record', 0, 0, ?3)",
            params![
                case_id,
                ev_id,
                json!({
                    "category_main": "Linux / Cloud",
                    "category_sub": "Authentication",
                    "linux_cloud_derived": true,
                    "artifact_type": "linux_auth_event",
                    "username": "alice",
                    "hostname": "suse-01",
                    "process": "sshd",
                    "action": "Accepted publickey",
                    "source_entry_id": src_id
                })
                .to_string()
            ],
        )?;
        let l_id = conn.last_insert_rowid();

        conn.execute(
            "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
             VALUES (?1, ?2, '/Parsed Artifacts/aws/creds/default', 'AWS default', 'record', 0, 0, ?3)",
            params![
                case_id,
                ev_id,
                json!({
                    "category_main": "Linux / Cloud",
                    "category_sub": "AWS",
                    "linux_cloud_derived": true,
                    "artifact_type": "aws_credentials_profile",
                    "aws_profile": "default",
                    "aws_region": "eu-central-1",
                    "secrets_withheld": true,
                    "source_entry_id": src_id
                })
                .to_string()
            ],
        )?;
        let a_id = conn.last_insert_rowid();

        (src_id, w_id, e_id, r_id, b_id, l_id, a_id)
    };

    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().into_owned();

    // 14. Normalized artifact columns across EVTX, Registry, Browser, Linux, AWS
    let (s, evtx_page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "category_main": "Windows Artifacts", "category_sub": "Event Logs", "limit": 50 }),
    )?;
    assert_eq!(s, 200);
    let erow = &evtx_page["rows"][0];
    assert_eq!(erow["evtx_record_id"], "99");
    assert_eq!(erow["evtx_channel"], "Security");
    assert_eq!(erow["evtx_computer"], "WS-01");

    let (s, reg_page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "category_main": "Windows Artifacts", "category_sub": "Registry", "limit": 50 }),
    )?;
    assert_eq!(s, 200);
    assert_eq!(reg_page["rows"][0]["registry_source_hive"], "SOFTWARE");
    assert_eq!(reg_page["rows"][0]["value_name"], "Updater");

    let (s, br_page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "category_main": "Internet & Browser", "limit": 50 }),
    )?;
    assert_eq!(s, 200);
    assert_eq!(br_page["rows"][0]["browser_title"], "Forensic Reference");
    assert_eq!(
        br_page["rows"][0]["browser_referrer"],
        "https://search.example.test/"
    );

    let (s, lx_page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "category_main": "Linux / Cloud", "limit": 50 }),
    )?;
    assert_eq!(s, 200);
    let lx_rows = lx_page["rows"].as_array().unwrap();
    assert!(lx_rows
        .iter()
        .any(|r| r["id"] == linux_id && r["is_synthetic_record"] == true));
    assert!(lx_rows.iter().any(|r| r["id"] == aws_id
        && r["aws_region"] == "eu-central-1"
        && r["aws_secrets_withheld"] == true));

    // 15. Synthetic parsed records NEVER attempt direct byte reads; return calm disclosure + source_entry_id
    for synth_id in [evtx_id, reg_id, browser_id, linux_id, aws_id] {
        let (bs, resp) = server.post_json(
            "/api/workbench/bytes/read",
            &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "entry_id": synth_id, "offset": 0, "length": 256 }),
        )?;
        assert_eq!(
            bs, 200,
            "synthetic record {synth_id} must not return 400 error: {resp}"
        );
        assert_eq!(resp["byte_stream_available"], false);
        assert!(resp["message"]
            .as_str()
            .is_some_and(|message| message.contains("no independent byte stream")));
        assert_eq!(resp["source_entry_id"], source_file_id);
    }

    // 16. Verified byte-backed row opens exact bounded hex page with honest coordinate disclosure
    let (bs, hex_resp) = server.post_json(
        "/api/workbench/bytes/read",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "entry_id": source_file_id, "logical_path": "sample.bin", "offset": 0, "length": 25 }),
    )?;
    assert_eq!(bs, 200, "byte-backed read failed: {hex_resp}");
    assert_eq!(hex_resp["byte_stream_available"], true);
    assert_eq!(hex_resp["byte_count"], 25);
    let bytes: Vec<u8> = hex_resp["bytes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(&bytes, b"KDFT-HEX-PROOF-0123456789");
    assert!(hex_resp["absolute_media_offset"].is_null());

    // 17. Text preview (UTF-8 & UTF-16LE), Strings (exact logical offsets), Properties
    let (ts, txt_resp) = server.post_json(
        "/api/workbench/bytes/text-preview",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "entry_id": wide_file_id, "logical_path": "wide.txt", "offset": 0, "length": 1024 }),
    )?;
    assert_eq!(ts, 200);
    assert_eq!(txt_resp["encoding"], "UTF-16LE (BOM)");
    assert!(txt_resp["text"]
        .as_str()
        .unwrap()
        .contains("UTF16_PREVIEW_OK"));

    let (ss, str_resp) = server.post_json(
        "/api/workbench/bytes/strings",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "entry_id": source_file_id, "logical_path": "sample.bin", "offset": 0, "length": 1024 }),
    )?;
    assert_eq!(ss, 200);
    let strings = str_resp["strings"].as_array().unwrap();
    assert!(strings.iter().any(|s| s["value"] == "HELLO_STRINGS_TEST"
        && s["offset"] == 28
        && s["encoding"] == "ASCII"));

    let (ds, detail) = server.get_json(&format!(
        "/api/workbench/entry/detail?case_path={}&entry_id={evtx_id}",
        url_enc(&cp)
    ))?;
    assert_eq!(ds, 200);
    assert_eq!(detail["is_synthetic_record"], true);
    assert_eq!(detail["source_entry_id"], source_file_id);

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 18: Search Navigation Preserves Exact Match Offsets
// ---------------------------------------------------------------------------

#[test]
fn acceptance_18_search_navigation_preserves_exact_match_offsets() -> Result<()> {
    let dir = ScratchDir::new("search")?;
    let case_path = make_case(&dir, "search-case")?;
    let folder = dir.join("src");
    // Exact byte offset 18 = "0123456789ABCDEFGH".len()
    write_rel(
        &folder,
        "notes.txt",
        b"0123456789ABCDEFGHNEEDLE_EXACT_OFFSET_END",
    )?;
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;

    // Process with full_forensic so content-head capture indexes bytes
    let server = TestServer::start(None)?;
    let (s, started) = server.post_json(
        "/api/workbench/process/start",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "evidence_id": ev_id,
            "preset": "full_forensic"
        }),
    )?;
    assert_eq!(s, 200);
    let _ = poll_job_until_terminal(&server, started["job_token"].as_str().unwrap())?;

    // Content match preserves exact byte offset 18
    let (ss, resp) = server.post_json(
        "/api/workbench/search/deep",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "query": "NEEDLE_EXACT_OFFSET",
            "match_mode": "contains",
            "include_content": true,
            "limit": 50
        }),
    )?;
    assert_eq!(ss, 200, "deep search failed: {resp}");
    assert!(resp["raw_sectors_disclosure"]
        .as_str()
        .unwrap()
        .contains("Unindexed raw disk sectors and unallocated media are NOT searched"));
    let hits = resp["results"].as_array().unwrap();
    let content_hit = hits
        .iter()
        .find(|h| h["display_name"].as_str() == Some("notes.txt"))
        .expect("expected content match for notes.txt");
    assert_eq!(content_hit["selection_offset"], 18);

    // Filename-only match does NOT fabricate a byte offset
    let (fs_s, name_resp) = server.post_json(
        "/api/workbench/search/deep",
        &json!({
            "case_path": case_path.to_string_lossy(),
            "query": "notes.txt",
            "match_mode": "contains",
            "include_content": false,
            "max_results": 50
        }),
    )?;
    assert_eq!(fs_s, 200);
    let name_hit = name_resp["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["display_name"].as_str() == Some("notes.txt"))
        .expect("expected filename hit");
    assert!(name_hit["selection_offset"].is_null());

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 19: Timeline Precision Filters & Full-Matching CSV Export
// ---------------------------------------------------------------------------

#[test]
fn acceptance_19_timeline_precision_filters_and_full_matching_csv_export() -> Result<()> {
    let dir = ScratchDir::new("timeline")?;
    let case_path = make_case(&dir, "timeline-case")?;
    let folder = dir.join("tl-ev");
    write_rel(&folder, "x.txt", b"x")?;
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;

    {
        let conn = open_existing_case(&case_path)?;
        let case_id = kdft_case::active_case_id(&conn)?;
        let tx = conn.unchecked_transaction()?;
        for i in 0..250_i64 {
            let sec = i % 60;
            let min = i / 60;
            let ts = format!("2026-04-01T12:{min:02}:{sec:02}.123456Z");
            let cat = if i % 2 == 0 {
                "Documents"
            } else {
                "Linux / Cloud"
            };
            let meta = json!({ "category_main": cat, "category_sub": "Text", "modified_at": ts })
                .to_string();
            tx.execute(
                "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, 'file', 1, 0, ?5)",
                params![case_id, ev_id, format!("/f{i}.txt"), format!("f{i}.txt"), meta],
            )?;
        }
        tx.commit()?;
    }

    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().into_owned();

    // Facets populated from actual values
    let (fs_s, facets) = server.get_json(&format!(
        "/api/workbench/timeline/facets?case_path={}",
        url_enc(&cp)
    ))?;
    assert_eq!(fs_s, 200);
    let cats: Vec<&str> = facets["categories"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(cats.contains(&"Documents"));
    assert!(cats.contains(&"Linux / Cloud"));

    // Inclusive microsecond boundary check with YYYY-MM-DD HH:MM:SS.ffffff format
    let (qs, page) = server.post_json(
        "/api/workbench/timeline/query",
        &json!({
            "case_path": cp,
            "from_utc": "2026-04-01 12:00:00.123456",
            "to_utc": "2026-04-01T12:00:09.123456Z",
            "page": 0,
            "page_size": 50
        }),
    )?;
    assert_eq!(qs, 200, "timeline query failed: {page}");
    assert_eq!(page["total_matching"], 10);

    // Invalid timestamp returns clear 400 error
    let (bad_s, bad_resp) = server.post_json(
        "/api/workbench/timeline/query",
        &json!({ "case_path": cp, "from_utc": "not-a-timestamp", "page": 0, "page_size": 50 }),
    )?;
    assert_eq!(
        bad_s, 400,
        "invalid timestamp should return 400: {bad_resp}"
    );

    // Export ALL 250 matching events (exceeding page size 50)
    let csv_dest = dir.join("exports/timeline-all.csv");
    let (es, exp) = server.post_json(
        "/api/workbench/timeline/export-csv",
        &json!({
            "case_path": cp,
            "destination": csv_dest.to_string_lossy()
        }),
    )?;
    assert_eq!(es, 200, "timeline export failed: {exp}");
    assert_eq!(exp["rows_exported"], 250);
    let csv_body = fs::read_to_string(&csv_dest)?;
    let lines: Vec<_> = csv_body.lines().collect();
    assert_eq!(lines.len(), 251, "header + 250 timeline rows expected");

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 20: Frontend Layout, Themes, Lower Pane, Per-View Isolation
// ---------------------------------------------------------------------------

#[test]
fn acceptance_20_frontend_layout_themes_and_isolated_lower_pane() -> Result<()> {
    let cfg = ServerConfig::new(None)?;
    let html = index_html(&cfg);

    // All 9 sections
    for section in [
        "data-section=\"case\"",
        "data-section=\"evidence\"",
        "data-section=\"browse\"",
        "data-section=\"process\"",
        "data-section=\"artifacts\"",
        "data-section=\"search\"",
        "data-section=\"timeline\"",
        "data-section=\"bookmarks\"",
        "data-section=\"reports\"",
    ] {
        assert!(
            html.contains(section),
            "missing workbench section {section}"
        );
    }

    // Dark/Light theme support
    assert!(html.contains("[data-theme=\"light\"]"));
    assert!(html.contains("btnThemeToggle"));

    // Shared resizable/collapsible 4-tab lower forensic pane with isolated per-view state
    assert!(html.contains("data-ltab=\"hex\""));
    assert!(html.contains("data-ltab=\"text\""));
    assert!(html.contains("data-ltab=\"strings\""));
    assert!(html.contains("data-ltab=\"properties\""));
    assert!(html.contains("lowerResizer"));
    assert!(html.contains("btnLowerToggle"));
    assert!(html.contains("btnCopyHex"));
    assert!(html.contains("btnCopyAscii"));
    assert!(html.contains("btnCopyCoords"));
    assert!(html.contains("btnClearSel"));
    assert!(html.contains("id=\"btnBrowseOpenCase\""));
    assert!(html.contains("id=\"btnBrowseNewCase\""));
    assert!(html.contains("id=\"btnBrowseEvidence\""));
    assert!(html.contains("mode: \"save_file\""));
    assert!(html.contains("filter: \"case\""));
    assert!(html.contains("[hidden] { display: none !important; }"));
    assert!(html.contains("selectEvidenceVolumes(selected)"));
    assert!(html.contains("volumeCache: new Map()"));
    assert!(html.contains("browse: makeViewInspectorState()"));
    assert!(html.contains("artifacts: makeViewInspectorState()"));
    assert!(html.contains("search: makeViewInspectorState()"));
    assert!(html.contains("timeline: makeViewInspectorState()"));

    // Linux/AWS profile detection must win over the Windows execution
    // "scheduled task" heuristic, otherwise Linux Scheduled Tasks rows are
    // rendered and exported with execution columns.
    let linux_profile_pos = html
        .find("label.includes(\"linux\")")
        .expect("linux_aws artifact profile detection missing");
    let scheduled_task_pos = html
        .find("label.includes(\"scheduled task\")")
        .expect("execution scheduled-task detection missing");
    assert!(
        linux_profile_pos < scheduled_task_pos,
        "linux_aws detection must precede execution detection in detectArtifactTableProfile"
    );

    // Processor parity wiring: the reserved, unimplemented catalog groups
    // are rendered disabled (never silently omitted or offered as runnable),
    // the default preset matches the canonical Full Forensic default shared
    // with Desktop/CLI, and the filesystem-only JS preset mirrors the
    // canonical selection (deleted recovery on).
    assert!(html.contains("sqlite_databases"));
    assert!(html.contains("pictures_media"));
    assert!(html.contains("Not implemented in this build"));
    assert!(html.contains("<option value=\"full_forensic\" selected>"));
    assert!(html.contains("deleted_recovery_metadata: true }")); // filesystem_metadata_only groups

    // No external CDN dependencies
    assert!(!html.contains("https://cdn"));
    assert!(!html.contains("http://cdn"));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link rel=\"stylesheet\""));

    Ok(())
}

// ---------------------------------------------------------------------------
// Acceptance 21: Keyset Pagination > 1,000 Records Without Duplicates/Omissions
// ---------------------------------------------------------------------------

#[test]
fn acceptance_21_keyset_pagination_over_1000_records_exact() -> Result<()> {
    let dir = ScratchDir::new("page1250")?;
    let case_path = make_case(&dir, "page1250")?;
    let folder = dir.join("ev");
    write_rel(&folder, "seed.txt", b"seed")?;
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;

    const TOTAL: usize = 1_250;
    {
        let conn = open_existing_case(&case_path)?;
        let case_id = kdft_case::active_case_id(&conn)?;
        let tx = conn.unchecked_transaction()?;
        for i in 0..TOTAL {
            tx.execute(
                "INSERT INTO filesystem_entries (case_id, evidence_id, logical_path, name, entry_kind, size_bytes, is_deleted, metadata_json)
                 VALUES (?1, ?2, ?3, ?4, 'file', 10, 0, '{\"category_main\":\"Documents\",\"category_sub\":\"Bulk\",\"modified_at\":\"2026-04-01T12:00:00Z\"}')",
                params![case_id, ev_id, format!("/bulk/doc_{i:04}.txt"), format!("doc_{i:04}.txt")],
            )?;
        }
        tx.commit()?;
    }

    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().into_owned();
    let mut seen_ids = HashSet::new();
    let mut total_returned = 0usize;
    let mut cursor: Option<Value> = None;
    let mut pages = 0usize;

    loop {
        pages += 1;
        assert!(pages <= 25, "pagination loop exceeded safety cap");
        let mut req = json!({
            "case_path": cp,
            "category_main": "Documents",
            "limit": 100
        });
        if let Some(c) = cursor.take() {
            req["cursor"] = c;
        }
        let (s, resp) = server.post_json("/api/workbench/artifacts/page", &req)?;
        assert_eq!(s, 200, "page {pages} failed: {resp}");
        let rows = resp["rows"].as_array().unwrap();
        for row in rows {
            let id = row["id"].as_i64().unwrap();
            assert!(
                seen_ids.insert(id),
                "duplicate entry id {id} on page {pages}"
            );
            total_returned += 1;
        }
        if !resp["has_more"].as_bool().unwrap_or(false) {
            break;
        }
        cursor = resp.get("next_cursor").cloned().filter(|v| !v.is_null());
        assert!(cursor.is_some(), "has_more=true without next_cursor");
    }

    assert_eq!(total_returned, TOTAL);
    assert_eq!(seen_ids.len(), TOTAL);
    assert!(
        pages >= 13,
        "expected at least 13 pages of 100 for 1,250 rows"
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Final Acceptance Regressions: UI Contracts & Full Linux LVM/Btrfs VMDK Pass
// ---------------------------------------------------------------------------

#[test]
fn ui_contract_regression_browse_search_properties_reports_and_hex_drag() -> Result<()> {
    let cfg = ServerConfig::new(None)?;
    let html = index_html(&cfg);

    // 1. Valid EvidenceKind options only (no invalid `browser_history`)
    assert!(!html.contains("value=\"browser_history\""));
    assert!(html.contains("value=\"collected_triage\""));
    assert!(html.contains("value=\"auto\""));

    // 2. Browse uses BrowseDirectoryPage/BrowseEntry canonical fields + auto-selects browsable vol
    assert!(html.contains("page.total_entries"));
    assert!(html.contains("page.next_offset != null"));
    assert!(html.contains("item.is_dir ?? item.is_directory"));
    assert!(html.contains("item.canonical_entry_id"));
    assert!(html.contains("data.volumes.find((v) => v.browsable)"));
    assert!(html.contains("id=\"browseDisclosure\""));

    // 3. Deep Search uses DeepSearchResult canonical fields
    assert!(html.contains("r.selection_offset ?? r.match_byte_offset"));
    assert!(html.contains("r.match_kind"));
    assert!(html.contains("r.data_preview"));

    // 4. Properties uses ArtifactTimestamp.raw_value & ArtifactCoordinate disclosures
    assert!(html.contains("ts.raw_value"));
    assert!(html.contains("c.warning || c.basis"));

    // 5. Reports uses ReportPreview.is_complete & partial_limitations
    assert!(html.contains("rep.is_complete === false"));
    assert!(html.contains("rep.partial_limitations"));

    // 6. Export download bars & Hex in-place drag selection
    assert!(html.contains("id=\"artExportBox\""));
    assert!(html.contains("id=\"tlExportBox\""));
    assert!(html.contains("updateSelectionInPlace"));
    assert!(html.contains("st.status !== \"running\" && st.status !== \"starting\""));

    // 7. Browse API accepts both `dir_path` and `path` alias + paginates with `is_dir`/`next_offset`
    let dir = ScratchDir::new("browse-alias")?;
    let case_path = make_case(&dir, "browse-alias")?;
    let folder = dir.join("tree");
    for i in 0..8 {
        write_rel(&folder, &format!("sub/file_{i}.txt"), b"hello")?;
    }
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;
    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().into_owned();

    let (s1, p1) = server.post_json(
        "/api/workbench/browse/dir",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "dir_path": "/", "offset": 0, "limit": 10 }),
    )?;
    assert_eq!(s1, 200, "dir_path browse failed: {p1}");
    assert_eq!(p1["entries"][0]["name"], "sub");
    assert_eq!(p1["entries"][0]["is_dir"], true);

    let (s2, p2) = server.post_json(
        "/api/workbench/browse/dir",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": 0, "path": "sub", "offset": 0, "limit": 3 }),
    )?;
    assert_eq!(s2, 200, "path alias browse failed: {p2}");
    assert_eq!(p2["total_entries"], 8);
    assert_eq!(p2["entries"].as_array().unwrap().len(), 3);
    assert_eq!(p2["next_offset"], 3);

    Ok(())
}

#[test]
fn acceptance_lvm_btrfs_vmdk_full_workbench_pass() -> Result<()> {
    let dir = ScratchDir::new("lvm-btrfs-full")?;
    let case_path = make_case(&dir, "lvm-btrfs-full")?;
    let vmdk_dir = dir.join("vmdk");
    fs::create_dir_all(&vmdk_dir)?;
    let payload = b"KDFT-BTRFS-LVM-ACCEPTANCE-BYTES-2026\nSECOND_LINE_PROOF\n";
    let fixture = kdft_case::test_fixtures::build_lvm_btrfs_vmdk(
        &vmdk_dir,
        "suse-accept",
        b"acceptance.txt",
        payload,
    )?;
    let vmdk_sha_before = sha256_hex(&fs::read(&fixture.vmdk_path)?);

    let ev_id = add_ev(&case_path, EvidenceKind::Image, fixture.vmdk_path.clone())?;
    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().into_owned();

    // 1. Volume topology: PV container + Btrfs LV + deduplicated physical target
    let (vs, vols) = server.get_json(&format!(
        "/api/workbench/evidence/volumes?case_path={}&evidence_id={ev_id}",
        url_enc(&cp)
    ))?;
    assert_eq!(vs, 200, "volumes failed: {vols}");
    let lv = vols["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["role"] == "lvm_logical_volume")
        .expect("expected Btrfs LVM logical volume");
    assert!(lv["filesystem"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("btrfs"));
    let lv_idx = lv["volume_index"].as_u64().unwrap() as usize;

    // 2. Live Browse Btrfs LV root & read real file bytes / Text / Strings with honest offsets
    let (bs, root_page) = server.post_json(
        "/api/workbench/browse/dir",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": lv_idx, "dir_path": "/", "offset": 0, "limit": 50 }),
    )?;
    assert_eq!(bs, 200, "live browse Btrfs LV failed: {root_page}");
    let target_file = root_page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"].as_str() == Some("acceptance.txt"))
        .expect("expected acceptance.txt in Btrfs LV root");
    let logical_path = target_file["logical_path"].as_str().unwrap().to_string();

    let (hs, hex_resp) = server.post_json(
        "/api/workbench/bytes/read",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": lv_idx, "logical_path": logical_path, "offset": 0, "length": 128 }),
    )?;
    assert_eq!(hs, 200, "Btrfs LV live hex read failed: {hex_resp}");
    assert_eq!(hex_resp["byte_stream_available"], true);
    let read_bytes: Vec<u8> = hex_resp["bytes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(read_bytes.as_slice(), payload);
    assert!(
        hex_resp["absolute_media_offset"].is_null(),
        "LVM/Btrfs must NEVER fabricate an absolute decoded-media offset: {hex_resp}"
    );
    assert!(hex_resp["coordinate_disclosure"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains("unavailable"));

    let (ts, txt_resp) = server.post_json(
        "/api/workbench/bytes/text-preview",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": lv_idx, "logical_path": logical_path, "offset": 0, "length": 256 }),
    )?;
    assert_eq!(ts, 200);
    assert!(txt_resp["text"]
        .as_str()
        .unwrap_or_default()
        .contains("KDFT-BTRFS-LVM-ACCEPTANCE-BYTES-2026"));

    let (ss, str_resp) = server.post_json(
        "/api/workbench/bytes/strings",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": lv_idx, "logical_path": logical_path, "offset": 0, "length": 256 }),
    )?;
    assert_eq!(ss, 200);
    assert!(str_resp["strings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["value"] == "KDFT-BTRFS-LVM-ACCEPTANCE-BYTES-2026" && s["offset"] == 0));

    // 3. Process LVM/Btrfs VMDK (full_forensic) -> Artifacts, Properties, Search, Timeline, Bookmarks, Reports
    let (ps, started) = server.post_json(
        "/api/workbench/process/start",
        &json!({ "case_path": cp, "evidence_id": ev_id, "preset": "full_forensic", "selected_volumes": [lv_idx] }),
    )?;
    assert_eq!(ps, 200, "process LVM/Btrfs failed: {started}");
    let term = poll_job_until_terminal(&server, started["job_token"].as_str().unwrap())?;
    assert!(
        matches!(
            term["status"].as_str().unwrap_or_default(),
            "completed" | "completed_with_diagnostics"
        ),
        "unexpected Btrfs LV terminal status: {term}"
    );

    let (as_s, page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "category_main": "", "limit": 50 }),
    )?;
    assert_eq!(as_s, 200);
    let indexed = page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["display_name"].as_str() == Some("acceptance.txt"))
        .unwrap_or_else(|| panic!("expected indexed acceptance.txt; term={term}; page={page}"));
    let entry_id = indexed["id"].as_i64().unwrap();

    // Indexed Properties + Indexed Hex read (truthful offsets, never fabricated)
    let (ds, detail) = server.get_json(&format!(
        "/api/workbench/entry/detail?case_path={}&entry_id={entry_id}",
        url_enc(&cp)
    ))?;
    assert_eq!(ds, 200);
    assert_eq!(detail["is_synthetic_record"], false);

    let (ihs, idx_hex) = server.post_json(
        "/api/workbench/bytes/read",
        &json!({ "case_path": cp, "evidence_id": ev_id, "volume_index": lv_idx, "entry_id": entry_id, "offset": 0, "length": 128 }),
    )?;
    assert_eq!(ihs, 200, "indexed Btrfs LV hex read failed: {idx_hex}");
    assert!(idx_hex["absolute_media_offset"].is_null());

    // Deep Search, Bookmark, Report Export + Download
    let (sr_s, sr) = server.post_json(
        "/api/workbench/search/deep",
        &json!({ "case_path": cp, "query": "acceptance.txt", "include_content": false, "max_results": 20 }),
    )?;
    assert_eq!(sr_s, 200);
    assert!(!sr["results"].as_array().unwrap().is_empty());

    let (bm_s, _) = server.post_json(
        "/api/bookmark/quick",
        &json!({ "case_path": cp, "folder_name": "Btrfs LVM", "title": "Acceptance Proof", "bookmark_type": "notable_file", "entry_id": entry_id }),
    )?;
    assert_eq!(bm_s, 200);

    let rep_dest = dir.join("exports/btrfs-lvm-report.html");
    let (re_s, rep_exp) = server.post_json(
        "/api/workbench/reports/export",
        &json!({ "case_path": cp, "destination": rep_dest.to_string_lossy() }),
    )?;
    assert_eq!(re_s, 200, "report export failed: {rep_exp}");
    assert!(PathBuf::from(rep_exp["destination"].as_str().unwrap()).is_file());

    // Confirm VMDK evidence was never mutated
    let vmdk_sha_after = sha256_hex(&fs::read(&fixture.vmdk_path)?);
    assert_eq!(
        vmdk_sha_before, vmdk_sha_after,
        "VMDK evidence was mutated!"
    );

    Ok(())
}

#[test]
fn acceptance_rc_linux_maturity_and_windows_execution_columns_and_exports() -> Result<()> {
    let dir = ScratchDir::new("rc-parity")?;
    let case_path = make_case(&dir, "rc-parity-case")?;
    let linux_dir = dir.join("linux-triage");
    write_rel(
        &linux_dir,
        "etc/systemd/system/collector.service",
        b"[Unit]\nDescription=IR Collector\n[Service]\nUser=collector\nEnvironment=\"COLLECTOR_TOKEN=NEVER_LEAK_UI_SVC_SECRET\"\nExecStart=/usr/sbin/collector --daemon\n[Install]\nWantedBy=multi-user.target\n",
    )?;
    write_rel(
        &linux_dir,
        "etc/crontab",
        b"0 4 * * * root /usr/local/bin/rotate-logs.sh\n",
    )?;
    write_rel(
        &linux_dir,
        "home/alice/.ssh/authorized_keys",
        b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUiParityKey alice@host\n",
    )?;
    write_rel(
        &linux_dir,
        "home/alice/.ssh/id_ed25519",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nNEVER_INDEX_SSH_PRIVATE_KEY\n-----END OPENSSH PRIVATE KEY-----\n",
    )?;
    write_rel(
        &linux_dir,
        "var/lib/docker/containers/998877665544/config.v2.json",
        br#"{"ID":"99887766554433221100","Created":"2026-04-01T15:00:00Z","Name":"/nginx-proxy","Path":"nginx","Args":["-g","daemon off;"],"State":{"Running":true,"Pid":888},"Config":{"Image":"nginx:stable","Env":["PROXY_SECRET=NEVER_LEAK_UI_DOCKER_SECRET"]}}"#,
    )?;
    write_rel(
        &linux_dir,
        "home/alice/.aws/credentials",
        b"[default]\naws_access_key_id=NEVER_LEAK_UI_AWS_KEY\naws_secret_access_key=NEVER_LEAK_UI_AWS_SEC\nregion=us-east-1\n",
    )?;

    let ev_id = add_ev(&case_path, EvidenceKind::Folder, linux_dir)?;
    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().to_string();

    let (ps1, proc_res) = server.post_json(
        "/api/workbench/process/start",
        &json!({ "case_path": cp, "evidence_id": ev_id, "preset": "ir_triage" }),
    )?;
    assert_eq!(ps1, 200);
    let term = poll_job_until_terminal(&server, proc_res["job_token"].as_str().unwrap())?;
    assert!(matches!(
        term["status"].as_str(),
        Some("completed" | "completed_with_diagnostics")
    ));

    // Verify Linux services, scheduled tasks, persistence, and containers appear normalized
    let (lp_s, linux_page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "evidence_id": ev_id, "category_main": "Linux Artifacts", "limit": 50 }),
    )?;
    assert_eq!(lp_s, 200);
    let rows = linux_page["rows"].as_array().unwrap();
    let kinds: Vec<&str> = rows
        .iter()
        .filter_map(|r| r["artifact_kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"linux_service_unit"),
        "missing service: {kinds:?}"
    );
    assert!(
        kinds.contains(&"linux_scheduled_task"),
        "missing cron: {kinds:?}"
    );
    assert!(
        kinds.contains(&"linux_persistence_entry"),
        "missing persistence: {kinds:?}"
    );
    assert!(
        kinds.contains(&"linux_container_record"),
        "missing container: {kinds:?}"
    );

    // Verify AWS enrichment from normalized_fields + secrets_withheld pill flag
    let (ap_s, aws_page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({ "case_path": cp, "evidence_id": ev_id, "category_main": "AWS Cloud Artifacts", "limit": 20 }),
    )?;
    assert_eq!(ap_s, 200);
    let aws_rows = aws_page["rows"].as_array().unwrap();
    assert_eq!(aws_rows.len(), 1);
    assert_eq!(aws_rows[0]["aws_region"], "us-east-1");
    assert_eq!(aws_rows[0]["aws_secrets_withheld"], true);

    // Export normalized Linux/AWS CSV and confirm zero secret leakage
    let csv_dest = dir.join("exports/linux-aws-rc.csv");
    let (ce_s, csv_exp) = server.post_json(
        "/api/workbench/artifacts/export-csv",
        &json!({
            "case_path": cp,
            "evidence_id": ev_id,
            "family": "linux_aws",
            "category_main": "Linux Artifacts",
            "destination": csv_dest.to_string_lossy()
        }),
    )?;
    assert_eq!(ce_s, 200, "linux_aws export failed: {csv_exp}");
    let csv_text = fs::read_to_string(&csv_dest)?;
    for secret in [
        "NEVER_LEAK_UI_SVC_SECRET",
        "NEVER_LEAK_UI_DOCKER_SECRET",
        "NEVER_LEAK_UI_AWS_KEY",
        "NEVER_LEAK_UI_AWS_SEC",
        "NEVER_INDEX_SSH_PRIVATE_KEY",
    ] {
        assert!(!csv_text.contains(secret), "secret leaked in CSV: {secret}");
        assert!(
            !serde_json::to_string(&linux_page)?.contains(secret),
            "secret leaked in Linux page JSON: {secret}"
        );
        assert!(
            !serde_json::to_string(&aws_page)?.contains(secret),
            "secret leaked in AWS page JSON: {secret}"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Processor parity: workbench plan resolution must use the shared contract
// ---------------------------------------------------------------------------

#[test]
fn workbench_plan_defaults_and_preset_resolution_match_shared_contract() -> Result<()> {
    let dir = ScratchDir::new("processor-parity-plan")?;
    let case_path = make_case(&dir, "processor-parity-case")?;
    let folder = dir.join("ev");
    write_rel(&folder, "etc/hostname", b"parity-host\n")?;
    let ev_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;
    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().to_string();

    // No preset named: the canonical default is Full Forensic Analysis,
    // identical to Desktop and CLI defaults.
    let (s, plan) = server.post_json(
        "/api/workbench/process/plan",
        &json!({ "case_path": cp, "evidence_id": ev_id }),
    )?;
    assert_eq!(s, 200, "default plan failed: {plan}");
    assert_eq!(plan["preset"], "full_forensic", "{plan}");
    // Unimplemented processors are disclosed, never silently selected.
    let limitations = plan["limitations"].as_array().unwrap();
    assert!(
        limitations
            .iter()
            .any(|l| l.as_str().unwrap_or("").contains("SQLite Databases")),
        "plan must disclose unimplemented SQLite processor: {plan}"
    );
    assert_eq!(plan["processors"]["sqlite_databases"], false);
    assert_eq!(plan["processors"]["pictures_media"], false);

    // The canonical filesystem-only selection includes deleted recovery.
    let (s, plan) = server.post_json(
        "/api/workbench/process/plan",
        &json!({
            "case_path": cp, "evidence_id": ev_id,
            "preset": "filesystem_metadata_only"
        }),
    )?;
    assert_eq!(s, 200, "filesystem-only plan failed: {plan}");
    assert_eq!(plan["preset"], "filesystem_metadata_only");
    assert_eq!(plan["processors"]["deleted_recovery_metadata"], true);
    assert_eq!(plan["processors"]["filesystem_metadata"], true);

    // An explicit selection that differs from the named preset is truthfully
    // relabelled Custom (preserving the examiner's toggles), instead of
    // claiming the named preset while running something else.
    let explicit = json!({
        "filesystem_metadata": true, "deleted_recovery_metadata": false,
        "windows_registry": false, "registry_full_tree": false,
        "windows_event_logs": false, "browser_activity": false, "email": false,
        "lnk_jump_lists": false, "prefetch": false, "scheduled_tasks": false,
        "srum_network": false, "accounts_identity": false,
        "linux_system_artifacts": false, "aws_cloud_artifacts": false,
        "archives_containers": false, "office_documents": false,
        "sqlite_databases": false, "pictures_media": false,
        "hashing_content_capture": false
    });
    let (s, plan) = server.post_json(
        "/api/workbench/process/plan",
        &json!({
            "case_path": cp, "evidence_id": ev_id,
            "preset": "filesystem_metadata_only",
            "processors": explicit
        }),
    )?;
    assert_eq!(s, 200, "explicit plan failed: {plan}");
    assert_eq!(plan["preset"], "custom", "{plan}");
    assert_eq!(plan["processors"]["deleted_recovery_metadata"], false);

    Ok(())
}

#[test]
fn linux_aws_csv_export_respects_visible_table_filters() -> Result<()> {
    let dir = ScratchDir::new("linux-filtered-export")?;
    let case_path = make_case(&dir, "linux-filtered-export-case")?;
    let folder_a = dir.join("a");
    let folder_b = dir.join("b");
    write_rel(&folder_a, "seed.txt", b"a")?;
    write_rel(&folder_b, "seed.txt", b"b")?;
    let ev_a = add_ev(&case_path, EvidenceKind::Folder, folder_a)?;
    let ev_b = add_ev(&case_path, EvidenceKind::Folder, folder_b)?;

    // Seed derived Linux/AWS rows directly (normalized-fields contract):
    // 130 service rows on evidence A across three UTC days, one filtered-out
    // audit row carrying a plaintext marker, one AWS row, one row on B.
    {
        let conn = kdft_case::open_existing_case(&case_path)?;
        let insert = |evidence_id: i64, path: String, name: String, meta: Value| {
            conn.execute(
                "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,metadata_json)
                 VALUES(1,?1,?2,?3,'record',?4)",
                params![evidence_id, path, name, meta.to_string()],
            )
            .unwrap();
        };
        for i in 0..130 {
            let day = 1 + (i % 3);
            insert(
                ev_a,
                format!("/Parsed Artifacts/Linux/{ev_a}/{:08}.record", i + 1),
                format!("synth-row-{i:03}"),
                json!({
                    "artifact_kind": "linux_service_unit",
                    "linux_cloud_derived": true,
                    "linux_cloud_family": "linux",
                    "source_entry_id": 99,
                    "source_path_exact": "/etc/systemd/system/agent.service",
                    "category_main": "Linux Artifacts",
                    "category_sub": "Services",
                    "artifact_time_utc": format!("2026-04-0{day}T12:00:00Z"),
                    "normalized_fields": {"message": format!("service row {i}")}
                }),
            );
        }
        insert(
            ev_a,
            format!("/Parsed Artifacts/Linux/{ev_a}/audit.record"),
            "audit-marker-row".to_string(),
            json!({
                "artifact_kind": "linux_audit_event",
                "linux_cloud_derived": true,
                "linux_cloud_family": "linux",
                "source_entry_id": 99,
                "source_path_exact": "/var/log/audit/audit.log",
                "category_main": "Linux Artifacts",
                "category_sub": "Audit Logs",
                "artifact_time_utc": "2026-04-02T00:00:00Z",
                "normalized_fields": {"message": "FILTERED_OUT_MARKER_SECRET"}
            }),
        );
        insert(
            ev_a,
            format!("/Parsed Artifacts/AWS/{ev_a}/profile.record"),
            "aws-profile-row".to_string(),
            json!({
                "artifact_kind": "aws_profile",
                "linux_cloud_derived": true,
                "linux_cloud_family": "aws",
                "source_entry_id": 99,
                "source_path_exact": "/home/alice/.aws/credentials",
                "category_main": "AWS Cloud Artifacts",
                "category_sub": "AWS Profiles",
                "artifact_time_utc": null,
                "normalized_fields": {
                    "profile": "default",
                    "aws_secret_access_key": {"value_withheld": true, "value_present": true}
                }
            }),
        );
        insert(
            ev_b,
            format!("/Parsed Artifacts/Linux/{ev_b}/00000001.record"),
            "synth-row-ev-b".to_string(),
            json!({
                "artifact_kind": "linux_service_unit",
                "linux_cloud_derived": true,
                "linux_cloud_family": "linux",
                "source_entry_id": 99,
                "source_path_exact": "/etc/systemd/system/other.service",
                "category_main": "Linux Artifacts",
                "category_sub": "Services",
                "artifact_time_utc": "2026-04-02T12:00:00Z",
                "normalized_fields": {"message": "other evidence row"}
            }),
        );
        drop(conn);
    }

    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy().to_string();
    let export = |label: &str, body: Value| -> Result<(u16, Value, PathBuf)> {
        let rel = format!("exports/{label}.csv");
        let dest = dir.join(&rel);
        let mut body = body;
        body["case_path"] = json!(cp);
        body["destination"] = json!(dest.to_string_lossy());
        body["family"] = json!("linux_aws");
        let (status, resp) = server.post_json("/api/workbench/artifacts/export-csv", &body)?;
        Ok((status, resp, dest))
    };

    // Name + category/subcategory + evidence filters, >1 visible page (130 > 100):
    // the export must contain every matching row, not only a loaded page.
    let (s, resp, dest) = export(
        "by-name-category",
        json!({
            "evidence_id": ev_a,
            "category_main": "Linux Artifacts",
            "category_sub": "Services",
            "name_filter": "synth-row"
        }),
    )?;
    assert_eq!(s, 200, "filtered export failed: {resp}");
    assert_eq!(resp["rows_exported"], 130, "{resp}");
    let csv = fs::read_to_string(&dest)?;
    assert_eq!(csv.lines().count(), 131, "header + 130 rows");
    assert!(csv.contains("synth-row-129"));
    assert!(!csv.contains("FILTERED_OUT_MARKER_SECRET"));
    assert!(!csv.contains("audit-marker-row"));
    assert!(!csv.contains("aws-profile-row"));
    assert!(!csv.contains("synth-row-ev-b"));

    // Evidence scope: the other evidence exports only its own row.
    let (s, resp, dest) = export(
        "by-evidence",
        json!({ "evidence_id": ev_b, "category_main": "Linux Artifacts" }),
    )?;
    assert_eq!(s, 200, "evidence export failed: {resp}");
    assert_eq!(resp["rows_exported"], 1);
    let csv = fs::read_to_string(&dest)?;
    assert!(csv.contains("synth-row-ev-b"));

    // UTC range: day-2 rows are i % 3 == 1 → 43 of evidence A's service rows.
    let (s, resp, dest) = export(
        "by-date",
        json!({
            "evidence_id": ev_a,
            "category_main": "Linux Artifacts",
            "date_from_utc": "2026-04-02T00:00:00Z",
            "date_to_utc": "2026-04-02T23:59:59Z"
        }),
    )?;
    assert_eq!(s, 200, "date export failed: {resp}");
    assert_eq!(
        resp["rows_exported"], 44,
        "43 service rows + 1 audit row on day 2"
    );
    let csv = fs::read_to_string(&dest)?;
    assert!(csv.contains("synth-row-001"));
    assert!(!csv.contains("synth-row-000"));

    // AWS category exports only the AWS row, with withheld-secret summary.
    let (s, resp, dest) = export(
        "aws-only",
        json!({ "evidence_id": ev_a, "category_main": "AWS Cloud Artifacts" }),
    )?;
    assert_eq!(s, 200, "aws export failed: {resp}");
    assert_eq!(resp["rows_exported"], 1);
    let csv = fs::read_to_string(&dest)?;
    assert!(csv.contains("aws-profile-row"));
    assert!(csv.contains("aws_secret_access_key:withheld"));

    // Zero-match export: valid header-only CSV.
    let (s, resp, dest) = export(
        "zero-match",
        json!({ "evidence_id": ev_a, "name_filter": "no-such-row-xyz" }),
    )?;
    assert_eq!(s, 200, "zero-match export failed: {resp}");
    assert_eq!(resp["rows_exported"], 0);
    let csv = fs::read_to_string(&dest)?;
    assert_eq!(csv.lines().count(), 1);

    // Invalid / oversized filters are rejected clearly (400), no file committed.
    let (s, resp, _) = export(
        "bad-date",
        json!({ "evidence_id": ev_a, "date_from_utc": "not-a-date" }),
    )?;
    assert_eq!(s, 400, "invalid date must be rejected: {resp}");
    let (s, resp, _) = export(
        "oversized-name",
        json!({ "evidence_id": ev_a, "name_filter": "x".repeat(600) }),
    )?;
    assert_eq!(s, 400, "oversized name filter must be rejected: {resp}");

    Ok(())
}

#[test]
fn native_evtx_and_registry_exports_honor_visible_filters_and_subseconds() -> Result<()> {
    let dir = ScratchDir::new("native-filtered-export")?;
    let case_path = make_case(&dir, "native-filtered-export-case")?;
    let source = dir.join("source");
    write_rel(&source, "seed.txt", b"fixture")?;
    let evidence_id = add_ev(&case_path, EvidenceKind::Folder, source)?;
    {
        let conn = kdft_case::open_existing_case(&case_path)?;
        let insert = |path: &str, name: &str, meta: Value| -> Result<()> {
            conn.execute(
                "INSERT INTO filesystem_entries(
                     case_id, evidence_id, logical_path, name, entry_kind, metadata_json
                 ) VALUES(1, ?1, ?2, ?3, 'record', ?4)",
                params![evidence_id, path, name, meta.to_string()],
            )?;
            Ok(())
        };
        insert(
            "/Windows Artifacts/evtx/keep.record",
            "keep-evtx-marker",
            json!({
                "artifact_kind":"evtx_event_record",
                "category_main":"Operating System",
                "category_sub":"Windows EVTX records",
                "evtx_logged_utc":"2026-01-01T00:00:00.600000Z",
                "evtx_event_id":4624,
                "evtx_source_log":"Security.evtx"
            }),
        )?;
        insert(
            "/Windows Artifacts/evtx/drop.record",
            "drop-evtx-marker",
            json!({
                "artifact_kind":"evtx_event_record",
                "category_main":"Operating System",
                "category_sub":"Windows EVTX records",
                "evtx_logged_utc":"2026-01-01T00:00:00.900000Z",
                "evtx_event_id":4634,
                "evtx_source_log":"Security.evtx"
            }),
        )?;
        insert(
            "/Windows Artifacts/registry/keep.record",
            "keep-registry-marker",
            json!({
                "artifact_kind":"registry_value",
                "windows_registry_derived":1,
                "category_main":"Operating System",
                "category_sub":"Registry interpreted artifacts",
                "registry_key_last_write_utc":"2026-01-01T00:00:00.600000Z",
                "source_hive_name":"NTUSER.DAT",
                "registry_key_path":"Software\\Synthetic"
            }),
        )?;
        insert(
            "/Windows Artifacts/registry/drop.record",
            "drop-registry-marker",
            json!({
                "artifact_kind":"registry_value",
                "windows_registry_derived":1,
                "category_main":"Operating System",
                "category_sub":"Registry interpreted artifacts",
                "registry_key_last_write_utc":"2026-01-01T00:00:00.100000Z",
                "source_hive_name":"NTUSER.DAT",
                "registry_key_path":"Software\\Synthetic"
            }),
        )?;
    }

    let server = TestServer::start(None)?;
    for (family, name_filter, keep_marker, drop_marker) in [
        ("evtx", "keep-evtx", "keep-evtx-marker", "drop-evtx-marker"),
        (
            "registry",
            "keep-registry",
            "keep-registry-marker",
            "drop-registry-marker",
        ),
    ] {
        let destination = dir.join(&format!("{family}-filtered.csv"));
        let category_sub = if family == "evtx" {
            "Windows EVTX records"
        } else {
            "Registry interpreted artifacts"
        };
        let (status, response) = server.post_json(
            "/api/workbench/artifacts/export-csv",
            &json!({
                "case_path": case_path.to_string_lossy(),
                "evidence_id": evidence_id,
                "family": family,
                "category_main": "Operating System",
                "category_sub": category_sub,
                "name_filter": name_filter,
                "date_from_utc": "2026-01-01T00:00:00.500000Z",
                "date_to_utc": "2026-01-01T00:00:00.800000Z",
                "destination": destination.to_string_lossy()
            }),
        )?;
        assert_eq!(status, 200, "filtered {family} export failed: {response}");
        assert_eq!(response["rows_exported"], 1, "{response}");
        let csv = fs::read_to_string(destination)?;
        assert!(csv.contains(keep_marker), "{family} keep row missing");
        assert!(
            !csv.contains(drop_marker),
            "{family} filter leaked drop row"
        );
    }

    Ok(())
}

#[test]
fn generic_csv_limit_never_silently_claims_a_truncated_export_is_complete() {
    assert!(!workbench_api::generic_export_limit_would_truncate(
        250_000, 499, 500, false
    ));
    assert!(workbench_api::generic_export_limit_would_truncate(
        250_000, 499, 500, true
    ));
    assert!(workbench_api::generic_export_limit_would_truncate(
        250_000, 100, 500, false
    ));
}

#[test]
fn workbench_evtx_source_ranges_are_generation_and_evidence_scoped_read_only() -> Result<()> {
    let dir = ScratchDir::new("evtx-source-scope")?;
    let case_path = make_case(&dir, "evtx-source-scope")?;
    let source_a = dir.join("a");
    let source_b = dir.join("b");
    let mut bytes = vec![0x41; 2048];
    bytes[128..132].copy_from_slice(b"**\0\0");
    write_rel(&source_a, "Synthetic.evtx", &bytes)?;
    write_rel(&source_b, "Other.evtx", b"unrelated synthetic bytes")?;
    let evidence_a = add_ev(&case_path, EvidenceKind::Folder, source_a)?;
    let evidence_b = add_ev(&case_path, EvidenceKind::Folder, source_b)?;
    let (source_id, other_source, record_ids) = {
        let conn = open_existing_case(&case_path)?;
        conn.execute(
            "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,size_bytes,metadata_json)
             VALUES(1,?1,'Synthetic.evtx','Synthetic.evtx','file',2048,'{}')",
            [evidence_a],
        )?;
        let source_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,size_bytes,metadata_json)
             VALUES(1,?1,'Other.evtx','Other.evtx','file',25,'{}')",
            [evidence_b],
        )?;
        let other_source = conn.last_insert_rowid();
        let base = json!({
            "artifact_kind":"evtx_event_record", "category_main":"Operating System",
            "category_sub":"Windows EVTX records", "source_entry_id":source_id,
            "evtx_record_file_offset":128, "evtx_record_length":640,
            "evtx_record_offset_exact":true,
            "evtx_record_offset_basis":"byte offset within original logical EVTX file; not filesystem/media/container offset",
            "evtx_record_id":42, "evtx_event_id":4624,
            "evtx_logged_utc":"2026-01-01T00:00:00.600000Z",
            "evtx_provider":"Synthetic-Provider", "evtx_computer":"SYNTHETIC-HOST",
            "evtx_channel":"Synthetic", "provider":"wrong-alias", "computer":"wrong-alias"
        });
        let variants = [
            ("valid", None),
            ("missing", Some(("evtx_record_offset_exact", Value::Null))),
            ("negative", Some(("evtx_record_file_offset", json!(-1)))),
            (
                "overflow",
                Some(("evtx_record_file_offset", json!(u64::MAX))),
            ),
            ("zero-length", Some(("evtx_record_length", json!(0)))),
            (
                "outside-file",
                Some(("evtx_record_file_offset", json!(2048))),
            ),
            (
                "media-basis",
                Some(("evtx_record_offset_basis", json!("decoded media"))),
            ),
            (
                "cross-evidence",
                Some(("source_entry_id", json!(other_source))),
            ),
            ("missing-source", Some(("source_entry_id", json!(999_999)))),
        ];
        let mut ids = Vec::new();
        for (name, change) in variants {
            let mut metadata = base.clone();
            if let Some((key, value)) = change {
                metadata[key] = value;
            }
            conn.execute(
                "INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,metadata_json)
                 VALUES(1,?1,?2,?3,'record',?4)",
                params![evidence_a, format!("/Parsed Artifacts/evtx/{name}.record"), name, metadata.to_string()],
            )?;
            ids.push(conn.last_insert_rowid());
        }
        (source_id, other_source, ids)
    };
    let generation = kdft_case::case_mutation_generation(&case_path)?;
    let before = fs::read(&case_path)?;
    let server = TestServer::start(None)?;
    let cp = case_path.to_string_lossy();
    let (status, resolved) = server.post_json(
        "/api/workbench/bytes/read",
        &json!({
            "case_path":cp, "evidence_id":evidence_a, "entry_id":record_ids[0],
            "expected_generation":generation, "length":512
        }),
    )?;
    assert_eq!(status, 200, "{resolved}");
    assert_eq!(resolved["byte_stream_available"], false);
    assert_eq!(resolved["source_entry_id"], source_id);
    assert_eq!(resolved["evtx_record_file_offset"], 128);
    assert_eq!(resolved["evtx_record_length"], 640);
    assert_eq!(resolved["evtx_record_offset_exact"], true);
    let read = json!({
        "case_path":cp, "evidence_id":evidence_a, "entry_id":source_id,
        "source_record_entry_id":record_ids[0], "expected_generation":generation,
        "logical_path":"forged-path-is-not-trusted", "offset":128, "length":512
    });
    let (status, page) = server.post_json("/api/workbench/bytes/read", &read)?;
    assert_eq!(status, 200, "{page}");
    assert_eq!(page["returned_offset"], 128);
    assert_eq!(page["byte_count"], 512);
    assert_eq!(page["bytes"][0], 42);
    assert_eq!(page["bytes"][2], 0);
    assert!(page["absolute_media_offset"].is_null());
    assert_eq!(page["namespace"], "Logical File Offset");
    for endpoint in ["text-preview", "strings"] {
        let (status, response) =
            server.post_json(&format!("/api/workbench/bytes/{endpoint}"), &read)?;
        assert_eq!(status, 200, "{endpoint}: {response}");
        assert_eq!(response["offset"], 128);
    }
    for (index, record_id) in record_ids.iter().enumerate().skip(1) {
        let (status, response) = server.post_json(
            "/api/workbench/bytes/read",
            &json!({
                "case_path":cp, "evidence_id":evidence_a, "entry_id":record_id,
                "expected_generation":generation
            }),
        )?;
        assert_eq!(status, 200, "{response}");
        assert!(response["evtx_record_file_offset"].is_null());
        assert_eq!(response["evtx_record_offset_exact"], false);
        if index >= 7 {
            assert!(response["source_entry_id"].is_null());
        } else {
            assert_eq!(response["source_entry_id"], source_id);
        }
        assert!(response["source_diagnostic"].is_string());
    }
    for invalid in [
        json!({"entry_id":source_id, "source_record_entry_id":record_ids[7]}),
        json!({"entry_id":other_source, "source_record_entry_id":record_ids[0]}),
        json!({"entry_id":record_ids[0], "evidence_id":evidence_b}),
        json!({"entry_id":source_id, "source_record_entry_id":record_ids[0], "raw_media":true}),
        json!({"entry_id":source_id, "source_record_entry_id":record_ids[0], "expected_generation":generation+1}),
    ] {
        let mut request = read.clone();
        for (key, value) in invalid.as_object().unwrap() {
            request[key] = value.clone();
        }
        let (status, response) = server.post_json("/api/workbench/bytes/read", &request)?;
        assert_eq!(
            status, 400,
            "unverified source request succeeded: {response}"
        );
    }
    let detail_url = format!("/api/workbench/entry/detail?case_path={}&entry_id={}&evidence_id={evidence_a}&expected_generation={generation}", url_enc(&cp), record_ids[0]);
    let (status, detail) = server.get_json(&detail_url)?;
    assert_eq!(status, 200, "{detail}");
    assert_eq!(detail["evtx_record_file_offset"], 128);
    assert!(detail["detail"]["coordinates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|coordinate| {
            coordinate["name"] == "evtx_record_file_offset"
                && coordinate["namespace"] == "evtx_logical_file_relative"
        }));
    assert_eq!(
        fs::read(&case_path)?,
        before,
        "read-only source routes changed the case"
    );
    assert_eq!(fs::read(dir.join("a/Synthetic.evtx"))?, bytes);
    Ok(())
}

#[test]
fn workbench_evtx_system_columns_preserve_canonical_legacy_and_explicit_null_values() -> Result<()>
{
    let dir = ScratchDir::new("evtx-system-columns")?;
    let case_path = make_case(&dir, "evtx-system-columns")?;
    let folder = dir.join("source");
    write_rel(&folder, "seed.txt", b"synthetic")?;
    let evidence_id = add_ev(&case_path, EvidenceKind::Folder, folder)?;
    {
        let conn = open_existing_case(&case_path)?;
        for (name, fields) in [
            (
                "canonical",
                json!({"evtx_record_id":u64::MAX,"evtx_provider":"Canonical-Provider","evtx_computer":"CANONICAL-HOST","provider":"wrong","computer":"wrong"}),
            ),
            (
                "legacy",
                json!({"event_record_id":19,"evtx_provider_name":"Legacy-Provider","evtx_computer_name":"LEGACY-HOST"}),
            ),
            (
                "null",
                json!({"evtx_record_id":null,"evtx_provider":null,"evtx_computer":null,"provider":"not-authoritative","computer":"not-authoritative"}),
            ),
        ] {
            let mut metadata = fields;
            metadata["artifact_kind"] = json!("evtx_event_record");
            metadata["category_main"] = json!("Operating System");
            metadata["category_sub"] = json!("Windows EVTX records");
            conn.execute("INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,metadata_json) VALUES(1,?1,?2,?3,'record',?4)",
                params![evidence_id,format!("/Parsed Artifacts/evtx/{name}.record"),name,metadata.to_string()])?;
        }
    }
    let server = TestServer::start(None)?;
    let (status, page) = server.post_json(
        "/api/workbench/artifacts/page",
        &json!({
            "case_path":case_path.to_string_lossy(),"evidence_id":evidence_id,
            "category_main":"Operating System","category_sub":"Windows EVTX records","limit":50
        }),
    )?;
    assert_eq!(status, 200, "{page}");
    let rows = page["rows"].as_array().unwrap();
    let canonical = rows
        .iter()
        .find(|row| row["display_name"] == "canonical")
        .unwrap();
    assert_eq!(canonical["evtx_provider"], "Canonical-Provider");
    assert_eq!(canonical["evtx_computer"], "CANONICAL-HOST");
    assert_eq!(canonical["evtx_record_id"], u64::MAX.to_string());
    let legacy = rows
        .iter()
        .find(|row| row["display_name"] == "legacy")
        .unwrap();
    assert_eq!(legacy["evtx_provider"], "Legacy-Provider");
    assert_eq!(legacy["evtx_computer"], "LEGACY-HOST");
    assert_eq!(legacy["evtx_record_id"], "19");
    let null = rows
        .iter()
        .find(|row| row["display_name"] == "null")
        .unwrap();
    assert!(null["evtx_provider"].is_null());
    assert!(null["evtx_computer"].is_null());
    assert!(null["evtx_record_id"].is_null());
    Ok(())
}

#[test]
fn workbench_evtx_csv_matches_shared_export_without_mutating_current_or_legacy_cases() -> Result<()>
{
    use kdft_desktop_core::artifacts::ArtifactExportFilters;
    use kdft_desktop_core::evtx::{EvtxCsvExportOptions, NativeEvtxExportService};
    let dir = ScratchDir::new("evtx-csv-read-only-parity")?;
    let current = make_case(&dir, "evtx-csv-current")?;
    let folder = dir.join("source");
    write_rel(&folder, "seed.txt", b"synthetic")?;
    let evidence_id = add_ev(&current, EvidenceKind::Folder, folder)?;
    {
        let conn = open_existing_case(&current)?;
        for (index, fraction) in ["100000", "600000", "900000"].into_iter().enumerate() {
            let metadata = json!({
                "artifact_kind":"evtx_event_record", "category_main":"Operating System",
                "category_sub":"Windows EVTX records", "evtx_record_id":index+1,
                "evtx_event_id":4624, "evtx_provider":"Synthetic-Provider",
                "evtx_computer":"SYNTHETIC-HOST", "evtx_channel":"Synthetic",
                "evtx_logged_utc":format!("2026-01-01T00:00:00.{fraction}Z"),
                "evtx_source_log":"Synthetic.evtx", "evtx_parser_status":"parsed"
            });
            conn.execute("INSERT INTO filesystem_entries(case_id,evidence_id,logical_path,name,entry_kind,is_deleted,metadata_json) VALUES(1,?1,?2,?3,'record',0,?4)",
                params![evidence_id,format!("/Parsed Artifacts/evtx/{index}.record"),format!("synthetic-event-{index}"),metadata.to_string()])?;
        }
        conn.execute_batch("PRAGMA journal_mode = DELETE;")?;
    }
    let legacy = dir.join("evtx-csv-legacy.kdft.sqlite");
    fs::copy(&current, &legacy)?;
    {
        let conn = Connection::open(&legacy)?;
        conn.execute_batch("PRAGMA application_id = 0; PRAGMA journal_mode = DELETE;")?;
    }
    let server = TestServer::start(None)?;
    for (label, case_path) in [("current", &current), ("legacy", &legacy)] {
        let baseline = fs::read(case_path)?;
        let destination = dir.join(&format!("{label}-ui.csv"));
        let (status, response) = server.post_json("/api/workbench/artifacts/export-csv", &json!({
            "case_path":case_path.to_string_lossy(), "evidence_id":evidence_id, "family":"evtx",
            "category_main":"Operating System", "category_sub":"Windows EVTX records",
            "name_filter":"synthetic-event", "date_from_utc":"2026-01-01T00:00:00.500000Z",
            "date_to_utc":"2026-01-01T00:00:00.800000Z", "destination":destination.to_string_lossy()
        }))?;
        assert_eq!(status, 200, "{label}: {response}");
        assert_eq!(response["rows_exported"], 1);
        let direct = dir.join(&format!("{label}-shared.csv"));
        let filters = ArtifactExportFilters {
            category_main: "Operating System".to_string(),
            category_sub: Some("Windows EVTX records".to_string()),
            name_filter: Some("synthetic-event".to_string()),
            date_from_utc: Some("2026-01-01T00:00:00.500000Z".to_string()),
            date_to_utc: Some("2026-01-01T00:00:00.800000Z".to_string()),
            ..Default::default()
        };
        let exported = NativeEvtxExportService::export_normalized_csv_prepared_filtered(
            case_path,
            &direct,
            &EvtxCsvExportOptions {
                evidence_id: Some(evidence_id),
                ..Default::default()
            },
            &filters,
        )?;
        assert_eq!(exported.rows_exported, 1);
        assert_eq!(fs::read(&destination)?, fs::read(&direct)?);
        assert_eq!(
            fs::read(case_path)?,
            baseline,
            "{label}: EVTX export mutated the case"
        );
        for extension in ["-wal", "-shm", "-journal", ".joblock"] {
            assert!(!PathBuf::from(format!("{}{extension}", case_path.display())).exists());
        }
        let (status, response) = server.post_json(
            "/api/workbench/artifacts/export-csv",
            &json!({
                "case_path":case_path.to_string_lossy(), "evidence_id":999999, "family":"evtx",
                "destination":dir.join(&format!("{label}-invalid.csv")).to_string_lossy()
            }),
        )?;
        assert_eq!(
            status, 400,
            "invalid evidence was silently exported: {response}"
        );
    }
    Ok(())
}

/// Normal tests never open examiner cases. Explicit opt-in reads the chosen
/// result/source files only; CSV/manifest outputs remain in a new scratch dir.
#[test]
#[ignore = "requires an authorized local result case via KDFT_ACCEPTANCE_RESULT_CASE"]
fn local_result_case_evtx_ui_api_matches_native_rows_and_verified_source_ranges() -> Result<()> {
    let path = PathBuf::from(
        std::env::var_os("KDFT_ACCEPTANCE_RESULT_CASE")
            .context("set KDFT_ACCEPTANCE_RESULT_CASE to an authorized result case")?,
    );
    let conn = kdft_case::open_existing_case_read_only(&path, 2_000)?;
    let case_id = kdft_case::active_case_id(&conn)?;
    let generation = kdft_case::read_case_generation(&conn, Some(case_id))?;
    let native_count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM filesystem_entries WHERE case_id=?1 AND json_valid(metadata_json)=1
         AND json_extract(metadata_json,'$.artifact_kind')='evtx_event_record'",
        [case_id],
        |row| row.get(0),
    )?;
    anyhow::ensure!(native_count > 0, "no canonical native EVTX rows available");
    let mut metadata_query =
        conn.prepare("SELECT metadata_json FROM filesystem_entries WHERE case_id=?1 AND id=?2")?;
    let cp = path.to_string_lossy();
    let mut cursor = Value::Null;
    let (mut seen, mut samples) = (0_i64, 0_usize);
    loop {
        let mut body =
            serde_json::to_vec(&json!({"case_path":cp,"category_main":"Operating System",
            "category_sub":"Windows EVTX records","limit":500,"cursor":cursor}))?;
        let page = workbench_api::api_wb_artifacts_page(&mut body)?;
        anyhow::ensure!(
            page["case_generation"].as_i64() == Some(generation),
            "case generation changed during acceptance"
        );
        anyhow::ensure!(
            page["total_in_category"].as_i64() == Some(native_count),
            "UI aggregate count differs from canonical SQL count"
        );
        let rows = page["rows"].as_array().context("missing UI rows array")?;
        for row in rows {
            let id = row["id"].as_i64().context("missing entry identity")?;
            let raw: String = metadata_query.query_row(params![case_id, id], |row| row.get(0))?;
            let metadata: Value = serde_json::from_str(&raw)?;
            anyhow::ensure!(
                metadata["artifact_kind"] == "evtx_event_record",
                "UI dataset contains a non-native observation"
            );
            for (projected, persisted) in [
                ("evtx_timestamp_utc", "evtx_logged_utc"),
                ("evtx_record_id", "evtx_record_id"),
                ("evtx_event_id", "evtx_event_id"),
                ("evtx_provider", "evtx_provider"),
                ("evtx_channel", "evtx_channel"),
                ("evtx_computer", "evtx_computer"),
            ] {
                let expected = match metadata.get(persisted) {
                    Some(Value::String(value)) => json!(value),
                    Some(Value::Number(value)) => json!(value.to_string()),
                    _ => Value::Null,
                };
                anyhow::ensure!(
                    row.get(projected).unwrap_or(&Value::Null) == &expected,
                    "UI System column differs from persisted canonical metadata"
                );
            }
            if samples < 3 && row["evtx_record_file_offset"].is_u64() {
                let source_id = row["source_entry_id"]
                    .as_i64()
                    .context("verified range has no source entry")?;
                let offset = row["evtx_record_file_offset"]
                    .as_u64()
                    .context("missing verified offset")?;
                let length = row["evtx_record_length"]
                    .as_u64()
                    .context("missing verified length")?;
                let evidence_id = row["evidence_id"]
                    .as_i64()
                    .context("missing evidence identity")?;
                let mut probe =
                    serde_json::to_vec(&json!({"case_path":cp,"evidence_id":evidence_id,
                    "entry_id":id,"expected_generation":generation}))?;
                let reference = workbench_api::api_wb_bytes_read(&mut probe)?;
                anyhow::ensure!(
                    reference["evtx_record_offset_exact"] == true
                        && reference["evtx_record_file_offset"].as_u64() == Some(offset)
                        && reference["evtx_record_length"].as_u64() == Some(length),
                    "source-reference API range differs from UI row"
                );
                let mut request = serde_json::to_vec(
                    &json!({"case_path":cp,"evidence_id":evidence_id,"entry_id":source_id,
                    "source_record_entry_id":id,"expected_generation":generation,"offset":offset,"length":28}),
                )?;
                let response = workbench_api::api_wb_bytes_read(&mut request)?;
                let bytes: Vec<u8> = response["bytes"]
                    .as_array()
                    .context("source API returned no byte window")?
                    .iter()
                    .map(|value| {
                        value
                            .as_u64()
                            .and_then(|byte| u8::try_from(byte).ok())
                            .context("invalid source byte")
                    })
                    .collect::<Result<_>>()?;
                anyhow::ensure!(
                    bytes.len() == 28 && bytes.get(..4) == Some(b"**\0\0"),
                    "record offset does not point to EVTX magic"
                );
                let size = u64::from(u32::from_le_bytes(bytes[4..8].try_into()?));
                let record_id = u64::from_le_bytes(bytes[8..16].try_into()?);
                let expected_id = metadata["evtx_record_id"].as_u64().or_else(|| {
                    metadata["evtx_record_id"]
                        .as_str()
                        .and_then(|value| value.parse().ok())
                });
                anyhow::ensure!(
                    size == length && Some(record_id) == expected_id,
                    "source header identity/size does not match the native event"
                );
                samples += 1;
            }
            seen += 1;
        }
        let next = page["next_cursor"].clone();
        if next.is_null() {
            break;
        }
        anyhow::ensure!(
            next != cursor && !rows.is_empty(),
            "UI pagination did not advance"
        );
        cursor = next;
    }
    anyhow::ensure!(
        seen == native_count,
        "UI pagination omitted or duplicated native EVTX rows"
    );
    anyhow::ensure!(
        samples > 0,
        "no verified source ranges available for acceptance sampling"
    );
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let output = std::env::temp_dir().join(format!(
        "kdft-ui-local-case-acceptance-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&output)?;
    let config = ServerConfig::new(None)?;
    let mut body = serde_json::to_vec(
        &json!({"case_path":cp,"family":"evtx","category_main":"Operating System",
        "category_sub":"Windows EVTX records","destination":output.join("native-evtx.csv").to_string_lossy()}),
    )?;
    let export = workbench_api::api_wb_artifacts_export_csv(&mut body, &config)?;
    anyhow::ensure!(
        export["rows_exported"].as_i64() == Some(native_count),
        "UI CSV count differs from canonical SQL count"
    );
    anyhow::ensure!(
        kdft_case::case_mutation_generation(&path)? == generation,
        "case generation changed during acceptance"
    );
    eprintln!("EVTX local acceptance: {seen} canonical rows; {samples} verified ranges; retained CSV/manifest: {}",output.display());
    Ok(())
}
