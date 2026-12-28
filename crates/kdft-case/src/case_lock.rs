//! Conservative, cross-process case job lock using OS-enforced advisory/exclusive
//! file locks (`std::fs::File::try_lock`) with readable owner metadata.
//!
//! Safety properties:
//! - Zero `unsafe` code and zero external binaries.
//! - Never kills another KDFT process and never forcibly breaks a live lock.
//! - If a process crashes, the OS kernel releases the lock handle automatically,
//!   making stale lock recovery conservative and immune to PID-reuse races.
//! - Owner metadata is written to a companion `.owner.json` file only after
//!   acquiring the exclusive lock, so contending processes can report the
//!   owning PID/job immediately without hanging or reading a locked file range.

use anyhow::{Context, Result};
use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseLockOwner {
    pub pid: u32,
    pub evidence_id: i64,
    pub job_type: String,
    pub started_at_utc: String,
}

#[derive(Debug, Clone)]
pub struct CaseBusyError {
    pub case_path: PathBuf,
    pub owner: Option<CaseLockOwner>,
    pub detail: String,
}

impl CaseBusyError {
    pub fn from_owner(case_path: PathBuf, owner: Option<CaseLockOwner>) -> Self {
        let detail = match &owner {
            Some(info) => format!(
                "case is busy: active '{}' job for evidence #{} is held by PID {} (started {})",
                info.job_type, info.evidence_id, info.pid, info.started_at_utc
            ),
            None => format!(
                "case is busy: another KDFT process currently holds the processing lock for {}",
                case_path.display()
            ),
        };
        Self {
            case_path,
            owner,
            detail,
        }
    }

    pub fn from_sqlite_busy(case_path: PathBuf, detail: impl Into<String>) -> Self {
        Self {
            case_path,
            owner: None,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for CaseBusyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.detail)
    }
}

impl std::error::Error for CaseBusyError {}

/// Exclusive cross-process job lock guard for a KDFT case database.
pub struct CaseJobLock {
    _file: File,
    owner_path: PathBuf,
}

impl CaseJobLock {
    pub fn lock_path_for(case_path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.joblock", case_path.display()))
    }

    pub fn owner_path_for(case_path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.joblock.owner.json", case_path.display()))
    }

    /// Attempts to acquire an exclusive cross-process processing lock on `case_path`
    /// without blocking. Fails immediately with `CaseBusyError` if another live
    /// KDFT process holds the lock.
    pub fn try_acquire(case_path: &Path, evidence_id: i64, job_type: &str) -> Result<Self> {
        let lock_path = Self::lock_path_for(case_path);
        let owner_path = Self::owner_path_for(case_path);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening case job lock {}", lock_path.display()))?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                let owner = read_owner_metadata(&owner_path);
                return Err(CaseBusyError::from_owner(case_path.to_path_buf(), owner).into());
            }
            Err(TryLockError::Error(err)) => {
                return Err(err)
                    .with_context(|| format!("acquiring case job lock {}", lock_path.display()));
            }
        }

        let owner = CaseLockOwner {
            pid: std::process::id(),
            evidence_id,
            job_type: job_type.to_string(),
            started_at_utc: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        };
        if let Ok(bytes) = serde_json::to_vec(&owner) {
            let _ = fs::write(&owner_path, bytes);
        }

        Ok(Self {
            _file: file,
            owner_path,
        })
    }

    /// Non-destructively inspects whether a case lock currently has recorded owner
    /// metadata without acquiring or modifying any lock.
    pub fn inspect_owner(case_path: &Path) -> Option<CaseLockOwner> {
        read_owner_metadata(&Self::owner_path_for(case_path))
    }

    /// Probes whether an OS-enforced `CaseJobLock` is currently held by a live
    /// worker without creating a lock file if none exists.
    ///
    /// Returns `false` if no `.joblock` file exists or if the lock can be
    /// transiently acquired and immediately released (meaning any prior holder
    /// exited or crashed and the kernel released the lock).
    pub fn is_actively_held(case_path: &Path) -> bool {
        let lock_path = Self::lock_path_for(case_path);
        if !lock_path.exists() {
            return false;
        }
        let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock_path) else {
            return false;
        };
        match file.try_lock() {
            Ok(()) => {
                // Immediately released when `file` drops; no live holder exists.
                false
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(_)) => false,
        }
    }
}

impl Drop for CaseJobLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.owner_path);
        // The OS releases the exclusive lock automatically when `_file` closes.
        // We intentionally do not unlink the `.joblock` inode while another
        // process may be racing on `open` + `try_lock`.
    }
}

fn read_owner_metadata(owner_path: &Path) -> Option<CaseLockOwner> {
    let bytes = fs::read(owner_path).ok()?;
    serde_json::from_slice::<CaseLockOwner>(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn case_job_lock_rejects_second_holder_with_owner_metadata_and_recovers_after_drop() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "kdft-case-lock-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let case_path = dir.join("case.kdft");
        fs::write(&case_path, b"placeholder").unwrap();

        assert!(!CaseJobLock::is_actively_held(&case_path));
        let guard = CaseJobLock::try_acquire(&case_path, 7, "forensic_analysis")
            .expect("first lock acquire must succeed");
        assert!(CaseJobLock::is_actively_held(&case_path));

        let err = CaseJobLock::try_acquire(&case_path, 7, "forensic_analysis")
            .err()
            .expect("second concurrent acquire must fail fast");
        let busy = err
            .downcast_ref::<CaseBusyError>()
            .expect("error must downcast to CaseBusyError");
        assert!(busy.detail.contains("evidence #7"));
        let owner = busy
            .owner
            .as_ref()
            .expect("owner metadata should be present");
        assert_eq!(owner.pid, std::process::id());
        assert_eq!(owner.evidence_id, 7);
        assert_eq!(owner.job_type, "forensic_analysis");

        // Releasing the first guard allows immediate clean re-acquisition (also simulates
        // conservative kernel-enforced stale-lock recovery after process exit).
        drop(guard);
        assert!(!CaseJobLock::is_actively_held(&case_path));
        let guard2 = CaseJobLock::try_acquire(&case_path, 8, "forensic_analysis")
            .expect("re-acquire after release must succeed");
        drop(guard2);
        assert!(!CaseJobLock::is_actively_held(&case_path));
        assert!(CaseJobLock::inspect_owner(&case_path).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
