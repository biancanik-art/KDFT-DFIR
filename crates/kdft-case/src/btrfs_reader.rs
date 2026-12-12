//! Read-only Btrfs access over KDFT's decoded image stream.
//!
//! `disk-forensic` intentionally exposes a cursor-shaped `Read + Seek`
//! decoder. `rust-fs-btrfs` expects a thread-safe positioned block device.
//! The bridge below keeps the decoder on one dedicated worker thread and
//! sends bounded positioned-read requests to it. This avoids unsafe trait
//! assertions and never exposes a write capability to the filesystem driver.

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use fs_btrfs::inode::{FileType, Inode, Timestamp};
use fs_btrfs::Filesystem;
use fs_core::{BlockRead, Error as BlockError};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};

enum ReadRequest {
    Read {
        offset: u64,
        length: usize,
        reply: mpsc::SyncSender<std::result::Result<Vec<u8>, String>>,
    },
}

/// A strictly read-only positioned device backed by one decoded image worker.
struct BtrfsImageDevice {
    requests: mpsc::Sender<ReadRequest>,
    size_bytes: u64,
}

impl BtrfsImageDevice {
    fn open(image_path: &Path, partition_start: u64, partition_size: u64) -> Result<Self> {
        let image_path = image_path.to_path_buf();
        let (requests, receiver) = mpsc::channel::<ReadRequest>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<std::result::Result<(), String>>(1);
        static NEXT_WORKER: AtomicU64 = AtomicU64::new(1);
        let worker_number = NEXT_WORKER.fetch_add(1, Ordering::Relaxed);
        std::thread::Builder::new()
            .name(format!("kdft-btrfs-read-{worker_number}"))
            .spawn(move || {
                let opened = super::open_disk_image(&image_path).and_then(|opened| {
                    super::validate_partition_range(
                        opened.decoded_size,
                        partition_start,
                        partition_size,
                        "Btrfs partition",
                    )?;
                    Ok(opened)
                });
                let mut opened = match opened {
                    Ok(opened) => {
                        let _ = ready_tx.send(Ok(()));
                        opened
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(format!("{error:#}")));
                        return;
                    }
                };

                while let Ok(ReadRequest::Read {
                    offset,
                    length,
                    reply,
                }) = receiver.recv()
                {
                    let result = (|| -> Result<Vec<u8>> {
                        let length_u64 = u64::try_from(length)
                            .context("Btrfs read length exceeds the u64 range")?;
                        let end = offset
                            .checked_add(length_u64)
                            .context("Btrfs read range overflows")?;
                        if end > partition_size {
                            bail!(
                                "Btrfs read {offset}+{length} exceeds the {partition_size}-byte partition"
                            );
                        }
                        let absolute = partition_start
                            .checked_add(offset)
                            .context("Btrfs decoded-media offset overflows")?;
                        opened
                            .reader
                            .seek(SeekFrom::Start(absolute))
                            .with_context(|| {
                                format!("seeking Btrfs decoded-media offset {absolute}")
                            })?;
                        let mut bytes = vec![0_u8; length];
                        opened.reader.read_exact(&mut bytes).with_context(|| {
                            format!("reading {length} Btrfs bytes at partition offset {offset}")
                        })?;
                        Ok(bytes)
                    })()
                    .map_err(|error| format!("{error:#}"));
                    let _ = reply.send(result);
                }
            })
            .context("starting the read-only Btrfs image worker")?;

        match ready_rx
            .recv()
            .context("Btrfs image worker exited before opening the evidence")?
        {
            Ok(()) => Ok(Self {
                requests,
                size_bytes: partition_size,
            }),
            Err(error) => Err(anyhow!(error)).context("opening Btrfs evidence device"),
        }
    }

    fn open_lvm(
        image_path: &Path,
        partition_start: u64,
        partition_size: u64,
        logical_volume_name: &str,
        logical_volume_id: &str,
        logical_volume_size: u64,
    ) -> Result<Self> {
        let image_path = image_path.to_path_buf();
        let logical_volume_name = logical_volume_name.to_string();
        let logical_volume_id = logical_volume_id.to_string();
        let (requests, receiver) = mpsc::channel::<ReadRequest>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<std::result::Result<(), String>>(1);
        static NEXT_LVM_WORKER: AtomicU64 = AtomicU64::new(1);
        let worker_number = NEXT_LVM_WORKER.fetch_add(1, Ordering::Relaxed);
        std::thread::Builder::new()
            .name(format!("kdft-btrfs-lvm-read-{worker_number}"))
            .spawn(move || {
                let mut reader = match super::lvm_reader::open_logical_volume(
                    &image_path,
                    partition_start,
                    partition_size,
                    &logical_volume_name,
                    &logical_volume_id,
                ) {
                    Ok(reader) => {
                        let _ = ready_tx.send(Ok(()));
                        reader
                    }
                    Err(error) => {
                        let _ = ready_tx.send(Err(format!("{error:#}")));
                        return;
                    }
                };

                while let Ok(ReadRequest::Read {
                    offset,
                    length,
                    reply,
                }) = receiver.recv()
                {
                    let result = (|| -> Result<Vec<u8>> {
                        let length_u64 = u64::try_from(length)
                            .context("Btrfs LVM read length exceeds the u64 range")?;
                        let end = offset
                            .checked_add(length_u64)
                            .context("Btrfs LVM read range overflows")?;
                        if end > logical_volume_size {
                            bail!(
                                "Btrfs LVM read {offset}+{length} exceeds the {logical_volume_size}-byte logical volume"
                            );
                        }
                        reader.seek(SeekFrom::Start(offset)).with_context(|| {
                            format!("seeking Btrfs LVM logical offset {offset}")
                        })?;
                        let mut bytes = vec![0_u8; length];
                        reader.read_exact(&mut bytes).with_context(|| {
                            format!("reading {length} Btrfs LVM bytes at logical offset {offset}")
                        })?;
                        Ok(bytes)
                    })()
                    .map_err(|error| format!("{error:#}"));
                    let _ = reply.send(result);
                }
            })
            .context("starting the read-only Btrfs LVM worker")?;

        match ready_rx
            .recv()
            .context("Btrfs LVM worker exited before opening the evidence")?
        {
            Ok(()) => Ok(Self {
                requests,
                size_bytes: logical_volume_size,
            }),
            Err(error) => Err(anyhow!(error)).context("opening Btrfs LVM evidence device"),
        }
    }
}

impl BlockRead for BtrfsImageDevice {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> std::result::Result<(), BlockError> {
        let length = u64::try_from(buffer.len()).map_err(|_| {
            BlockError::Custom("Btrfs read length exceeds the u64 range".to_string())
        })?;
        if offset
            .checked_add(length)
            .is_none_or(|end| end > self.size_bytes)
        {
            return Err(BlockError::OutOfBounds {
                offset,
                len: length,
                size: self.size_bytes,
            });
        }
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.requests
            .send(ReadRequest::Read {
                offset,
                length: buffer.len(),
                reply: reply_tx,
            })
            .map_err(|_| BlockError::Custom("Btrfs image worker is unavailable".to_string()))?;
        let bytes = reply_rx
            .recv()
            .map_err(|_| {
                BlockError::Custom("Btrfs image worker stopped during a read".to_string())
            })?
            .map_err(BlockError::Custom)?;
        if bytes.len() != buffer.len() {
            return Err(BlockError::ShortRead {
                offset,
                want: buffer.len(),
                got: bytes.len(),
            });
        }
        buffer.copy_from_slice(&bytes);
        Ok(())
    }

    fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

#[derive(Debug, Clone)]
pub(crate) struct BtrfsEntry {
    pub name_bytes: Vec<u8>,
    pub absolute_path_bytes: Vec<u8>,
    pub inode: Inode,
}

impl BtrfsEntry {
    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name_bytes).into_owned()
    }

    pub fn absolute_path(&self) -> String {
        String::from_utf8_lossy(&self.absolute_path_bytes).into_owned()
    }

    pub fn is_dir(&self) -> bool {
        self.inode.file_type() == Some(FileType::Directory)
    }

    pub fn is_symlink(&self) -> bool {
        self.inode.file_type() == Some(FileType::Symlink)
    }

    pub fn created_utc(&self) -> Option<String> {
        timestamp_utc(self.inode.otime)
    }

    pub fn modified_utc(&self) -> Option<String> {
        timestamp_utc(self.inode.mtime)
    }

    pub fn accessed_utc(&self) -> Option<String> {
        timestamp_utc(self.inode.atime)
    }

    pub fn changed_utc(&self) -> Option<String> {
        timestamp_utc(self.inode.ctime)
    }
}

pub(crate) struct BtrfsReader {
    filesystem: Filesystem,
}

impl BtrfsReader {
    pub fn open(image_path: &Path, partition_start: u64, partition_size: u64) -> Result<Self> {
        let device = Arc::new(BtrfsImageDevice::open(
            image_path,
            partition_start,
            partition_size,
        )?);
        let filesystem = Filesystem::mount(device)
            .map_err(|error| anyhow!(error))
            .context("mounting the Btrfs volume read-only")?;
        Ok(Self { filesystem })
    }

    pub fn open_lvm(
        image_path: &Path,
        partition_start: u64,
        partition_size: u64,
        logical_volume_name: &str,
        logical_volume_id: &str,
        logical_volume_size: u64,
    ) -> Result<Self> {
        let device = Arc::new(BtrfsImageDevice::open_lvm(
            image_path,
            partition_start,
            partition_size,
            logical_volume_name,
            logical_volume_id,
            logical_volume_size,
        )?);
        let filesystem = Filesystem::mount(device)
            .map_err(|error| anyhow!(error))
            .context("mounting the Btrfs LVM logical volume read-only")?;
        Ok(Self { filesystem })
    }

    pub fn subvolumes(&self) -> Result<Vec<fs_btrfs::subvol::Subvolume>> {
        self.filesystem
            .subvolumes()
            .map_err(|error| anyhow!(error))
            .context("listing Btrfs subvolumes")
    }

    pub fn list_directory(&self, path: &[u8]) -> Result<Vec<BtrfsEntry>> {
        let absolute = normalize_absolute_path(path);
        let target = self
            .filesystem
            .resolve_path_bytes(&absolute)
            .map_err(|error| anyhow!(error))
            .with_context(|| {
                format!(
                    "resolving Btrfs directory {}",
                    String::from_utf8_lossy(&absolute)
                )
            })?;
        if !target.inode.is_dir() {
            bail!(
                "Btrfs path is not a directory: {}",
                String::from_utf8_lossy(&absolute)
            );
        }
        let entries = target
            .fs(&self.filesystem)
            .read_dir(target.inode.ino)
            .map_err(|error| anyhow!(error))
            .with_context(|| {
                format!(
                    "listing Btrfs directory {}",
                    String::from_utf8_lossy(&absolute)
                )
            })?;
        let mut output = Vec::with_capacity(entries.len());
        for entry in entries {
            let child_path = join_path(&absolute, &entry.name);
            let child = self
                .filesystem
                .resolve_path_bytes(&child_path)
                .map_err(|error| anyhow!(error))
                .with_context(|| {
                    format!(
                        "resolving Btrfs child {}",
                        String::from_utf8_lossy(&child_path)
                    )
                })?;
            output.push(BtrfsEntry {
                name_bytes: entry.name,
                absolute_path_bytes: child_path,
                inode: child.inode,
            });
        }
        output.sort_by(|left, right| {
            (right.is_dir() as u8)
                .cmp(&(left.is_dir() as u8))
                .then_with(|| left.name_bytes.cmp(&right.name_bytes))
        });
        Ok(output)
    }

    pub fn read_file_range(
        &self,
        path: &[u8],
        offset: u64,
        length: usize,
    ) -> Result<(Vec<u8>, u64)> {
        let absolute = normalize_absolute_path(path);
        let target = self
            .filesystem
            .resolve_path_bytes(&absolute)
            .map_err(|error| anyhow!(error))
            .with_context(|| {
                format!(
                    "resolving Btrfs file {}",
                    String::from_utf8_lossy(&absolute)
                )
            })?;
        if target.inode.is_dir() {
            bail!(
                "Btrfs path is a directory: {}",
                String::from_utf8_lossy(&absolute)
            );
        }
        let total = target.inode.size;
        let read_len = usize::try_from(total.saturating_sub(offset))
            .unwrap_or(usize::MAX)
            .min(length);
        let mut bytes = vec![0_u8; read_len];
        if read_len > 0 {
            let read = target
                .fs(&self.filesystem)
                .read_at(target.inode.ino, offset, &mut bytes)
                .map_err(|error| anyhow!(error))
                .with_context(|| {
                    format!(
                        "reading Btrfs file {} at logical offset {offset}",
                        String::from_utf8_lossy(&absolute)
                    )
                })?;
            bytes.truncate(read);
        }
        Ok((bytes, total))
    }
}

fn normalize_absolute_path(path: &[u8]) -> Vec<u8> {
    let trimmed = path
        .iter()
        .copied()
        .skip_while(|byte| *byte == b'/')
        .collect::<Vec<_>>();
    if trimmed.is_empty() {
        return vec![b'/'];
    }
    let mut absolute = Vec::with_capacity(trimmed.len() + 1);
    absolute.push(b'/');
    absolute.extend_from_slice(&trimmed);
    while absolute.len() > 1 && absolute.last() == Some(&b'/') {
        absolute.pop();
    }
    absolute
}

fn join_path(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut child = normalize_absolute_path(parent);
    if child.len() > 1 {
        child.push(b'/');
    }
    child.extend_from_slice(name);
    child
}

fn timestamp_utc(value: Timestamp) -> Option<String> {
    DateTime::<Utc>::from_timestamp(value.sec, value.nsec)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

#[cfg(test)]
mod tests {
    use super::{join_path, normalize_absolute_path};

    #[test]
    fn btrfs_paths_are_absolute_and_bounded() {
        assert_eq!(normalize_absolute_path(b""), b"/");
        assert_eq!(normalize_absolute_path(b"///etc/"), b"/etc");
        assert_eq!(join_path(b"/", b"var"), b"/var");
        assert_eq!(join_path(b"/var", b"log"), b"/var/log");
    }
}
