//! Read-only LVM2 discovery and logical-volume access over KDFT's decoded
//! image stream.
//!
//! An LVM physical volume is a container, not a directly browsable
//! filesystem.  This bridge exposes each supported logical volume as its own
//! bounded logical byte stream.  It deliberately does not claim that logical
//! offsets are decoded-media offsets: an LV can be fragmented into multiple
//! physical extents.

use super::{
    detect_volume_filesystem_at, open_disk_image, read_btrfs_superblock, validate_partition_range,
    OwnedPartitionSlice,
};
use anyhow::{anyhow, bail, Context, Result};
use embedded_io_adapters::std::{FromStd, ToStd};
use lamlvm::Lvm2;
use std::collections::HashMap;
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone)]
pub(crate) struct LvmLogicalVolume {
    pub volume_group_name: String,
    pub physical_volume_name: String,
    pub logical_volume_name: String,
    pub logical_volume_id: String,
    pub size_bytes: u64,
    pub filesystem: String,
    pub reader_supported: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct LvmDiscovery {
    pub logical_volumes: Vec<LvmLogicalVolume>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DiscoveryCacheKey {
    image_path: PathBuf,
    image_len: u64,
    modified_nanos: Option<u128>,
    partition_start: u64,
    partition_size: u64,
}

static DISCOVERY_CACHE: OnceLock<Mutex<HashMap<DiscoveryCacheKey, Option<LvmDiscovery>>>> =
    OnceLock::new();

/// Strictly parses one partition as an LVM2 physical volume. `Ok(None)` means
/// that the partition is not LVM2; a successfully parsed container is never
/// silently downgraded just because one LV uses an unsupported segment type.
pub(crate) fn discover(
    image_path: &Path,
    partition_start: u64,
    partition_size: u64,
) -> Result<Option<LvmDiscovery>> {
    let metadata = std::fs::metadata(image_path)
        .with_context(|| format!("reading LVM2 image metadata {}", image_path.display()))?;
    let key = DiscoveryCacheKey {
        image_path: image_path.to_path_buf(),
        image_len: metadata.len(),
        modified_nanos: metadata
            .modified()
            .ok()
            .and_then(|value| value.duration_since(UNIX_EPOCH).ok())
            .map(|value| value.as_nanos()),
        partition_start,
        partition_size,
    };
    let cache = DISCOVERY_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(cached) = cache
        .lock()
        .map_err(|_| anyhow!("LVM2 discovery cache lock was poisoned"))?
        .get(&key)
        .cloned()
    {
        return Ok(cached);
    }

    let discovered = discover_uncached(image_path, partition_start, partition_size)?;
    let mut cache = cache
        .lock()
        .map_err(|_| anyhow!("LVM2 discovery cache lock was poisoned"))?;
    if cache.len() >= 64 {
        cache.clear();
    }
    cache.insert(key, discovered.clone());
    Ok(discovered)
}

fn discover_uncached(
    image_path: &Path,
    partition_start: u64,
    partition_size: u64,
) -> Result<Option<LvmDiscovery>> {
    let opened = open_disk_image(image_path)?;
    validate_partition_range(
        opened.decoded_size,
        partition_start,
        partition_size,
        "LVM2 physical volume candidate",
    )?;
    let mut pv = FromStd::new(OwnedPartitionSlice::new(
        opened.reader,
        partition_start,
        partition_size,
    ));
    let lvm = match Lvm2::open(&mut pv) {
        Ok(lvm) => lvm,
        Err(_) => return Ok(None),
    };

    let volume_group_name = lvm.vg_name().to_string();
    let physical_volume_name = lvm.pv_name().to_string();
    let extent_size = lvm.extent_size();
    let descriptors = lvm
        .lvs()
        .map(|lv| {
            let size_bytes = lv
                .size_in_extents()
                .checked_mul(extent_size)
                .with_context(|| {
                    format!(
                        "LVM2 logical volume {}/{} size overflows",
                        volume_group_name,
                        lv.name()
                    )
                })?;
            Ok((lv.name().to_string(), lv.id().to_string(), size_bytes))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut logical_volumes = Vec::with_capacity(descriptors.len());
    for (logical_volume_name, logical_volume_id, declared_size) in descriptors {
        let opened = open_logical_volume(
            image_path,
            partition_start,
            partition_size,
            &logical_volume_name,
            &logical_volume_id,
        );
        let (size_bytes, filesystem, reader_supported, warning) = match opened {
            Ok(mut reader) => {
                let size_bytes = reader
                    .seek(SeekFrom::End(0))
                    .context("measuring LVM2 logical volume")?;
                reader.seek(SeekFrom::Start(0))?;
                let filesystem = detect_logical_filesystem(&mut *reader)?;
                (size_bytes, filesystem, true, None)
            }
            Err(error) => (
                declared_size,
                "unknown".to_string(),
                false,
                Some(format!("logical-volume reader unavailable: {error:#}")),
            ),
        };
        logical_volumes.push(LvmLogicalVolume {
            volume_group_name: volume_group_name.clone(),
            physical_volume_name: physical_volume_name.clone(),
            logical_volume_name,
            logical_volume_id,
            size_bytes,
            filesystem,
            reader_supported,
            warning,
        });
    }

    Ok(Some(LvmDiscovery { logical_volumes }))
}

/// Opens one LV by both stable name and UUID. The returned reader's zero is
/// the first logical byte of the LV, not a decoded-media coordinate.
pub(crate) fn open_logical_volume(
    image_path: &Path,
    partition_start: u64,
    partition_size: u64,
    logical_volume_name: &str,
    logical_volume_id: &str,
) -> Result<Box<dyn disk_forensic::container::ReadSeek>> {
    let metadata_opened = open_disk_image(image_path)?;
    validate_partition_range(
        metadata_opened.decoded_size,
        partition_start,
        partition_size,
        "LVM2 physical volume",
    )?;
    let mut metadata_pv = FromStd::new(OwnedPartitionSlice::new(
        metadata_opened.reader,
        partition_start,
        partition_size,
    ));
    let lvm = Lvm2::open(&mut metadata_pv).context("parsing LVM2 metadata")?;
    let descriptor = lvm
        .lvs()
        .find(|lv| lv.name() == logical_volume_name)
        .with_context(|| {
            format!(
                "LVM2 logical volume {}/{} no longer exists",
                lvm.vg_name(),
                logical_volume_name
            )
        })?;
    if descriptor.id() != logical_volume_id {
        bail!(
            "LVM2 logical volume {}/{} UUID changed; refusing an ambiguous match",
            lvm.vg_name(),
            logical_volume_name
        );
    }

    let data_opened = open_disk_image(image_path)?;
    validate_partition_range(
        data_opened.decoded_size,
        partition_start,
        partition_size,
        "LVM2 physical volume",
    )?;
    let data_pv = FromStd::new(OwnedPartitionSlice::new(
        data_opened.reader,
        partition_start,
        partition_size,
    ));
    let logical = lvm
        .open_lv_owned_by_id(logical_volume_id, data_pv)
        .map_err(|error| anyhow!("opening LVM2 logical volume: {error:?}"))?
        .with_context(|| {
            format!(
                "LVM2 logical volume {}/{} no longer exists",
                lvm.vg_name(),
                logical_volume_name
            )
        })?;
    Ok(Box::new(ToStd::new(logical)))
}

fn detect_logical_filesystem(
    reader: &mut dyn disk_forensic::container::ReadSeek,
) -> Result<String> {
    if let Some(filesystem) = detect_volume_filesystem_at(reader, 0)? {
        return Ok(filesystem.to_string());
    }
    if read_btrfs_superblock(reader, 0)?.is_some() {
        return Ok("BTRFS".to_string());
    }

    // XFS begins with XFSB at byte zero. KDFT can identify it even before a
    // native directory reader is available.
    let mut header = [0_u8; 65_536];
    reader.seek(SeekFrom::Start(0))?;
    let mut read = 0_usize;
    while read < header.len() {
        let count = reader.read(&mut header[read..])?;
        if count == 0 {
            break;
        }
        read += count;
    }
    if read >= 4 && &header[..4] == b"XFSB" {
        return Ok("XFS".to_string());
    }
    // Linux swap stores its signature in the last ten bytes of the first
    // memory page. Check all supported page sizes without assuming the host's.
    for page_size in [4_096_usize, 8_192, 16_384, 32_768, 65_536] {
        if read >= page_size && &header[page_size - 10..page_size] == b"SWAPSPACE2" {
            return Ok("SWAP".to_string());
        }
    }
    Ok("unknown".to_string())
}
