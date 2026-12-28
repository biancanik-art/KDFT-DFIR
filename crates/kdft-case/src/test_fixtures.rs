//! Scratch-evidence builders shared by KDFT known-answer tests.
//!
//! These helpers only ever create *new* files (`create_new`) inside a
//! caller-supplied scratch directory, or modify a scratch filesystem image the
//! caller has just formatted. They never open existing evidence. The module is
//! compiled for this crate's unit tests and, for downstream crates' tests, only
//! when the opt-in `test-fixtures` feature is enabled (dev-dependencies only).

use anyhow::{anyhow, bail, Context, Result};
use std::fs;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Scratch SUSE-style disk: one Btrfs filesystem in a Linux MBR partition
/// starting at LBA 2048, wrapped in a monolithic-sparse VMDK.
#[derive(Debug, Clone)]
pub struct PartitionedBtrfsVmdk {
    pub vmdk_path: PathBuf,
    pub partition_start: u64,
    pub filesystem_size: u64,
}

/// Scratch SUSE-style disk: one single-PV linear LVM2 logical volume holding
/// a real Btrfs filesystem, inside an MBR partition and sparse VMDK.
#[derive(Debug, Clone)]
pub struct LvmBtrfsVmdk {
    pub vmdk_path: PathBuf,
    pub partition_start: u64,
    pub logical_volume_size: u64,
    pub volume_group_name: String,
    pub logical_volume_name: String,
}

/// LVM2's on-disk CRC32 (reflected polynomial, fixed seed, no final xor).
fn lvm_crc(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Builds a deterministic single-PV, single-linear-LV LVM2 fixture around a
/// real Btrfs filesystem. Every output is created new in `scratch_dir`.
pub fn build_lvm_btrfs_vmdk(
    scratch_dir: &Path,
    label: &str,
    file_name: &[u8],
    payload: &[u8],
) -> Result<LvmBtrfsVmdk> {
    const SECTOR: u64 = 512;
    const IMAGE_BYTES: u64 = 128 * 1024 * 1024;
    const MDA_START: u64 = 4096;
    const MDA_SIZE: u64 = 1024 * 1024;
    const DATA_START: u64 = 2 * 1024 * 1024;
    const EXTENT_SECTORS: u64 = 8192; // 4 MiB
    const EXTENT_COUNT: u64 = IMAGE_BYTES / (EXTENT_SECTORS * SECTOR);
    const CRC_SEED: u32 = 0xf597_a6cf;

    let btrfs_path = scratch_dir.join("fixture-lvm-btrfs.img");
    let pv_path = scratch_dir.join("fixture-lvm-pv.img");
    let disk_path = scratch_dir.join("fixture-lvm-partitioned.img");
    let vmdk_path = scratch_dir.join("fixture-suse-lvm-btrfs.vmdk");

    let image = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&btrfs_path)?;
    image.set_len(IMAGE_BYTES)?;
    drop(image);
    let device = fs_core::FileDevice::open_rw(&btrfs_path)
        .map_err(|error| anyhow!("opening LVM Btrfs fixture device: {error}"))?;
    fs_btrfs::mkfs::format(
        &device,
        &fs_btrfs::mkfs::Options {
            label: Some(label.to_string()),
            ..Default::default()
        },
    )
    .map_err(|error| anyhow!("formatting LVM Btrfs fixture device: {error}"))?;
    drop(device);
    add_inline_file_to_btrfs_test_image(&btrfs_path, file_name, payload)?;

    let pv_ident = "0123456789ABCDEF0123456789ABCDEF";
    let pv_id = "012345-6789-ABCD-EF01-2345-6789-ABCDEF";
    let lv_id = "ABCDEF-0123-4567-89AB-CDEF-0123-456789";
    let vg_name = "rootvg";
    let lv_name = "rootlv";
    let pv_size = DATA_START + IMAGE_BYTES;
    let metadata = format!(
        r#"{vg_name} {{
id = "KDFTvg-0000-0000-0000-0000-0000-000001"
extent_size = {EXTENT_SECTORS}
physical_volumes {{
pv0 {{
id = "{pv_id}"
device = "/dev/sda2"
pe_start = {}
pe_count = {EXTENT_COUNT}
}}
}}
logical_volumes {{
{lv_name} {{
id = "{lv_id}"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
creation_time = 0
creation_host = "kdft-fixture"
segment_count = 1
segment1 {{
start_extent = 0
extent_count = {EXTENT_COUNT}
type = "striped"
stripe_count = 1
stripe_size = 64
stripes = ["pv0", 0]
}}
}}
}}
}}
"#,
        DATA_START / SECTOR
    );
    let metadata_bytes = metadata.as_bytes();
    if metadata_bytes.len() as u64 > MDA_SIZE - SECTOR {
        bail!("test LVM metadata exceeds its metadata area");
    }

    let mut label_sector = [0u8; SECTOR as usize];
    label_sector[0..8].copy_from_slice(b"LABELONE");
    label_sector[8..16].copy_from_slice(&1u64.to_le_bytes());
    label_sector[20..24].copy_from_slice(&32u32.to_le_bytes());
    label_sector[24..32].copy_from_slice(b"LVM2 001");
    label_sector[32..64].copy_from_slice(pv_ident.as_bytes());
    label_sector[64..72].copy_from_slice(&pv_size.to_le_bytes());
    label_sector[72..80].copy_from_slice(&DATA_START.to_le_bytes());
    label_sector[80..88].copy_from_slice(&IMAGE_BYTES.to_le_bytes());
    // One zero descriptor terminates the data-area list.
    label_sector[104..112].copy_from_slice(&MDA_START.to_le_bytes());
    label_sector[112..120].copy_from_slice(&MDA_SIZE.to_le_bytes());
    // Bytes 120..136 are the metadata-area terminator.
    let label_checksum = lvm_crc(CRC_SEED, &label_sector[20..]);
    label_sector[16..20].copy_from_slice(&label_checksum.to_le_bytes());

    let mut mda_header = [0u8; SECTOR as usize];
    mda_header[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    mda_header[20..24].copy_from_slice(&1u32.to_le_bytes());
    mda_header[24..32].copy_from_slice(&MDA_START.to_le_bytes());
    mda_header[32..40].copy_from_slice(&MDA_SIZE.to_le_bytes());
    mda_header[40..48].copy_from_slice(&SECTOR.to_le_bytes());
    mda_header[48..56].copy_from_slice(&(metadata_bytes.len() as u64).to_le_bytes());
    mda_header[56..60].copy_from_slice(&lvm_crc(CRC_SEED, metadata_bytes).to_le_bytes());
    // flags are zero and bytes 64..88 terminate the location list.
    let mda_checksum = lvm_crc(CRC_SEED, &mda_header[4..]);
    mda_header[0..4].copy_from_slice(&mda_checksum.to_le_bytes());

    let mut pv = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&pv_path)?;
    pv.set_len(pv_size)?;
    pv.seek(SeekFrom::Start(SECTOR))?;
    pv.write_all(&label_sector)?;
    pv.seek(SeekFrom::Start(MDA_START))?;
    pv.write_all(&mda_header)?;
    pv.seek(SeekFrom::Start(MDA_START + SECTOR))?;
    pv.write_all(metadata_bytes)?;
    pv.seek(SeekFrom::Start(DATA_START))?;
    let mut btrfs = fs::File::open(&btrfs_path)?;
    io::copy(&mut btrfs, &mut pv)?;
    pv.sync_all()?;
    drop(pv);

    let partition_start = write_single_linux_mbr_disk(&pv_path, &disk_path)?;
    let mut disk = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&disk_path)?;
    disk.seek(SeekFrom::Start(450))?; // first MBR entry's partition-type byte
    disk.write_all(&[0x8e])?; // Linux LVM
    disk.sync_all()?;
    drop(disk);
    write_monolithic_sparse_vmdk(&disk_path, &vmdk_path)?;

    Ok(LvmBtrfsVmdk {
        vmdk_path,
        partition_start,
        logical_volume_size: IMAGE_BYTES,
        volume_group_name: vg_name.to_string(),
        logical_volume_name: lv_name.to_string(),
    })
}

/// Builds a real single-device Btrfs filesystem (via rust-fs-btrfs mkfs),
/// adds one inline root-directory file, partitions it and wraps it in a VMDK.
/// `scratch_dir` must already exist; the three output files must not.
pub fn build_partitioned_btrfs_vmdk(
    scratch_dir: &Path,
    label: &str,
    file_name: &[u8],
    payload: &[u8],
) -> Result<PartitionedBtrfsVmdk> {
    const IMAGE_BYTES: u64 = 128 * 1024 * 1024;
    let image_path = scratch_dir.join("fixture-btrfs.img");
    let disk_path = scratch_dir.join("fixture-partitioned.img");
    let vmdk_path = scratch_dir.join("fixture-suse-single-device.vmdk");
    let image = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&image_path)?;
    image.set_len(IMAGE_BYTES)?;
    drop(image);
    let device = fs_core::FileDevice::open_rw(&image_path)
        .map_err(|error| anyhow!("opening Btrfs fixture device: {error}"))?;
    fs_btrfs::mkfs::format(
        &device,
        &fs_btrfs::mkfs::Options {
            label: Some(label.to_string()),
            ..Default::default()
        },
    )
    .map_err(|error| anyhow!("formatting Btrfs fixture device: {error}"))?;
    drop(device);
    add_inline_file_to_btrfs_test_image(&image_path, file_name, payload)?;
    let partition_start = write_single_linux_mbr_disk(&image_path, &disk_path)?;
    write_monolithic_sparse_vmdk(&disk_path, &vmdk_path)?;
    Ok(PartitionedBtrfsVmdk {
        vmdk_path,
        partition_start,
        filesystem_size: IMAGE_BYTES,
    })
}

/// Streams a logical disk into the same monolithic-sparse VMDK shape as
/// the in-memory test VMDK builder, but supports enough grain tables for
/// a real Btrfs filesystem. Keeping this path streaming avoids holding a
/// second 128 MiB copy of the scratch evidence in memory.
pub fn write_monolithic_sparse_vmdk(logical_disk: &Path, destination: &Path) -> Result<()> {
    const SECTOR_SIZE: u64 = 512;
    const GRAIN_SECTORS: u64 = 8;
    const GRAIN_BYTES: u64 = GRAIN_SECTORS * SECTOR_SIZE;
    const DESCRIPTOR_OFFSET: u64 = 1;
    const DESCRIPTOR_SECTORS: u64 = 20;
    const ENTRIES_PER_GRAIN_TABLE: u64 = 512;
    const GRAIN_TABLE_SECTORS: u64 = 4;

    let logical_size = fs::metadata(logical_disk)?.len();
    let grain_count = logical_size.div_ceil(GRAIN_BYTES).max(1);
    let grain_table_count = grain_count.div_ceil(ENTRIES_PER_GRAIN_TABLE);
    let grain_directory_sectors = (grain_table_count * 4).div_ceil(SECTOR_SIZE).max(1);
    let grain_directory_sector = DESCRIPTOR_OFFSET + DESCRIPTOR_SECTORS;
    let redundant_grain_directory_sector = grain_directory_sector + grain_directory_sectors;
    let grain_tables_sector = redundant_grain_directory_sector + grain_directory_sectors;
    let grain_tables_sectors = grain_table_count * GRAIN_TABLE_SECTORS;
    let first_grain_sector = grain_tables_sector + grain_tables_sectors;
    let capacity_sectors = grain_count * GRAIN_SECTORS;

    let mut header = vec![0u8; SECTOR_SIZE as usize];
    header[0..4].copy_from_slice(&0x564D_444Bu32.to_le_bytes());
    header[4..8].copy_from_slice(&1u32.to_le_bytes());
    header[12..20].copy_from_slice(&capacity_sectors.to_le_bytes());
    header[20..28].copy_from_slice(&GRAIN_SECTORS.to_le_bytes());
    header[28..36].copy_from_slice(&DESCRIPTOR_OFFSET.to_le_bytes());
    header[36..44].copy_from_slice(&DESCRIPTOR_SECTORS.to_le_bytes());
    header[44..48].copy_from_slice(&(ENTRIES_PER_GRAIN_TABLE as u32).to_le_bytes());
    header[48..56].copy_from_slice(&redundant_grain_directory_sector.to_le_bytes());
    header[56..64].copy_from_slice(&grain_directory_sector.to_le_bytes());
    header[64..72].copy_from_slice(&first_grain_sector.to_le_bytes());
    header[73] = b'\n';
    header[74] = b' ';
    header[75] = b'\r';
    header[76] = b'\n';

    let mut descriptor = vec![0u8; (DESCRIPTOR_SECTORS * SECTOR_SIZE) as usize];
    let descriptor_text = concat!(
        "# Disk DescriptorFile\n",
        "version=1\n",
        "CID=fffffffd\n",
        "parentCID=ffffffff\n",
        "createType=\"monolithicSparse\"\n"
    );
    descriptor[..descriptor_text.len()].copy_from_slice(descriptor_text.as_bytes());

    let mut grain_directory = vec![0u8; (grain_directory_sectors * SECTOR_SIZE) as usize];
    for table in 0..grain_table_count {
        let table_sector = grain_tables_sector + table * GRAIN_TABLE_SECTORS;
        let at = usize::try_from(table * 4)?;
        grain_directory[at..at + 4].copy_from_slice(&u32::try_from(table_sector)?.to_le_bytes());
    }
    let redundant_grain_directory = grain_directory.clone();

    let mut grain_tables = vec![0u8; (grain_tables_sectors * SECTOR_SIZE) as usize];
    for grain in 0..grain_count {
        let grain_sector = first_grain_sector + grain * GRAIN_SECTORS;
        let at = usize::try_from(grain * 4)?;
        grain_tables[at..at + 4].copy_from_slice(&u32::try_from(grain_sector)?.to_le_bytes());
    }

    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(destination)?;
    output.write_all(&header)?;
    output.write_all(&descriptor)?;
    output.write_all(&grain_directory)?;
    output.write_all(&redundant_grain_directory)?;
    output.write_all(&grain_tables)?;
    let mut source = fs::File::open(logical_disk)?;
    io::copy(&mut source, &mut output)?;
    output.set_len(first_grain_sector * SECTOR_SIZE + grain_count * GRAIN_BYTES)?;
    output.sync_all()?;
    Ok(())
}

/// Places a filesystem image in one ordinary Linux MBR partition. This
/// models the partitioned SUSE VMDKs examiners actually attach, while the
/// source volume remains a separate scratch fixture for direct-reader
/// assertions.
pub fn write_single_linux_mbr_disk(filesystem_image: &Path, destination: &Path) -> Result<u64> {
    const SECTOR_SIZE: u64 = 512;
    const PARTITION_START_LBA: u32 = 2048;
    const PARTITION_START: u64 = PARTITION_START_LBA as u64 * SECTOR_SIZE;

    let filesystem_size = fs::metadata(filesystem_image)?.len();
    if filesystem_size == 0 || filesystem_size % SECTOR_SIZE != 0 {
        bail!("test filesystem image must occupy whole non-empty sectors");
    }
    let partition_sectors = u32::try_from(filesystem_size / SECTOR_SIZE)
        .context("test filesystem is too large for an MBR partition")?;
    let mut mbr = [0u8; SECTOR_SIZE as usize];
    let entry = &mut mbr[446..462];
    entry[0] = 0; // not bootable
    entry[4] = 0x83; // Linux filesystem
    entry[8..12].copy_from_slice(&PARTITION_START_LBA.to_le_bytes());
    entry[12..16].copy_from_slice(&partition_sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let mut output = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(destination)?;
    output.write_all(&mbr)?;
    output.seek(SeekFrom::Start(PARTITION_START))?;
    let mut source = fs::File::open(filesystem_image)?;
    io::copy(&mut source, &mut output)?;
    output.sync_all()?;
    Ok(PARTITION_START)
}

/// Adds one inline file to the default subvolume of a fresh test-only
/// Btrfs image. The formatter already produced the independently parsed
/// superblock, chunk map, root tree and filesystem tree. This helper only
/// extends that existing filesystem-tree leaf so the KDFT integration can
/// prove directory lookup, VMDK decoding, indexing and logical byte reads.
pub fn add_inline_file_to_btrfs_test_image(
    image_path: &Path,
    name: &[u8],
    payload: &[u8],
) -> Result<()> {
    use fs_btrfs::chunk::DiskKey;
    use fs_btrfs::tree_write::{build_leaf, BlockIdentity, LeafItem};

    const FILE_INODE: u64 = fs_btrfs::inode::FIRST_FREE_OBJECTID + 1;
    const DIR_INDEX_KEY: u8 = 96;

    fn key(objectid: u64, key_type: u8, offset: u64) -> DiskKey {
        DiskKey {
            objectid,
            key_type,
            offset,
        }
    }

    fn inode_item(size: u64, mode: u32) -> Vec<u8> {
        use fs_btrfs::inode::{offsets, INODE_ITEM_SIZE};
        let mut item = vec![0u8; INODE_ITEM_SIZE];
        item[offsets::GENERATION..offsets::GENERATION + 8].copy_from_slice(&1u64.to_le_bytes());
        item[offsets::TRANSID..offsets::TRANSID + 8].copy_from_slice(&1u64.to_le_bytes());
        item[offsets::SIZE..offsets::SIZE + 8].copy_from_slice(&size.to_le_bytes());
        item[offsets::NLINK..offsets::NLINK + 4].copy_from_slice(&1u32.to_le_bytes());
        item[offsets::UID..offsets::UID + 4].copy_from_slice(&1000u32.to_le_bytes());
        item[offsets::GID..offsets::GID + 4].copy_from_slice(&1000u32.to_le_bytes());
        item[offsets::MODE..offsets::MODE + 4].copy_from_slice(&mode.to_le_bytes());
        for timestamp in [
            offsets::ATIME,
            offsets::CTIME,
            offsets::MTIME,
            offsets::OTIME,
        ] {
            item[timestamp..timestamp + 8].copy_from_slice(&1_700_000_000u64.to_le_bytes());
        }
        item
    }

    fn inode_ref(index: u64, name: &[u8]) -> Vec<u8> {
        let mut item = index.to_le_bytes().to_vec();
        item.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        item.extend_from_slice(name);
        item
    }

    fn directory_item(name: &[u8], generation: u64) -> Vec<u8> {
        let mut item = Vec::with_capacity(30 + name.len());
        item.extend_from_slice(&FILE_INODE.to_le_bytes());
        item.push(fs_btrfs::inode::INODE_ITEM_KEY);
        item.extend_from_slice(&0u64.to_le_bytes());
        item.extend_from_slice(&generation.to_le_bytes());
        item.extend_from_slice(&0u16.to_le_bytes());
        item.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        item.push(1); // BTRFS_FT_REG_FILE
        item.extend_from_slice(name);
        item
    }

    fn inline_extent(payload: &[u8], generation: u64) -> Vec<u8> {
        let mut item = Vec::with_capacity(21 + payload.len());
        item.extend_from_slice(&generation.to_le_bytes());
        item.extend_from_slice(&u64::try_from(payload.len()).unwrap().to_le_bytes());
        item.push(0); // compression
        item.push(0); // encryption
        item.extend_from_slice(&0u16.to_le_bytes()); // other encoding
        item.push(0); // BTRFS_FILE_EXTENT_INLINE
        item.extend_from_slice(payload);
        item
    }

    let device = Arc::new(
        fs_core::FileDevice::open(image_path)
            .map_err(|error| anyhow!("opening Btrfs test image: {error}"))?,
    );
    let filesystem = fs_btrfs::Filesystem::mount(device)
        .map_err(|error| anyhow!("mounting Btrfs test image: {error}"))?;
    let fs_tree_root = filesystem
        .root_tree_items()?
        .into_iter()
        .find(|(objectid, key_type, _, _)| {
            *objectid == fs_btrfs::fs::FS_TREE_OBJECTID && *key_type == fs_btrfs::fs::ROOT_ITEM_KEY
        })
        .and_then(|(_, _, _, data)| {
            data.get(fs_btrfs::fs::root_item::BYTENR..fs_btrfs::fs::root_item::BYTENR + 8)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u64::from_le_bytes)
        })
        .context("fresh Btrfs image has no readable default-subvolume root")?;
    let block = filesystem.read_tree_block(fs_tree_root)?;
    let existing = block
        .body
        .items()
        .context("fresh Btrfs filesystem-tree root is not a leaf")?;
    let mut items = existing
        .iter()
        .map(|item| {
            Ok((
                item.key,
                block
                    .item_data(item)
                    .context("Btrfs leaf item points outside its block")?
                    .to_vec(),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let generation = block.header.generation;
    items.extend([
        (
            key(FILE_INODE, fs_btrfs::inode::INODE_ITEM_KEY, 0),
            inode_item(payload.len() as u64, 0o100644),
        ),
        (
            key(
                FILE_INODE,
                fs_btrfs::inode::INODE_REF_KEY,
                fs_btrfs::inode::FIRST_FREE_OBJECTID,
            ),
            inode_ref(2, name),
        ),
        (
            key(FILE_INODE, fs_btrfs::fs::EXTENT_DATA_KEY, 0),
            inline_extent(payload, generation),
        ),
        (
            key(
                fs_btrfs::inode::FIRST_FREE_OBJECTID,
                fs_btrfs::dir::DIR_ITEM_KEY,
                fs_btrfs::dir::name_hash(name),
            ),
            directory_item(name, generation),
        ),
        (
            key(fs_btrfs::inode::FIRST_FREE_OBJECTID, DIR_INDEX_KEY, 2),
            directory_item(name, generation),
        ),
    ]);
    items.sort_by(|left, right| fs_btrfs::btree::compare_keys(&left.0, &right.0));
    let borrowed = items
        .iter()
        .map(|(key, data)| LeafItem {
            key: *key,
            data: data.as_slice(),
        })
        .collect::<Vec<_>>();
    let rebuilt = build_leaf(
        filesystem.superblock(),
        BlockIdentity {
            bytenr: block.header.bytenr,
            owner: block.header.owner,
            generation,
            level: 0,
            flags: block.header.flags,
            chunk_tree_uuid: block.header.chunk_tree_uuid,
        },
        &borrowed,
    )?;
    let mut physical_offsets = Vec::new();
    for mirror in 0..4 {
        match filesystem.chunk_map().map_mirror(fs_tree_root, mirror) {
            Ok(mapping) => {
                if mapping.len < rebuilt.len() as u64 {
                    bail!("Btrfs filesystem-tree mapping is shorter than one node");
                }
                if !physical_offsets.contains(&mapping.physical) {
                    physical_offsets.push(mapping.physical);
                }
            }
            Err(_) if mirror > 0 => break,
            Err(error) => return Err(error.into()),
        }
    }
    drop(filesystem);

    let mut image = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(image_path)?;
    for physical in physical_offsets {
        image.seek(SeekFrom::Start(physical))?;
        image.write_all(&rebuilt)?;
    }
    image.sync_all()?;
    Ok(())
}

/// Scratch Linux disk: one XFS v5 filesystem in an MBR Linux partition
/// starting at LBA 2048, wrapped in a monolithic-sparse VMDK.
#[derive(Debug, Clone)]
pub struct PartitionedXfsVmdk {
    pub vmdk_path: PathBuf,
    pub partition_start: u64,
    pub filesystem_size: u64,
}

/// Scratch Linux disk: one single-PV linear LVM2 logical volume holding an
/// XFS v5 filesystem, inside an MBR LVM partition (type 0x8e) and sparse VMDK.
#[derive(Debug, Clone)]
pub struct LvmXfsVmdk {
    pub vmdk_path: PathBuf,
    pub partition_start: u64,
    pub logical_volume_size: u64,
    pub volume_group_name: String,
    pub logical_volume_name: String,
}

pub fn pack_xfs_extent(
    startoff: u64,
    startblock: u64,
    blockcount: u64,
    unwritten: bool,
) -> [u8; 16] {
    let flag_bit = if unwritten { 1u64 << 63 } else { 0 };
    let l0 = flag_bit | ((startoff & ((1u64 << 54) - 1)) << 9) | ((startblock >> 43) & 0x1FF);
    let l1 = ((startblock & ((1u64 << 43) - 1)) << 21) | (blockcount & ((1u64 << 21) - 1));
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&l0.to_be_bytes());
    out[8..16].copy_from_slice(&l1.to_be_bytes());
    out
}

pub fn stamp_xfs_crc32c(buf: &mut [u8], crc_offset: usize) {
    let crc = crate::xfs_reader::xfs_crc32c(buf, crc_offset).expect("valid crc offset");
    buf[crc_offset..crc_offset + 4].copy_from_slice(&crc.to_le_bytes());
}

/// Builds a deterministic 4 MiB XFS v5 image (1 AG, 4096-byte blocks, 512-byte
/// sectors and v3 inodes, valid CRC32C on superblock, inodes, and dir3 block).
///
/// Layout:
/// - `/` (inode 128, short-form LOCAL):
///   - `etc` (inode 129, single-block XDB3 directory at fsblock 20)
///   - `inline.txt` (inode 130, LOCAL inline regular file)
///   - `note.txt` (inode 131, EXTENTS regular file at fsblock 21 with `note_payload`)
///   - `latest.lnk` (inode 132, LOCAL symlink -> `/etc/os-release`)
///   - `sparse.bin` (inode 134, EXTENTS regular file: block 0 at fsblock 22, hole at block 1, block 2 at fsblock 23)
/// - `/etc/os-release` (inode 133, EXTENTS regular file at fsblock 24 with `nested_payload`)
pub fn build_deterministic_xfs_v5_image(
    label: &str,
    note_payload: &[u8],
    nested_payload: &[u8],
) -> Vec<u8> {
    const BLOCK_SIZE: usize = 4096;
    const SECT_SIZE: usize = 512;
    const INODE_SIZE: usize = 512;
    const AG_BLOCKS: u32 = 1024; // 4 MiB
    const TOTAL_BYTES: usize = AG_BLOCKS as usize * BLOCK_SIZE;
    const ROOT_INO: u64 = 128; // block 16, offset 0
    const ETC_INO: u64 = 129;
    const INLINE_INO: u64 = 130;
    const NOTE_INO: u64 = 131;
    const LINK_INO: u64 = 132;
    const NESTED_INO: u64 = 133;
    const SPARSE_INO: u64 = 134;
    const UUID: [u8; 16] = [
        0x4B, 0x44, 0x46, 0x54, 0x58, 0x46, 0x53, 0x35, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07,
    ];

    let mut img = vec![0u8; TOTAL_BYTES];

    // 1. Primary v5 superblock at offset 0.
    let sb = &mut img[0..SECT_SIZE];
    sb[0..4].copy_from_slice(b"XFSB");
    sb[4..8].copy_from_slice(&(BLOCK_SIZE as u32).to_be_bytes());
    sb[8..16].copy_from_slice(&u64::from(AG_BLOCKS).to_be_bytes()); // dblocks
    sb[32..48].copy_from_slice(&UUID);
    sb[48..56].copy_from_slice(&64u64.to_be_bytes()); // internal logstart
    sb[56..64].copy_from_slice(&ROOT_INO.to_be_bytes());
    sb[84..88].copy_from_slice(&AG_BLOCKS.to_be_bytes()); // agblocks
    sb[88..92].copy_from_slice(&1u32.to_be_bytes()); // agcount
    sb[96..100].copy_from_slice(&16u32.to_be_bytes()); // logblocks
    sb[100..102].copy_from_slice(&0xB4A5u16.to_be_bytes()); // v5
    sb[102..104].copy_from_slice(&(SECT_SIZE as u16).to_be_bytes());
    sb[104..106].copy_from_slice(&(INODE_SIZE as u16).to_be_bytes());
    sb[106..108].copy_from_slice(&8u16.to_be_bytes()); // inopblock
    let label_bytes = label.as_bytes();
    let copy_len = label_bytes.len().min(12);
    sb[108..108 + copy_len].copy_from_slice(&label_bytes[..copy_len]);
    sb[120] = 12; // blocklog
    sb[121] = 9; // sectlog
    sb[122] = 9; // inodelog
    sb[123] = 3; // inopblog
    sb[124] = 10; // agblklog
    sb[192] = 0; // dirblklog
    sb[216..220].copy_from_slice(&0x0001u32.to_be_bytes()); // INCOMPAT_FTYPE
    stamp_xfs_crc32c(sb, 224);

    let write_v3_inode = |img: &mut [u8],
                          ino: u64,
                          mode: u16,
                          format: u8,
                          size: u64,
                          nblocks: u64,
                          nextents: u32,
                          fork: &[u8]| {
        let off = ((ino >> 3) as usize) * BLOCK_SIZE + ((ino & 7) as usize) * INODE_SIZE;
        let node = &mut img[off..off + INODE_SIZE];
        node[0..2].copy_from_slice(b"IN");
        node[2..4].copy_from_slice(&mode.to_be_bytes());
        node[4] = 3; // v3
        node[5] = format;
        node[8..12].copy_from_slice(&1000u32.to_be_bytes()); // uid
        node[12..16].copy_from_slice(&1000u32.to_be_bytes()); // gid
        node[16..20].copy_from_slice(&1u32.to_be_bytes()); // nlink
        for ts_off in [32usize, 40, 48, 128] {
            node[ts_off..ts_off + 4].copy_from_slice(&1_700_000_000i32.to_be_bytes());
        }
        node[56..64].copy_from_slice(&size.to_be_bytes());
        node[64..72].copy_from_slice(&nblocks.to_be_bytes());
        node[76..80].copy_from_slice(&nextents.to_be_bytes());
        node[92..96].copy_from_slice(&1u32.to_be_bytes()); // gen
        node[136..144].copy_from_slice(&ino.to_be_bytes());
        node[144..160].copy_from_slice(&UUID);
        node[176..176 + fork.len()].copy_from_slice(fork);
        stamp_xfs_crc32c(node, 100);
    };

    // 2. Root short-form directory (inode 128) with ftype enabled, 4-byte inos.
    let mut root_sf = Vec::new();
    root_sf.push(5); // count
    root_sf.push(0); // i8count = 0 (32-bit inos)
    root_sf.extend_from_slice(&(ROOT_INO as u32).to_be_bytes()); // parent
    let mut push_sf = |name: &[u8], ftype: u8, ino: u64| {
        root_sf.push(name.len() as u8);
        root_sf.extend_from_slice(&0u16.to_be_bytes());
        root_sf.extend_from_slice(name);
        root_sf.push(ftype);
        root_sf.extend_from_slice(&(ino as u32).to_be_bytes());
    };
    push_sf(b"etc", 2, ETC_INO);
    push_sf(b"inline.txt", 1, INLINE_INO);
    push_sf(b"note.txt", 1, NOTE_INO);
    push_sf(b"latest.lnk", 7, LINK_INO);
    push_sf(b"sparse.bin", 1, SPARSE_INO);
    write_v3_inode(
        &mut img,
        ROOT_INO,
        0o040755,
        1, // LOCAL
        root_sf.len() as u64,
        0,
        0,
        &root_sf,
    );

    // 3. Nested `/etc` single-block XDB3 directory (inode 129 -> fsblock 20).
    let etc_ext = pack_xfs_extent(0, 20, 1, false);
    write_v3_inode(
        &mut img,
        ETC_INO,
        0o040755,
        2, // EXTENTS
        BLOCK_SIZE as u64,
        1,
        1,
        &etc_ext,
    );
    {
        let blk = &mut img[20 * BLOCK_SIZE..21 * BLOCK_SIZE];
        blk[0..4].copy_from_slice(&0x5844_4233u32.to_be_bytes()); // XDB3
        blk[24..40].copy_from_slice(&UUID);
        blk[40..48].copy_from_slice(&ETC_INO.to_be_bytes());
        let mut pos = 64usize;
        let write_dirent = |blk: &mut [u8], pos: &mut usize, ino: u64, name: &[u8], ftype: u8| {
            let start = *pos;
            blk[start..start + 8].copy_from_slice(&ino.to_be_bytes());
            blk[start + 8] = name.len() as u8;
            blk[start + 9..start + 9 + name.len()].copy_from_slice(name);
            blk[start + 9 + name.len()] = ftype;
            let raw_len = 9 + name.len() + 1 + 2;
            let entry_len = (raw_len + 7) & !7;
            blk[start + entry_len - 2..start + entry_len]
                .copy_from_slice(&(start as u16).to_be_bytes());
            *pos += entry_len;
        };
        write_dirent(blk, &mut pos, ETC_INO, b".", 2);
        write_dirent(blk, &mut pos, ROOT_INO, b"..", 2);
        // Insert an unused freespace gap (0xFFFF) before the real entry to test skipping.
        let free_len = 16usize;
        blk[pos..pos + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
        blk[pos + 2..pos + 4].copy_from_slice(&(free_len as u16).to_be_bytes());
        pos += free_len;
        write_dirent(blk, &mut pos, NESTED_INO, b"os-release", 1);
        // Fill remaining space up to leaf table with a single unused entry.
        let leaf_count = 3u32;
        let entries_end = BLOCK_SIZE - 8 - (leaf_count as usize) * 8;
        let rem = entries_end - pos;
        blk[pos..pos + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
        blk[pos + 2..pos + 4].copy_from_slice(&(rem as u16).to_be_bytes());
        blk[BLOCK_SIZE - 8..BLOCK_SIZE - 4].copy_from_slice(&leaf_count.to_be_bytes());
        blk[BLOCK_SIZE - 4..BLOCK_SIZE].copy_from_slice(&0u32.to_be_bytes());
        stamp_xfs_crc32c(blk, 4);
    }

    // 4. Local inline regular file `/inline.txt` (inode 130).
    let inline_payload = b"XFS local inline payload\n";
    write_v3_inode(
        &mut img,
        INLINE_INO,
        0o100644,
        1, // LOCAL
        inline_payload.len() as u64,
        0,
        0,
        inline_payload,
    );

    // 5. Extent-based regular file `/note.txt` (inode 131 -> fsblock 21).
    assert!(note_payload.len() <= BLOCK_SIZE);
    img[21 * BLOCK_SIZE..21 * BLOCK_SIZE + note_payload.len()].copy_from_slice(note_payload);
    let note_ext = pack_xfs_extent(0, 21, 1, false);
    write_v3_inode(
        &mut img,
        NOTE_INO,
        0o100644,
        2, // EXTENTS
        note_payload.len() as u64,
        1,
        1,
        &note_ext,
    );

    // 6. Local symlink `/latest.lnk` (inode 132 -> `/etc/os-release`).
    let link_target = b"/etc/os-release";
    write_v3_inode(
        &mut img,
        LINK_INO,
        0o120777,
        1, // LOCAL
        link_target.len() as u64,
        0,
        0,
        link_target,
    );

    // 7. Nested regular file `/etc/os-release` (inode 133 -> fsblock 24).
    assert!(nested_payload.len() <= BLOCK_SIZE);
    img[24 * BLOCK_SIZE..24 * BLOCK_SIZE + nested_payload.len()].copy_from_slice(nested_payload);
    let nested_ext = pack_xfs_extent(0, 24, 1, false);
    write_v3_inode(
        &mut img,
        NESTED_INO,
        0o100644,
        2, // EXTENTS
        nested_payload.len() as u64,
        1,
        1,
        &nested_ext,
    );

    // 8. Sparse extent-based regular file `/sparse.bin` (inode 134):
    // logical block 0 -> fsblock 22 ("HEAD"), block 1 -> sparse hole (zeroes), block 2 -> fsblock 23 ("TAIL").
    img[22 * BLOCK_SIZE..22 * BLOCK_SIZE + 4].copy_from_slice(b"HEAD");
    img[23 * BLOCK_SIZE..23 * BLOCK_SIZE + 4].copy_from_slice(b"TAIL");
    let mut sparse_exts = Vec::with_capacity(32);
    sparse_exts.extend_from_slice(&pack_xfs_extent(0, 22, 1, false));
    sparse_exts.extend_from_slice(&pack_xfs_extent(2, 23, 1, false));
    write_v3_inode(
        &mut img,
        SPARSE_INO,
        0o100644,
        2, // EXTENTS
        (2 * BLOCK_SIZE + 4) as u64,
        2,
        2,
        &sparse_exts,
    );

    img
}

/// Builds a partitioned XFS v5 filesystem in an MBR Linux partition (LBA 2048),
/// wrapped in a monolithic-sparse VMDK.
pub fn build_partitioned_xfs_vmdk(
    scratch_dir: &Path,
    label: &str,
    note_payload: &[u8],
    nested_payload: &[u8],
) -> Result<PartitionedXfsVmdk> {
    let xfs_bytes = build_deterministic_xfs_v5_image(label, note_payload, nested_payload);
    let xfs_path = scratch_dir.join("fixture-xfs.img");
    let disk_path = scratch_dir.join("fixture-xfs-partitioned.img");
    let vmdk_path = scratch_dir.join("fixture-linux-xfs.vmdk");
    fs::write(&xfs_path, &xfs_bytes)?;
    let partition_start = write_single_linux_mbr_disk(&xfs_path, &disk_path)?;
    write_monolithic_sparse_vmdk(&disk_path, &vmdk_path)?;
    Ok(PartitionedXfsVmdk {
        vmdk_path,
        partition_start,
        filesystem_size: xfs_bytes.len() as u64,
    })
}

/// Builds a single-PV linear LVM2 logical volume holding a deterministic XFS v5
/// filesystem inside an MBR LVM partition (type 0x8e) and sparse VMDK.
pub fn build_lvm_xfs_vmdk(
    scratch_dir: &Path,
    label: &str,
    note_payload: &[u8],
    nested_payload: &[u8],
) -> Result<LvmXfsVmdk> {
    const SECTOR: u64 = 512;
    const MDA_START: u64 = 4096;
    const MDA_SIZE: u64 = 1024 * 1024;
    const DATA_START: u64 = 2 * 1024 * 1024;
    const EXTENT_SECTORS: u64 = 8192; // 4 MiB
    const CRC_SEED: u32 = 0xf597_a6cf;

    let xfs_bytes = build_deterministic_xfs_v5_image(label, note_payload, nested_payload);
    let image_bytes = xfs_bytes.len() as u64;
    let extent_count = image_bytes / (EXTENT_SECTORS * SECTOR);
    if image_bytes == 0 || !image_bytes.is_multiple_of(EXTENT_SECTORS * SECTOR) {
        bail!("XFS LVM fixture size must be a positive multiple of 4 MiB");
    }

    let xfs_path = scratch_dir.join("fixture-lvm-xfs.img");
    let pv_path = scratch_dir.join("fixture-lvm-xfs-pv.img");
    let disk_path = scratch_dir.join("fixture-lvm-xfs-disk.img");
    let vmdk_path = scratch_dir.join("fixture-linux-lvm-xfs.vmdk");
    fs::write(&xfs_path, &xfs_bytes)?;

    let pv_ident = "1123456789ABCDEF0123456789ABCDEF";
    let pv_id = "112345-6789-ABCD-EF01-2345-6789-ABCDEF";
    let lv_id = "BBCDEF-0123-4567-89AB-CDEF-0123-456789";
    let vg_name = "xfsvg";
    let lv_name = "rootlv";
    let pv_size = DATA_START + image_bytes;
    let metadata = format!(
        r#"{vg_name} {{
id = "KDFTvg-0000-0000-0000-0000-0000-000002"
extent_size = {EXTENT_SECTORS}
physical_volumes {{
pv0 {{
id = "{pv_id}"
device = "/dev/sda2"
pe_start = {}
pe_count = {extent_count}
}}
}}
logical_volumes {{
{lv_name} {{
id = "{lv_id}"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
creation_time = 0
creation_host = "kdft-fixture"
segment_count = 1
segment1 {{
start_extent = 0
extent_count = {extent_count}
type = "striped"
stripe_count = 1
stripe_size = 64
stripes = ["pv0", 0]
}}
}}
}}
}}
"#,
        DATA_START / SECTOR
    );
    let metadata_bytes = metadata.as_bytes();

    let mut label_sector = [0u8; SECTOR as usize];
    label_sector[0..8].copy_from_slice(b"LABELONE");
    label_sector[8..16].copy_from_slice(&1u64.to_le_bytes());
    label_sector[20..24].copy_from_slice(&32u32.to_le_bytes());
    label_sector[24..32].copy_from_slice(b"LVM2 001");
    label_sector[32..64].copy_from_slice(pv_ident.as_bytes());
    label_sector[64..72].copy_from_slice(&pv_size.to_le_bytes());
    label_sector[72..80].copy_from_slice(&DATA_START.to_le_bytes());
    label_sector[80..88].copy_from_slice(&image_bytes.to_le_bytes());
    label_sector[104..112].copy_from_slice(&MDA_START.to_le_bytes());
    label_sector[112..120].copy_from_slice(&MDA_SIZE.to_le_bytes());
    let label_checksum = lvm_crc(CRC_SEED, &label_sector[20..]);
    label_sector[16..20].copy_from_slice(&label_checksum.to_le_bytes());

    let mut mda_header = [0u8; SECTOR as usize];
    mda_header[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    mda_header[20..24].copy_from_slice(&1u32.to_le_bytes());
    mda_header[24..32].copy_from_slice(&MDA_START.to_le_bytes());
    mda_header[32..40].copy_from_slice(&MDA_SIZE.to_le_bytes());
    mda_header[40..48].copy_from_slice(&SECTOR.to_le_bytes());
    mda_header[48..56].copy_from_slice(&(metadata_bytes.len() as u64).to_le_bytes());
    mda_header[56..60].copy_from_slice(&lvm_crc(CRC_SEED, metadata_bytes).to_le_bytes());
    let mda_checksum = lvm_crc(CRC_SEED, &mda_header[4..]);
    mda_header[0..4].copy_from_slice(&mda_checksum.to_le_bytes());

    let mut pv = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&pv_path)?;
    pv.set_len(pv_size)?;
    pv.seek(SeekFrom::Start(SECTOR))?;
    pv.write_all(&label_sector)?;
    pv.seek(SeekFrom::Start(MDA_START))?;
    pv.write_all(&mda_header)?;
    pv.seek(SeekFrom::Start(MDA_START + SECTOR))?;
    pv.write_all(metadata_bytes)?;
    pv.seek(SeekFrom::Start(DATA_START))?;
    pv.write_all(&xfs_bytes)?;
    pv.sync_all()?;
    drop(pv);

    let partition_start = write_single_linux_mbr_disk(&pv_path, &disk_path)?;
    let mut disk = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&disk_path)?;
    disk.seek(SeekFrom::Start(450))?;
    disk.write_all(&[0x8e])?;
    disk.sync_all()?;
    drop(disk);
    write_monolithic_sparse_vmdk(&disk_path, &vmdk_path)?;

    Ok(LvmXfsVmdk {
        vmdk_path,
        partition_start,
        logical_volume_size: image_bytes,
        volume_group_name: vg_name.to_string(),
        logical_volume_name: lv_name.to_string(),
    })
}

/// Scratch SUSE-style disk: one single-PV linear LVM2 logical volume
/// (`rootvg/homelv`) holding a deterministic EXT4 filesystem with Linux shell
/// histories, auth/package logs, and an unsupported binary `wtmp` source,
/// inside an MBR Linux LVM partition (type 0x8e) and sparse VMDK.
#[derive(Debug, Clone)]
pub struct LvmExtVmdk {
    pub vmdk_path: PathBuf,
    pub partition_start: u64,
    pub logical_volume_size: u64,
    pub volume_group_name: String,
    pub logical_volume_name: String,
}

fn build_deterministic_linux_ext4_image() -> Vec<u8> {
    const BS: usize = 1024;
    const TOTAL_BLOCKS: usize = 4096; // 4 MiB = 1 LVM2 extent
    const EXTENTS_FLAG: u32 = 0x0008_0000;

    let mut img = vec![0_u8; TOTAL_BLOCKS * BS];
    let put_u32 = |buf: &mut [u8], off: usize, value: u32| {
        buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
    };
    let put_u16 = |buf: &mut [u8], off: usize, value: u16| {
        buf[off..off + 2].copy_from_slice(&value.to_le_bytes());
    };
    let write_extent_inode =
        |buf: &mut [u8], ino: usize, mode: u16, size: u32, links: u16, data_block: u32| {
            let off = 5 * BS + (ino - 1) * 128;
            put_u16(buf, off, mode);
            put_u32(buf, off + 4, size);
            put_u16(buf, off + 26, links);
            put_u32(buf, off + 28, 2); // 512-byte blocks
            put_u32(buf, off + 32, EXTENTS_FLAG);
            let blk = off + 40;
            buf[blk] = 0x0A;
            buf[blk + 1] = 0xF3;
            put_u16(buf, blk + 2, 1); // eh_entries
            put_u16(buf, blk + 4, 4); // eh_max
            put_u16(buf, blk + 6, 0); // eh_depth = leaf
            put_u32(buf, blk + 8, 0); // eh_generation
            put_u32(buf, blk + 12, 0); // ee_block
            put_u16(buf, blk + 16, 1); // ee_len = 1 block
            put_u16(buf, blk + 18, 0); // ee_start_hi
            put_u32(buf, blk + 20, data_block); // ee_start_lo
        };
    let write_dir_block = |buf: &mut [u8], block: usize, entries: &[(u32, u8, &str)]| {
        let mut cursor = block * BS;
        let block_end = cursor + BS;
        for (idx, (ino, file_type, name)) in entries.iter().enumerate() {
            let name_bytes = name.as_bytes();
            let raw_len = 8 + name_bytes.len();
            let aligned_len = (raw_len + 3) & !3;
            let rec_len = if idx + 1 == entries.len() {
                block_end - cursor
            } else {
                aligned_len
            };
            put_u32(buf, cursor, *ino);
            put_u16(buf, cursor + 4, rec_len as u16);
            buf[cursor + 6] = name_bytes.len() as u8;
            buf[cursor + 7] = *file_type;
            buf[cursor + 8..cursor + 8 + name_bytes.len()].copy_from_slice(name_bytes);
            cursor += rec_len;
        }
    };

    // Superblock (block 1)
    let sb = BS;
    put_u32(&mut img, sb, 32); // s_inodes_count
    put_u32(&mut img, sb + 4, TOTAL_BLOCKS as u32); // s_blocks_count
    put_u32(&mut img, sb + 20, 1); // s_first_data_block
    put_u32(&mut img, sb + 24, 0); // s_log_block_size -> 1024 bytes
    put_u32(&mut img, sb + 28, 0); // s_log_frag_size
    put_u32(&mut img, sb + 32, TOTAL_BLOCKS as u32); // s_blocks_per_group
    put_u32(&mut img, sb + 36, TOTAL_BLOCKS as u32); // s_frags_per_group
    put_u32(&mut img, sb + 40, 32); // s_inodes_per_group
    put_u16(&mut img, sb + 56, 0xEF53); // s_magic
    put_u16(&mut img, sb + 58, 1); // s_state
    put_u16(&mut img, sb + 60, 1); // s_errors
    put_u32(&mut img, sb + 76, 1); // s_rev_level = dynamic
    put_u32(&mut img, sb + 84, 11); // s_first_ino
    put_u16(&mut img, sb + 88, 128); // s_inode_size
    put_u32(&mut img, sb + 96, 0x42); // s_feature_incompat = FILETYPE | EXTENTS

    // Block group descriptor (block 2)
    let gd = 2 * BS;
    put_u32(&mut img, gd, 3); // bg_block_bitmap
    put_u32(&mut img, gd + 4, 4); // bg_inode_bitmap
    put_u32(&mut img, gd + 8, 5); // bg_inode_table (blocks 5..=8)

    // Directories (mode 0x41ED = 0o040755, EXT4_FT_DIR = 2)
    write_extent_inode(&mut img, 2, 0x41ED, BS as u32, 5, 10);
    write_dir_block(
        &mut img,
        10,
        &[
            (2, 2, "."),
            (2, 2, ".."),
            (11, 2, "alice"),
            (12, 2, "bob"),
            (13, 2, "var"),
        ],
    );

    write_extent_inode(&mut img, 11, 0x41ED, BS as u32, 2, 11);
    write_dir_block(
        &mut img,
        11,
        &[(11, 2, "."), (2, 2, ".."), (16, 1, ".bash_history")],
    );

    write_extent_inode(&mut img, 12, 0x41ED, BS as u32, 2, 12);
    write_dir_block(
        &mut img,
        12,
        &[(12, 2, "."), (2, 2, ".."), (17, 1, ".zsh_history")],
    );

    write_extent_inode(&mut img, 13, 0x41ED, BS as u32, 3, 13);
    write_dir_block(&mut img, 13, &[(13, 2, "."), (2, 2, ".."), (14, 2, "log")]);

    write_extent_inode(&mut img, 14, 0x41ED, BS as u32, 3, 14);
    write_dir_block(
        &mut img,
        14,
        &[
            (14, 2, "."),
            (13, 2, ".."),
            (15, 2, "zypp"),
            (18, 1, "auth.log"),
            (19, 1, "wtmp"),
            (20, 1, "random-notes.txt"),
        ],
    );

    write_extent_inode(&mut img, 15, 0x41ED, BS as u32, 2, 15);
    write_dir_block(
        &mut img,
        15,
        &[(15, 2, "."), (14, 2, ".."), (21, 1, "history")],
    );

    // Regular files (mode 0x81A4 = 0o100644, EXT4_FT_REG_FILE = 1)
    let files: &[(usize, u32, &[u8])] = &[
        (
            16,
            20,
            b"#1785240000\nuname -a\ncat /etc/os-release\n",
        ),
        (17, 21, b": 1785240120:0;id\nwhoami\n"),
        (
            18,
            22,
            b"2026-04-01T10:15:22Z suse-lvm sshd[4312]: Accepted publickey for alice from 10.0.0.50 port 51234 ssh2\n",
        ),
        (19, 23, &[0x07u8; 384]),
        (20, 24, b"unrelated file under /var/log should not be parsed\n"),
        (
            21,
            25,
            b"2026-04-01 09:10:15|install|curl|8.6.0-1.1|x86_64|root@suse-lvm|oss-update\n",
        ),
    ];
    for &(ino, block, payload) in files {
        write_extent_inode(&mut img, ino, 0x81A4, payload.len() as u32, 1, block);
        let data_off = (block as usize) * BS;
        img[data_off..data_off + payload.len()].copy_from_slice(payload);
    }

    img
}

/// Builds a single-PV linear LVM2 logical volume (`rootvg/homelv`) holding a
/// deterministic EXT4 filesystem inside an MBR LVM partition (type 0x8e) and
/// monolithic-sparse VMDK.
pub fn build_lvm_ext_vmdk(scratch_dir: &Path) -> Result<LvmExtVmdk> {
    const SECTOR: u64 = 512;
    const MDA_START: u64 = 4096;
    const MDA_SIZE: u64 = 1024 * 1024;
    const DATA_START: u64 = 2 * 1024 * 1024;
    const EXTENT_SECTORS: u64 = 8192; // 4 MiB
    const CRC_SEED: u32 = 0xf597_a6cf;

    let ext_bytes = build_deterministic_linux_ext4_image();
    let image_bytes = ext_bytes.len() as u64;
    let extent_count = image_bytes / (EXTENT_SECTORS * SECTOR);
    if image_bytes == 0 || !image_bytes.is_multiple_of(EXTENT_SECTORS * SECTOR) {
        bail!("EXT LVM fixture size must be a positive multiple of 4 MiB");
    }

    let ext_path = scratch_dir.join("fixture-lvm-ext.img");
    let pv_path = scratch_dir.join("fixture-lvm-ext-pv.img");
    let disk_path = scratch_dir.join("fixture-lvm-ext-disk.img");
    let vmdk_path = scratch_dir.join("fixture-suse-lvm-ext.vmdk");
    fs::write(&ext_path, &ext_bytes)?;

    let pv_ident = "2123456789ABCDEF0123456789ABCDEF";
    let pv_id = "212345-6789-ABCD-EF01-2345-6789-ABCDEF";
    let lv_id = "CBCDEF-0123-4567-89AB-CDEF-0123-456789";
    let vg_name = "rootvg";
    let lv_name = "homelv";
    let pv_size = DATA_START + image_bytes;
    let metadata = format!(
        r#"{vg_name} {{
id = "KDFTvg-0000-0000-0000-0000-0000-000003"
extent_size = {EXTENT_SECTORS}
physical_volumes {{
pv0 {{
id = "{pv_id}"
device = "/dev/sda2"
pe_start = {}
pe_count = {extent_count}
}}
}}
logical_volumes {{
{lv_name} {{
id = "{lv_id}"
status = ["READ", "WRITE", "VISIBLE"]
flags = []
creation_time = 0
creation_host = "kdft-fixture"
segment_count = 1
segment1 {{
start_extent = 0
extent_count = {extent_count}
type = "striped"
stripe_count = 1
stripe_size = 64
stripes = ["pv0", 0]
}}
}}
}}
}}
"#,
        DATA_START / SECTOR
    );
    let metadata_bytes = metadata.as_bytes();

    let mut label_sector = [0u8; SECTOR as usize];
    label_sector[0..8].copy_from_slice(b"LABELONE");
    label_sector[8..16].copy_from_slice(&1u64.to_le_bytes());
    label_sector[20..24].copy_from_slice(&32u32.to_le_bytes());
    label_sector[24..32].copy_from_slice(b"LVM2 001");
    label_sector[32..64].copy_from_slice(pv_ident.as_bytes());
    label_sector[64..72].copy_from_slice(&pv_size.to_le_bytes());
    label_sector[72..80].copy_from_slice(&DATA_START.to_le_bytes());
    label_sector[80..88].copy_from_slice(&image_bytes.to_le_bytes());
    label_sector[104..112].copy_from_slice(&MDA_START.to_le_bytes());
    label_sector[112..120].copy_from_slice(&MDA_SIZE.to_le_bytes());
    let label_checksum = lvm_crc(CRC_SEED, &label_sector[20..]);
    label_sector[16..20].copy_from_slice(&label_checksum.to_le_bytes());

    let mut mda_header = [0u8; SECTOR as usize];
    mda_header[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    mda_header[20..24].copy_from_slice(&1u32.to_le_bytes());
    mda_header[24..32].copy_from_slice(&MDA_START.to_le_bytes());
    mda_header[32..40].copy_from_slice(&MDA_SIZE.to_le_bytes());
    mda_header[40..48].copy_from_slice(&SECTOR.to_le_bytes());
    mda_header[48..56].copy_from_slice(&(metadata_bytes.len() as u64).to_le_bytes());
    mda_header[56..60].copy_from_slice(&lvm_crc(CRC_SEED, metadata_bytes).to_le_bytes());
    let mda_checksum = lvm_crc(CRC_SEED, &mda_header[4..]);
    mda_header[0..4].copy_from_slice(&mda_checksum.to_le_bytes());

    let mut pv = fs::OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&pv_path)?;
    pv.set_len(pv_size)?;
    pv.seek(SeekFrom::Start(SECTOR))?;
    pv.write_all(&label_sector)?;
    pv.seek(SeekFrom::Start(MDA_START))?;
    pv.write_all(&mda_header)?;
    pv.seek(SeekFrom::Start(MDA_START + SECTOR))?;
    pv.write_all(metadata_bytes)?;
    pv.seek(SeekFrom::Start(DATA_START))?;
    pv.write_all(&ext_bytes)?;
    pv.sync_all()?;
    drop(pv);

    let partition_start = write_single_linux_mbr_disk(&pv_path, &disk_path)?;
    let mut disk = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&disk_path)?;
    disk.seek(SeekFrom::Start(450))?; // first MBR entry's partition-type byte
    disk.write_all(&[0x8e])?; // Linux LVM
    disk.sync_all()?;
    drop(disk);
    write_monolithic_sparse_vmdk(&disk_path, &vmdk_path)?;

    Ok(LvmExtVmdk {
        vmdk_path,
        partition_start,
        logical_volume_size: image_bytes,
        volume_group_name: vg_name.to_string(),
        logical_volume_name: lv_name.to_string(),
    })
}
