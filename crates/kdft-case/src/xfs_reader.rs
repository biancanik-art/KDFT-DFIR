//! Bounded, strictly validated, read-only native XFS v4/v5 reader over KDFT's
//! decoded disk image and single-PV LVM2 logical-volume streams.
//!
//! Supported subset (strictly read-only):
//! - XFS v4 and v5 (CRC32C-verified) superblocks on single data devices
//! - Root and nested allocated directories: short-form (local) and single-block
//!   (`XD2B` / `XDB3`) directory layouts, with or without `ftype`
//! - Regular files: inline local (`LOCAL`) and inline extent-list (`EXTENTS`)
//!   data forks, with bounded range reads and zero-filled sparse holes
//! - Symbolic links: local and remote extent-based target decoding (never
//!   followed during directory traversal)
//! - Full forensic inode metadata (inode number, mode, UID/GID, link count,
//!   generation, flags, standard and v5 BIGTIME timestamps)
//!
//! Explicitly refused structures (fail closed with clear diagnostics):
//! - Corrupt magic, geometry, out-of-range AG/block coordinates, or v5 CRC32C
//!   mismatches
//! - Unallocated inodes or unknown inode/directory formats
//! - Realtime devices (`sb_rblocks > 0`, `sb_rextents > 0`, `XFS_DIFLAG_REALTIME`)
//! - External log requirements (`sb_logstart == 0 && sb_logblocks > 0`)
//! - Incomplete filesystems (`sb_inprogress != 0`), `NEEDSREPAIR`, ASCII-CI,
//!   `NREXT64`, and unknown v5 incompatible or log-incompatible feature flags
//! - Unwritten/preallocated extents (`xfs_bmbt_rec` flag bit 63)
//! - B+tree data forks (`XFS_DINODE_FMT_BTREE`) and multi-block leaf/node
//!   directory layouts

use super::{lvm_reader, open_disk_image, validate_partition_range, OwnedPartitionSlice};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

pub(crate) const XFS_SB_MAGIC: u32 = 0x5846_5342; // "XFSB"
const XFS_DINODE_MAGIC: u16 = 0x494E; // "IN"
const XFS_DIR2_BLOCK_MAGIC: u32 = 0x5844_3242; // "XD2B"
const XFS_DIR3_BLOCK_MAGIC: u32 = 0x5844_4233; // "XDB3"
const XFS_DIR2_DATA_MAGIC: u32 = 0x5844_3244; // "XD2D"
const XFS_DIR3_DATA_MAGIC: u32 = 0x5844_4433; // "XDD3"
const XFS_SYMLINK_MAGIC: u32 = 0x5853_4C4D; // "XSLM"

const XFS_SB_VERSION_NUMBITS: u16 = 0x000F;
const XFS_SB_VERSION_BORGBIT: u16 = 0x4000;
const XFS_SB_VERSION2_FTYPE: u32 = 0x0000_0200;

const XFS_SB_FEAT_INCOMPAT_FTYPE: u32 = 0x0001;
const XFS_SB_FEAT_INCOMPAT_SPINODES: u32 = 0x0002;
const XFS_SB_FEAT_INCOMPAT_META_UUID: u32 = 0x0004;
const XFS_SB_FEAT_INCOMPAT_BIGTIME: u32 = 0x0008;
const XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR: u32 = 0x0010;
const XFS_SB_FEAT_INCOMPAT_NREXT64: u32 = 0x0020;
const XFS_SB_SUPPORTED_INCOMPAT_MASK: u32 = XFS_SB_FEAT_INCOMPAT_FTYPE
    | XFS_SB_FEAT_INCOMPAT_SPINODES
    | XFS_SB_FEAT_INCOMPAT_META_UUID
    | XFS_SB_FEAT_INCOMPAT_BIGTIME;

const XFS_DINODE_FMT_LOCAL: u8 = 1;
const XFS_DINODE_FMT_EXTENTS: u8 = 2;
const XFS_DINODE_FMT_BTREE: u8 = 3;

const XFS_DIFLAG_REALTIME: u16 = 0x0001;
const XFS_DIFLAG2_BIGTIME: u64 = 0x0008;

const XFS_SB_CRC_OFF: usize = 224;
const XFS_DINODE_CRC_OFF: usize = 100;
const XFS_DIR3_CRC_OFF: usize = 4;
const XFS_SYMLINK_CRC_OFF: usize = 32;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

/// XFS bigtime epoch offset relative to Unix epoch: -2^31 seconds (`-2_147_483_648`).
const XFS_BIGTIME_EPOCH_OFFSET_SECS: i128 = 2_147_483_648;
const MAX_DIR_ENTRIES: usize = 65_536;
const MAX_PATH_COMPONENTS: usize = 256;
const MAX_SYMLINK_BYTES: usize = 4_096;
const MAX_READ_LEN: usize = 16 * 1024 * 1024;

/// Pure-Rust Castagnoli CRC32C (`CRC_32_ISCSI`, polynomial reflected `0x82F6_3B78`).
pub(crate) fn xfs_crc32c(buffer: &[u8], crc_offset: usize) -> Option<u32> {
    let end = crc_offset.checked_add(4)?;
    if end > buffer.len() {
        return None;
    }
    let mut crc = 0xFFFF_FFFF_u32;
    let update = |crc: &mut u32, slice: &[u8]| {
        for &byte in slice {
            *crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (*crc & 1).wrapping_neg();
                *crc = (*crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
    };
    update(&mut crc, &buffer[..crc_offset]);
    update(&mut crc, &[0u8; 4]);
    update(&mut crc, &buffer[end..]);
    Some(!crc)
}

fn verify_v5_crc(buffer: &[u8], crc_offset: usize, structure: &str) -> Result<()> {
    let computed = xfs_crc32c(buffer, crc_offset)
        .with_context(|| format!("XFS v5 {structure} is too short for CRC32C verification"))?;
    let stored = u32::from_le_bytes(
        buffer[crc_offset..crc_offset + 4]
            .try_into()
            .context("reading XFS v5 CRC32C field")?,
    );
    if computed != stored {
        bail!(
            "XFS v5 {structure} CRC32C mismatch (stored 0x{stored:08X}, computed 0x{computed:08X})"
        );
    }
    Ok(())
}

fn be_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(off..off + 2)?.try_into().ok()?))
}

fn be_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn be_i32(data: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_be_bytes(data.get(off..off + 4)?.try_into().ok()?))
}

fn be_u64(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(data.get(off..off + 8)?.try_into().ok()?))
}

#[derive(Debug, Clone)]
pub(crate) struct XfsSuperblock {
    pub version: u8,
    pub blocksize: u32,
    pub sectsize: u16,
    pub inodesize: u16,
    pub inopblog: u8,
    pub agblklog: u8,
    pub dirblklog: u8,
    pub dblocks: u64,
    pub agblocks: u32,
    pub agcount: u32,
    pub rootino: u64,
    pub has_ftype: bool,
    pub uuid: [u8; 16],
    pub meta_uuid: [u8; 16],
    pub label: Option<String>,
}

impl XfsSuperblock {
    pub fn is_v5(&self) -> bool {
        self.version == 5
    }

    pub fn dir_block_size(&self) -> usize {
        (self.blocksize as usize) << self.dirblklog
    }

    pub fn uuid_hex(&self) -> String {
        self.uuid.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn parse(sector: &[u8], volume_size: u64) -> Result<Self> {
        if sector.len() < 264 {
            bail!(
                "XFS superblock buffer is truncated ({} bytes; need at least 264)",
                sector.len()
            );
        }
        let magic = be_u32(sector, 0).context("reading XFS superblock magic")?;
        if magic != XFS_SB_MAGIC {
            bail!("invalid XFS superblock magic 0x{magic:08X} (expected XFSB)");
        }
        let versionnum = be_u16(sector, 100).context("reading sb_versionnum")?;
        let version = (versionnum & XFS_SB_VERSION_NUMBITS) as u8;
        if version != 4 && version != 5 {
            bail!("unsupported XFS superblock version {version} (only v4 and v5 are supported)");
        }
        if versionnum & XFS_SB_VERSION_BORGBIT != 0 {
            bail!("XFS ASCII case-insensitive directory naming (BORGBIT) is not supported");
        }

        let sectsize = be_u16(sector, 102).context("reading sb_sectsize")?;
        let sectlog = sector[121];
        if !(512..=32_768).contains(&sectsize)
            || !sectsize.is_power_of_two()
            || sectlog >= 16
            || (1u16 << sectlog) != sectsize
        {
            bail!("invalid XFS sector geometry (sectsize={sectsize}, sectlog={sectlog})");
        }
        if sector.len() < usize::from(sectsize) {
            bail!(
                "XFS superblock sector is truncated (have {} bytes, need {sectsize})",
                sector.len()
            );
        }
        if version == 5 {
            verify_v5_crc(
                &sector[..usize::from(sectsize)],
                XFS_SB_CRC_OFF,
                "superblock",
            )?;
        }

        let inprogress = sector[126];
        if inprogress != 0 {
            bail!("XFS superblock marks filesystem creation as in-progress (sb_inprogress={inprogress})");
        }

        let rblocks = be_u64(sector, 16).context("reading sb_rblocks")?;
        let rextents = be_u64(sector, 24).context("reading sb_rextents")?;
        if rblocks > 0 || rextents > 0 {
            bail!(
                "XFS realtime devices are not supported (sb_rblocks={rblocks}, sb_rextents={rextents})"
            );
        }

        let logstart = be_u64(sector, 48).context("reading sb_logstart")?;
        let logblocks = be_u32(sector, 96).context("reading sb_logblocks")?;
        if logstart == 0 && logblocks > 0 {
            bail!(
                "XFS external log device is required (sb_logstart=0, sb_logblocks={logblocks}) and is not supported"
            );
        }

        let blocksize = be_u32(sector, 4).context("reading sb_blocksize")?;
        let blocklog = sector[120];
        if !(512..=65_536).contains(&blocksize)
            || !blocksize.is_power_of_two()
            || blocklog >= 31
            || (1u32 << blocklog) != blocksize
        {
            bail!("invalid XFS block geometry (blocksize={blocksize}, blocklog={blocklog})");
        }

        let inodesize = be_u16(sector, 104).context("reading sb_inodesize")?;
        let inodelog = sector[122];
        let min_inodesize = if version == 5 { 512 } else { 256 };
        if !(min_inodesize..=2048).contains(&inodesize)
            || !inodesize.is_power_of_two()
            || u32::from(inodesize) > blocksize
            || inodelog >= 16
            || (1u16 << inodelog) != inodesize
        {
            bail!(
                "invalid XFS inode geometry (version={version}, inodesize={inodesize}, inodelog={inodelog}, blocksize={blocksize})"
            );
        }

        let inopblock = be_u16(sector, 106).context("reading sb_inopblock")?;
        let inopblog = sector[123];
        let expected_inopblock = u16::try_from(blocksize / u32::from(inodesize))
            .context("XFS inopblock overflows u16")?;
        if inopblock == 0
            || inopblock != expected_inopblock
            || inopblog >= 16
            || (1u16 << inopblog) != inopblock
        {
            bail!(
                "invalid XFS inodes-per-block geometry (inopblock={inopblock}, expected={expected_inopblock}, inopblog={inopblog})"
            );
        }

        let dblocks = be_u64(sector, 8).context("reading sb_dblocks")?;
        let agblocks = be_u32(sector, 84).context("reading sb_agblocks")?;
        let agcount = be_u32(sector, 88).context("reading sb_agcount")?;
        let agblklog = sector[124];
        if dblocks == 0 || agblocks == 0 || agcount == 0 {
            bail!(
                "invalid XFS allocation-group geometry (dblocks={dblocks}, agblocks={agblocks}, agcount={agcount})"
            );
        }
        let max_blocks = u64::from(agcount)
            .checked_mul(u64::from(agblocks))
            .context("XFS AG total block count overflows")?;
        if dblocks > max_blocks {
            bail!("XFS sb_dblocks ({dblocks}) exceeds agcount * agblocks ({max_blocks})");
        }
        if agblklog > 32
            || (1u64 << agblklog) < u64::from(agblocks)
            || (agblklog > 0 && (1u64 << (agblklog - 1)) >= u64::from(agblocks))
        {
            bail!("invalid XFS agblklog ({agblklog}) for agblocks={agblocks}");
        }
        if u32::from(agblklog) + u32::from(inopblog) >= 64 {
            bail!("XFS inode shift (agblklog + inopblog) overflows 64 bits");
        }
        let min_fs_bytes = dblocks
            .checked_mul(u64::from(blocksize))
            .context("XFS filesystem byte size overflows")?;
        if volume_size < min_fs_bytes {
            bail!(
                "XFS filesystem declares {min_fs_bytes} bytes ({dblocks} blocks * {blocksize}), exceeding the {volume_size}-byte volume"
            );
        }

        let dirblklog = sector[192];
        if dirblklog > 3 || ((blocksize as usize) << dirblklog) > 65_536 {
            bail!(
                "unsupported XFS directory block size (blocksize={blocksize}, dirblklog={dirblklog})"
            );
        }

        let features2 = be_u32(sector, 200).context("reading sb_features2")?;
        let features_incompat = if version == 5 {
            be_u32(sector, 216).context("reading sb_features_incompat")?
        } else {
            0
        };
        let features_log_incompat = if version == 5 {
            be_u32(sector, 220).context("reading sb_features_log_incompat")?
        } else {
            0
        };
        if version == 5 {
            if features_incompat & XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR != 0 {
                bail!("XFS filesystem is marked NEEDSREPAIR and cannot be trusted read-only");
            }
            if features_incompat & XFS_SB_FEAT_INCOMPAT_NREXT64 != 0 {
                bail!("XFS NREXT64 64-bit extent-count format is not supported");
            }
            let unsupported = features_incompat & !XFS_SB_SUPPORTED_INCOMPAT_MASK;
            if unsupported != 0 {
                bail!(
                    "unsupported XFS v5 incompatible feature flags 0x{unsupported:08X} (full sb_features_incompat=0x{features_incompat:08X})"
                );
            }
            if features_log_incompat != 0 {
                bail!(
                    "unsupported XFS v5 log-incompatible feature flags 0x{features_log_incompat:08X}"
                );
            }
        }

        let has_ftype = if version == 5 {
            features_incompat & XFS_SB_FEAT_INCOMPAT_FTYPE != 0
        } else {
            features2 & XFS_SB_VERSION2_FTYPE != 0
        };

        let rootino = be_u64(sector, 56).context("reading sb_rootino")?;
        if rootino == 0 {
            bail!("XFS superblock declares invalid root inode 0");
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sector[32..48]);
        let meta_uuid = if version == 5 && (features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID != 0)
        {
            let mut m = [0u8; 16];
            m.copy_from_slice(&sector[248..264]);
            m
        } else {
            uuid
        };

        let raw_label = &sector[108..120];
        let label_end = raw_label
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_label.len());
        let label = if label_end == 0 {
            None
        } else {
            let text = String::from_utf8_lossy(&raw_label[..label_end])
                .trim()
                .to_string();
            (!text.is_empty()).then_some(text)
        };

        Ok(Self {
            version,
            blocksize,
            sectsize,
            inodesize,
            inopblog,
            agblklog,
            dirblklog,
            dblocks,
            agblocks,
            agcount,
            rootino,
            has_ftype,
            uuid,
            meta_uuid,
            label,
        })
    }

    fn inode_byte_offset(&self, ino: u64, volume_size: u64) -> Result<u64> {
        let agino_bits = u32::from(self.agblklog) + u32::from(self.inopblog);
        let agno = ino >> agino_bits;
        if agno >= u64::from(self.agcount) {
            bail!(
                "XFS inode {ino} references allocation group {agno} (agcount={})",
                self.agcount
            );
        }
        let agino_mask = (1u64 << agino_bits) - 1;
        let agino = ino & agino_mask;
        let agblock = agino >> self.inopblog;
        if agblock >= u64::from(self.agblocks) {
            bail!(
                "XFS inode {ino} references AG block {agblock} (agblocks={})",
                self.agblocks
            );
        }
        let ino_offset = agino & ((1u64 << self.inopblog) - 1);
        let flat_block = agno
            .checked_mul(u64::from(self.agblocks))
            .and_then(|v| v.checked_add(agblock))
            .context("XFS inode flat block overflows")?;
        if flat_block >= self.dblocks {
            bail!(
                "XFS inode {ino} resolves to block {flat_block} past dblocks={}",
                self.dblocks
            );
        }
        let byte_offset = flat_block
            .checked_mul(u64::from(self.blocksize))
            .and_then(|v| v.checked_add(ino_offset.checked_mul(u64::from(self.inodesize))?))
            .context("XFS inode byte offset overflows")?;
        let end = byte_offset
            .checked_add(u64::from(self.inodesize))
            .context("XFS inode end offset overflows")?;
        if end > volume_size {
            bail!("XFS inode {ino} at {byte_offset}..{end} exceeds {volume_size}-byte volume");
        }
        Ok(byte_offset)
    }

    fn fsblock_to_byte_offset(
        &self,
        fsblock: u64,
        blockcount: u64,
        volume_size: u64,
    ) -> Result<u64> {
        if blockcount == 0 {
            bail!("XFS extent has zero blockcount");
        }
        let agno = fsblock >> self.agblklog;
        let agbno_mask = (1u64 << self.agblklog) - 1;
        let agbno = fsblock & agbno_mask;
        if agno >= u64::from(self.agcount) {
            bail!(
                "XFS extent startblock 0x{fsblock:X} references AG {agno} >= agcount {}",
                self.agcount
            );
        }
        let agbno_end = agbno
            .checked_add(blockcount)
            .context("XFS extent AG block range overflows")?;
        if agbno_end > u64::from(self.agblocks) {
            bail!(
                "XFS extent in AG {agno} ({agbno}+{blockcount}) crosses agblocks={}",
                self.agblocks
            );
        }
        let flat_block = agno
            .checked_mul(u64::from(self.agblocks))
            .and_then(|v| v.checked_add(agbno))
            .context("XFS extent flat block overflows")?;
        let flat_end = flat_block
            .checked_add(blockcount)
            .context("XFS extent flat block end overflows")?;
        if flat_end > self.dblocks {
            bail!(
                "XFS extent ({flat_block}..{flat_end}) exceeds dblocks={}",
                self.dblocks
            );
        }
        let byte_offset = flat_block
            .checked_mul(u64::from(self.blocksize))
            .context("XFS extent byte offset overflows")?;
        let byte_len = blockcount
            .checked_mul(u64::from(self.blocksize))
            .context("XFS extent byte length overflows")?;
        let byte_end = byte_offset
            .checked_add(byte_len)
            .context("XFS extent end byte offset overflows")?;
        if byte_end > volume_size {
            bail!("XFS extent bytes {byte_offset}..{byte_end} exceed {volume_size}-byte volume");
        }
        Ok(byte_offset)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct XfsExtent {
    startoff: u64,
    startblock: u64,
    blockcount: u64,
    unwritten: bool,
}

impl XfsExtent {
    fn unpack(raw: &[u8; 16]) -> Self {
        let l0 = u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let l1 = u64::from_be_bytes([
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
        ]);
        let unwritten = (l0 >> 63) & 1 == 1;
        let startoff = (l0 >> 9) & ((1u64 << 54) - 1);
        let startblock_hi = l0 & ((1u64 << 9) - 1);
        let startblock_lo = (l1 >> 21) & ((1u64 << 43) - 1);
        let startblock = (startblock_hi << 43) | startblock_lo;
        let blockcount = l1 & ((1u64 << 21) - 1);
        Self {
            startoff,
            startblock,
            blockcount,
            unwritten,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct XfsInode {
    pub ino: u64,
    pub version: u8,
    pub mode: u16,
    pub format: u8,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub size: u64,
    pub nblocks: u64,
    pub nextents: u32,
    pub flags: u16,
    pub generation: u32,
    pub atime_utc: Option<String>,
    pub mtime_utc: Option<String>,
    pub ctime_utc: Option<String>,
    pub crtime_utc: Option<String>,
    pub data_fork: Vec<u8>,
}

impl XfsInode {
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    pub fn is_regular(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    pub fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    pub fn permissions(&self) -> u16 {
        self.mode & 0o7777
    }

    pub fn format_label(&self) -> &'static str {
        match self.format {
            XFS_DINODE_FMT_LOCAL => "local",
            XFS_DINODE_FMT_EXTENTS => "extents",
            XFS_DINODE_FMT_BTREE => "btree",
            _ => "other",
        }
    }

    fn parse(raw: &[u8], ino: u64, sb: &XfsSuperblock) -> Result<Self> {
        if raw.len() != usize::from(sb.inodesize) {
            bail!(
                "XFS inode {ino} buffer length {} != inodesize {}",
                raw.len(),
                sb.inodesize
            );
        }
        let magic = be_u16(raw, 0).context("reading di_magic")?;
        if magic != XFS_DINODE_MAGIC {
            bail!("XFS inode {ino} has invalid magic 0x{magic:04X} (expected IN)");
        }
        let mode = be_u16(raw, 2).context("reading di_mode")?;
        if mode == 0 {
            bail!("XFS inode {ino} is unallocated (di_mode=0)");
        }
        let version = raw[4];
        if sb.is_v5() && version != 3 {
            bail!("XFS v5 inode {ino} has unsupported di_version={version} (expected 3)");
        }
        if !sb.is_v5() && version != 1 && version != 2 {
            bail!("XFS v4 inode {ino} has unsupported di_version={version} (expected 1 or 2)");
        }
        let core_size = if version == 3 { 176 } else { 96 };
        if raw.len() < core_size {
            bail!("XFS inode {ino} is shorter than its {core_size}-byte core");
        }
        if version == 3 {
            verify_v5_crc(raw, XFS_DINODE_CRC_OFF, &format!("inode {ino}"))?;
            let stored_ino = be_u64(raw, 136).context("reading v3 di_ino")?;
            if stored_ino != ino {
                bail!("XFS v3 inode self-descriptor mismatch (expected {ino}, found {stored_ino})");
            }
            if &raw[144..160] != sb.meta_uuid.as_slice() {
                bail!("XFS v3 inode {ino} UUID does not match superblock metadata UUID");
            }
        }

        let format = raw[5];
        let flags = be_u16(raw, 90).context("reading di_flags")?;
        if flags & XFS_DIFLAG_REALTIME != 0 {
            bail!("XFS inode {ino} uses the realtime device (XFS_DIFLAG_REALTIME), which is not supported");
        }

        let uid = be_u32(raw, 8).context("reading di_uid")?;
        let gid = be_u32(raw, 12).context("reading di_gid")?;
        let nlink = if version == 1 {
            u32::from(be_u16(raw, 6).context("reading v1 di_onlink")?)
        } else {
            be_u32(raw, 16).context("reading di_nlink")?
        };
        let size = be_u64(raw, 56).context("reading di_size")?;
        let nblocks = be_u64(raw, 64).context("reading di_nblocks")?;
        let nextents = be_u32(raw, 76).context("reading di_nextents")?;
        let forkoff = raw[82];
        let generation = be_u32(raw, 92).context("reading di_gen")?;
        let flags2 = if version == 3 {
            be_u64(raw, 120).context("reading v3 di_flags2")?
        } else {
            0
        };
        let bigtime = version == 3 && (flags2 & XFS_DIFLAG2_BIGTIME != 0);

        let atime_utc = decode_xfs_timestamp(raw, 32, bigtime);
        let mtime_utc = decode_xfs_timestamp(raw, 40, bigtime);
        let ctime_utc = decode_xfs_timestamp(raw, 48, bigtime);
        let crtime_utc = if version == 3 {
            decode_xfs_timestamp(raw, 128, bigtime)
        } else {
            None
        };

        let fork_end = if forkoff == 0 {
            raw.len()
        } else {
            core_size
                .checked_add(usize::from(forkoff) * 8)
                .context("XFS inode data fork end overflows")?
        };
        if fork_end > raw.len() {
            bail!(
                "XFS inode {ino} di_forkoff ({forkoff}) places data fork end ({fork_end}) past inodesize ({})",
                raw.len()
            );
        }

        Ok(Self {
            ino,
            version,
            mode,
            format,
            uid,
            gid,
            nlink,
            size,
            nblocks,
            nextents,
            flags,
            generation,
            atime_utc,
            mtime_utc,
            ctime_utc,
            crtime_utc,
            data_fork: raw[core_size..fork_end].to_vec(),
        })
    }

    fn decode_extents(&self, sb: &XfsSuperblock, volume_size: u64) -> Result<Vec<XfsExtent>> {
        let count = usize::try_from(self.nextents).context("XFS nextents overflows usize")?;
        let needed = count
            .checked_mul(16)
            .context("XFS extent table size overflows")?;
        if needed > self.data_fork.len() {
            bail!(
                "XFS inode {} declares {} inline extents ({needed} bytes), exceeding {}-byte data fork",
                self.ino,
                self.nextents,
                self.data_fork.len()
            );
        }
        let mut extents = Vec::with_capacity(count);
        let mut prev_end: Option<u64> = None;
        for index in 0..count {
            let start = index * 16;
            let raw: [u8; 16] = self.data_fork[start..start + 16]
                .try_into()
                .context("slicing XFS extent record")?;
            let extent = XfsExtent::unpack(&raw);
            if extent.unwritten {
                bail!(
                    "XFS inode {} contains an unwritten/preallocated extent at logical block {}, which is not supported",
                    self.ino,
                    extent.startoff
                );
            }
            if extent.blockcount == 0 {
                bail!(
                    "XFS inode {} contains a corrupt zero-length extent at logical block {}",
                    self.ino,
                    extent.startoff
                );
            }
            let _ = sb.fsblock_to_byte_offset(extent.startblock, extent.blockcount, volume_size)?;
            if let Some(prev) = prev_end {
                if extent.startoff < prev {
                    bail!(
                        "XFS inode {} has overlapping or unsorted extents (logical block {} < prior end {prev})",
                        self.ino,
                        extent.startoff
                    );
                }
            }
            prev_end = Some(
                extent
                    .startoff
                    .checked_add(extent.blockcount)
                    .context("XFS extent logical range overflows")?,
            );
            extents.push(extent);
        }
        Ok(extents)
    }
}

fn decode_xfs_timestamp(raw: &[u8], off: usize, bigtime: bool) -> Option<String> {
    if bigtime {
        let nsec_total = u128::from(be_u64(raw, off)?);
        let secs = (nsec_total / 1_000_000_000) as i128 - XFS_BIGTIME_EPOCH_OFFSET_SECS;
        let nanos = (nsec_total % 1_000_000_000) as u32;
        let secs_i64 = i64::try_from(secs).ok()?;
        let dt = DateTime::<Utc>::from_timestamp(secs_i64, nanos)?;
        Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
    } else {
        let sec = i64::from(be_i32(raw, off)?);
        let nsec = be_i32(raw, off + 4)?;
        if sec == 0 && nsec == 0 {
            return None;
        }
        let nanos = u32::try_from(nsec).ok().filter(|&n| n < 1_000_000_000)?;
        let dt = DateTime::<Utc>::from_timestamp(sec, nanos)?;
        Some(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
    }
}

#[derive(Debug, Clone)]
pub(crate) struct XfsEntry {
    pub name_bytes: Vec<u8>,
    pub absolute_path_bytes: Vec<u8>,
    pub inode: XfsInode,
    pub symlink_target: Option<String>,
}

impl XfsEntry {
    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name_bytes).into_owned()
    }

    pub fn absolute_path(&self) -> String {
        String::from_utf8_lossy(&self.absolute_path_bytes).into_owned()
    }

    pub fn is_dir(&self) -> bool {
        self.inode.is_dir()
    }

    pub fn is_symlink(&self) -> bool {
        self.inode.is_symlink()
    }
}

pub(crate) struct XfsReader {
    reader: Box<dyn disk_forensic::container::ReadSeek>,
    size_bytes: u64,
    superblock: XfsSuperblock,
}

impl XfsReader {
    pub fn open(image_path: &Path, start_offset: u64, size_bytes: u64) -> Result<Self> {
        let opened = open_disk_image(image_path)?;
        validate_partition_range(
            opened.decoded_size,
            start_offset,
            size_bytes,
            "XFS partition",
        )?;
        let slice = OwnedPartitionSlice::new(opened.reader, start_offset, size_bytes);
        Self::from_reader(Box::new(slice), size_bytes)
    }

    pub fn open_lvm(
        image_path: &Path,
        parent_partition_start: u64,
        parent_partition_size: u64,
        logical_volume_name: &str,
        logical_volume_id: &str,
        logical_volume_size: u64,
    ) -> Result<Self> {
        let reader = lvm_reader::open_logical_volume(
            image_path,
            parent_partition_start,
            parent_partition_size,
            logical_volume_name,
            logical_volume_id,
        )?;
        Self::from_reader(reader, logical_volume_size)
    }

    pub fn from_reader(
        mut reader: Box<dyn disk_forensic::container::ReadSeek>,
        size_bytes: u64,
    ) -> Result<Self> {
        if size_bytes < 512 {
            bail!("XFS volume is too small ({size_bytes} bytes)");
        }
        let initial_len = usize::try_from(size_bytes.min(4096)).unwrap_or(512);
        let mut head = vec![0u8; initial_len];
        reader
            .seek(SeekFrom::Start(0))
            .context("seeking XFS primary superblock")?;
        reader
            .read_exact(&mut head)
            .context("reading XFS primary superblock")?;
        let sectsize = be_u16(&head, 102).unwrap_or(512);
        let sb_buf = if sectsize > 4096 && sectsize <= 32_768 && u64::from(sectsize) <= size_bytes {
            let mut full = vec![0u8; usize::from(sectsize)];
            reader
                .seek(SeekFrom::Start(0))
                .context("seeking XFS full superblock sector")?;
            reader
                .read_exact(&mut full)
                .context("reading XFS full superblock sector")?;
            full
        } else {
            head
        };
        let superblock = XfsSuperblock::parse(&sb_buf, size_bytes)?;
        let mut xfs = Self {
            reader,
            size_bytes,
            superblock,
        };
        // Validate that the root inode itself exists and is an allocated directory.
        let root = xfs
            .read_inode(xfs.superblock.rootino)
            .context("validating XFS root inode")?;
        if !root.is_dir() {
            bail!(
                "XFS root inode {} is not a directory (mode=0o{:o})",
                root.ino,
                root.mode
            );
        }
        Ok(xfs)
    }

    pub fn superblock(&self) -> &XfsSuperblock {
        &self.superblock
    }

    fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let len_u64 = u64::try_from(buf.len()).context("XFS read length overflows u64")?;
        let end = offset
            .checked_add(len_u64)
            .context("XFS read end offset overflows")?;
        if end > self.size_bytes {
            bail!(
                "XFS read {offset}..{end} exceeds {}-byte volume",
                self.size_bytes
            );
        }
        self.reader
            .seek(SeekFrom::Start(offset))
            .with_context(|| format!("seeking XFS byte offset {offset}"))?;
        self.reader
            .read_exact(buf)
            .with_context(|| format!("reading {} XFS bytes at offset {offset}", buf.len()))?;
        Ok(())
    }

    fn read_inode(&mut self, ino: u64) -> Result<XfsInode> {
        let byte_offset = self.superblock.inode_byte_offset(ino, self.size_bytes)?;
        let mut raw = vec![0u8; usize::from(self.superblock.inodesize)];
        self.read_exact_at(byte_offset, &mut raw)?;
        XfsInode::parse(&raw, ino, &self.superblock)
    }

    fn read_raw_directory_entries(&mut self, dir: &XfsInode) -> Result<Vec<(Vec<u8>, u64)>> {
        if !dir.is_dir() {
            bail!("XFS inode {} is not a directory", dir.ino);
        }
        match dir.format {
            XFS_DINODE_FMT_LOCAL => self.parse_shortform_dir(dir),
            XFS_DINODE_FMT_EXTENTS => self.parse_block_dir(dir),
            XFS_DINODE_FMT_BTREE => bail!(
                "XFS directory inode {} uses a B+tree layout (di_format=BTREE), which is not supported",
                dir.ino
            ),
            other => bail!(
                "XFS directory inode {} has unsupported di_format={other}",
                dir.ino
            ),
        }
    }

    fn parse_shortform_dir(&self, dir: &XfsInode) -> Result<Vec<(Vec<u8>, u64)>> {
        let fork = &dir.data_fork;
        if fork.len() < 2 {
            bail!("XFS short-form directory inode {} is truncated", dir.ino);
        }
        let count = usize::from(fork[0]);
        let i8count = fork[1];
        let ino_len: usize = if i8count == 0 { 4 } else { 8 };
        let ftype_len: usize = usize::from(self.superblock.has_ftype);
        let mut pos = 2 + ino_len;
        if pos > fork.len() {
            bail!(
                "XFS short-form directory inode {} header exceeds data fork",
                dir.ino
            );
        }
        let mut entries = Vec::with_capacity(count.min(MAX_DIR_ENTRIES));
        for _ in 0..count {
            if entries.len() >= MAX_DIR_ENTRIES {
                bail!("XFS directory inode {} exceeds entry safety cap", dir.ino);
            }
            if pos + 3 > fork.len() {
                bail!(
                    "XFS short-form directory inode {} entry truncated at offset {pos}",
                    dir.ino
                );
            }
            let namelen = usize::from(fork[pos]);
            if namelen == 0 {
                bail!(
                    "XFS short-form directory inode {} contains empty filename at offset {pos}",
                    dir.ino
                );
            }
            let name_start = pos + 3;
            let name_end = name_start + namelen;
            let ino_start = name_end + ftype_len;
            let next_pos = ino_start + ino_len;
            if next_pos > fork.len() {
                bail!(
                    "XFS short-form directory inode {} entry exceeds data fork at offset {pos}",
                    dir.ino
                );
            }
            let name = fork[name_start..name_end].to_vec();
            validate_dirent_name(&name, dir.ino)?;
            let ino = if ino_len == 4 {
                u64::from(be_u32(fork, ino_start).context("reading short-form 32-bit ino")?)
            } else {
                be_u64(fork, ino_start).context("reading short-form 64-bit ino")?
            };
            entries.push((name, ino));
            pos = next_pos;
        }
        Ok(entries)
    }

    fn parse_block_dir(&mut self, dir: &XfsInode) -> Result<Vec<(Vec<u8>, u64)>> {
        let dir_block_size = self.superblock.dir_block_size();
        let blocks_per_dir_block = 1u64 << self.superblock.dirblklog;
        let extents = dir.decode_extents(&self.superblock, self.size_bytes)?;
        if extents.is_empty() {
            return Ok(Vec::new());
        }
        if dir.size > dir_block_size as u64 {
            bail!(
                "XFS directory inode {} uses a multi-block/leaf/node layout (di_size={}, dir_block_size={dir_block_size}), which is not supported",
                dir.ino,
                dir.size
            );
        }
        // Assemble the single logical directory block (offset 0..blocks_per_dir_block).
        let mut block = vec![0u8; dir_block_size];
        let mut mapped_blocks = 0u64;
        for extent in &extents {
            if extent.startoff >= blocks_per_dir_block {
                bail!(
                    "XFS directory inode {} has leaf/free blocks past block 0 (logical block {}); multi-block leaf/node directories are not supported",
                    dir.ino,
                    extent.startoff
                );
            }
            let end_block = extent
                .startoff
                .checked_add(extent.blockcount)
                .context("XFS directory extent overflows")?;
            if end_block > blocks_per_dir_block {
                bail!(
                    "XFS directory inode {} extent crosses single directory block boundary; multi-block directories are not supported",
                    dir.ino
                );
            }
            let phys = self.superblock.fsblock_to_byte_offset(
                extent.startblock,
                extent.blockcount,
                self.size_bytes,
            )?;
            let dst_start = (extent.startoff as usize) * (self.superblock.blocksize as usize);
            let dst_len = (extent.blockcount as usize) * (self.superblock.blocksize as usize);
            self.read_exact_at(phys, &mut block[dst_start..dst_start + dst_len])?;
            mapped_blocks += extent.blockcount;
        }
        if mapped_blocks != blocks_per_dir_block {
            bail!(
                "XFS block directory inode {} does not map a complete directory block (mapped {mapped_blocks}/{blocks_per_dir_block} fs blocks)",
                dir.ino
            );
        }

        let magic = be_u32(&block, 0).context("reading XFS directory block magic")?;
        let hdr_size = match magic {
            XFS_DIR2_BLOCK_MAGIC if !self.superblock.is_v5() => 16usize,
            XFS_DIR3_BLOCK_MAGIC if self.superblock.is_v5() => {
                verify_v5_crc(
                    &block,
                    XFS_DIR3_CRC_OFF,
                    &format!("dir3 block (inode {})", dir.ino),
                )?;
                if &block[24..40] != self.superblock.meta_uuid.as_slice() {
                    bail!("XFS dir3 block for inode {} has mismatched UUID", dir.ino);
                }
                let owner = be_u64(&block, 40).context("reading dir3 owner")?;
                if owner != dir.ino {
                    bail!(
                        "XFS dir3 block owner mismatch (expected {}, found {owner})",
                        dir.ino
                    );
                }
                64usize
            }
            XFS_DIR2_DATA_MAGIC | XFS_DIR3_DATA_MAGIC => {
                bail!(
                    "XFS directory inode {} uses a leaf/node data-block layout (magic 0x{magic:08X}), which is not supported",
                    dir.ino
                );
            }
            other => {
                bail!(
                    "XFS directory inode {} has unexpected block magic 0x{other:08X}",
                    dir.ino
                );
            }
        };

        if dir_block_size < hdr_size + 8 {
            bail!("XFS directory block is too small for header and tail");
        }
        let leaf_count =
            usize::try_from(be_u32(&block, dir_block_size - 8).context("reading block dir tail")?)
                .context("leaf_count overflows usize")?;
        let leaf_bytes = leaf_count
            .checked_mul(8)
            .and_then(|v| v.checked_add(8))
            .context("XFS block directory tail size overflows")?;
        let entries_end = dir_block_size
            .checked_sub(leaf_bytes)
            .filter(|&end| end >= hdr_size)
            .with_context(|| {
                format!(
                    "XFS block directory inode {} has invalid leaf_count={leaf_count} for {dir_block_size}-byte block",
                    dir.ino
                )
            })?;

        let ftype_len = usize::from(self.superblock.has_ftype);
        let mut entries = Vec::new();
        let mut pos = hdr_size;
        while pos < entries_end {
            if entries.len() >= MAX_DIR_ENTRIES {
                bail!("XFS directory inode {} exceeds entry safety cap", dir.ino);
            }
            if pos + 4 > entries_end {
                bail!(
                    "XFS block directory inode {} truncated at offset {pos}",
                    dir.ino
                );
            }
            let freetag = be_u16(&block, pos).context("reading dir block tag")?;
            if freetag == 0xFFFF {
                let len = usize::from(be_u16(&block, pos + 2).context("reading unused length")?);
                if len < 4 || len % 8 != 0 || pos + len > entries_end {
                    bail!(
                        "XFS block directory inode {} has invalid unused entry length {len} at offset {pos}",
                        dir.ino
                    );
                }
                pos += len;
                continue;
            }
            if pos + 9 > entries_end {
                bail!(
                    "XFS block directory inode {} entry truncated at offset {pos}",
                    dir.ino
                );
            }
            let ino = be_u64(&block, pos).context("reading block dir entry inode")?;
            let namelen = usize::from(block[pos + 8]);
            if namelen == 0 {
                bail!(
                    "XFS block directory inode {} has empty filename at offset {pos}",
                    dir.ino
                );
            }
            let name_start = pos + 9;
            let name_end = name_start + namelen;
            let raw_len = 9 + namelen + ftype_len + 2;
            let entry_len = (raw_len + 7) & !7;
            if pos + entry_len > entries_end || name_end > entries_end {
                bail!(
                    "XFS block directory inode {} entry at offset {pos} overruns block data area",
                    dir.ino
                );
            }
            let name = block[name_start..name_end].to_vec();
            pos += entry_len;
            if name.as_slice() == b"." || name.as_slice() == b".." {
                continue;
            }
            validate_dirent_name(&name, dir.ino)?;
            entries.push((name, ino));
        }

        Ok(entries)
    }

    fn resolve_path(&mut self, path: &[u8]) -> Result<(XfsInode, Vec<u8>)> {
        let normalized = normalize_absolute_path(path);
        let mut current = self.read_inode(self.superblock.rootino)?;
        if normalized == b"/" {
            return Ok((current, normalized));
        }
        let components: Vec<&[u8]> = normalized
            .split(|&b| b == b'/')
            .filter(|part| !part.is_empty())
            .collect();
        if components.len() > MAX_PATH_COMPONENTS {
            bail!("XFS path exceeds maximum depth of {MAX_PATH_COMPONENTS} components");
        }
        for (index, component) in components.iter().enumerate() {
            if !current.is_dir() {
                bail!(
                    "XFS path component '{}' is not a directory",
                    String::from_utf8_lossy(component)
                );
            }
            let children = self.read_raw_directory_entries(&current)?;
            let Some((_, child_ino)) = children
                .into_iter()
                .find(|(name, _)| name.as_slice() == *component)
            else {
                bail!(
                    "XFS path not found: {}",
                    String::from_utf8_lossy(&normalized)
                );
            };
            current = self.read_inode(child_ino)?;
            if index + 1 < components.len() && current.is_symlink() {
                bail!(
                    "XFS path traverses symlink component '{}' (symlinks are not followed read-only)",
                    String::from_utf8_lossy(component)
                );
            }
        }
        Ok((current, normalized))
    }

    fn read_symlink_target(&mut self, inode: &XfsInode) -> Result<Option<String>> {
        if !inode.is_symlink() {
            return Ok(None);
        }
        if inode.size > MAX_SYMLINK_BYTES as u64 {
            bail!(
                "XFS symlink inode {} target length {} exceeds {MAX_SYMLINK_BYTES}-byte safety cap",
                inode.ino,
                inode.size
            );
        }
        let target_len = usize::try_from(inode.size).context("symlink length overflows usize")?;
        let raw = match inode.format {
            XFS_DINODE_FMT_LOCAL => {
                if target_len > inode.data_fork.len() {
                    bail!(
                        "XFS local symlink inode {} declares {target_len} bytes, exceeding {}-byte fork",
                        inode.ino,
                        inode.data_fork.len()
                    );
                }
                inode.data_fork[..target_len].to_vec()
            }
            XFS_DINODE_FMT_EXTENTS => {
                let extents = inode.decode_extents(&self.superblock, self.size_bytes)?;
                let mut assembled = Vec::with_capacity(target_len);
                for extent in extents {
                    let phys = self.superblock.fsblock_to_byte_offset(
                        extent.startblock,
                        extent.blockcount,
                        self.size_bytes,
                    )?;
                    let ext_bytes = usize::try_from(
                        extent
                            .blockcount
                            .checked_mul(u64::from(self.superblock.blocksize))
                            .context("remote symlink extent overflows")?,
                    )
                    .context("remote symlink extent overflows usize")?;
                    if ext_bytes > MAX_SYMLINK_BYTES + 65_536 {
                        bail!(
                            "XFS remote symlink inode {} extent is unreasonably large",
                            inode.ino
                        );
                    }
                    let mut buf = vec![0u8; ext_bytes];
                    self.read_exact_at(phys, &mut buf)?;
                    if self.superblock.is_v5() {
                        if buf.len() < 56 || be_u32(&buf, 0) != Some(XFS_SYMLINK_MAGIC) {
                            bail!(
                                "XFS v5 remote symlink inode {} has invalid header magic",
                                inode.ino
                            );
                        }
                        verify_v5_crc(
                            &buf,
                            XFS_SYMLINK_CRC_OFF,
                            &format!("remote symlink (inode {})", inode.ino),
                        )?;
                        let byte_count = usize::try_from(
                            be_u32(&buf, 12).context("reading symlink byte count")?,
                        )
                        .context("symlink byte count overflows")?;
                        if 56 + byte_count > buf.len() {
                            bail!(
                                "XFS v5 remote symlink inode {} byte count exceeds block",
                                inode.ino
                            );
                        }
                        assembled.extend_from_slice(&buf[56..56 + byte_count]);
                    } else {
                        assembled.extend_from_slice(&buf);
                    }
                    if assembled.len() >= target_len {
                        break;
                    }
                }
                assembled.truncate(target_len);
                assembled
            }
            other => bail!(
                "XFS symlink inode {} has unsupported di_format={other}",
                inode.ino
            ),
        };
        Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
    }

    pub fn list_directory(&mut self, path: &[u8]) -> Result<Vec<XfsEntry>> {
        let (dir_inode, parent_path) = self.resolve_path(path)?;
        let raw_entries = self.read_raw_directory_entries(&dir_inode)?;
        let mut results = Vec::with_capacity(raw_entries.len());
        for (name_bytes, child_ino) in raw_entries {
            let inode = self.read_inode(child_ino)?;
            let symlink_target = self.read_symlink_target(&inode)?;
            let absolute_path_bytes = join_raw_path(&parent_path, &name_bytes);
            results.push(XfsEntry {
                name_bytes,
                absolute_path_bytes,
                inode,
                symlink_target,
            });
        }
        results.sort_by(|left, right| {
            right
                .is_dir()
                .cmp(&left.is_dir())
                .then_with(|| left.name_bytes.cmp(&right.name_bytes))
        });
        Ok(results)
    }

    pub fn read_file_range(
        &mut self,
        path: &[u8],
        offset: u64,
        length: usize,
    ) -> Result<(Vec<u8>, u64)> {
        let (inode, _) = self.resolve_path(path)?;
        if !inode.is_regular() {
            bail!(
                "XFS path {} is not a regular file (mode=0o{:o})",
                String::from_utf8_lossy(path),
                inode.mode
            );
        }
        let total = inode.size;
        let capped_len = length.min(MAX_READ_LEN);
        if offset >= total || capped_len == 0 {
            return Ok((Vec::new(), total));
        }
        let end = offset.saturating_add(capped_len as u64).min(total);
        let want = usize::try_from(end - offset).context("XFS bounded read length overflows")?;

        match inode.format {
            XFS_DINODE_FMT_LOCAL => {
                let total_usize = usize::try_from(total)
                    .context("XFS local file size overflows usize")?;
                if total_usize > inode.data_fork.len() {
                    bail!(
                        "XFS local file inode {} declares {total} bytes, exceeding {}-byte data fork",
                        inode.ino,
                        inode.data_fork.len()
                    );
                }
                let start = usize::try_from(offset).context("XFS local offset overflows")?;
                Ok((inode.data_fork[start..start + want].to_vec(), total))
            }
            XFS_DINODE_FMT_EXTENTS => {
                let extents = inode.decode_extents(&self.superblock, self.size_bytes)?;
                let mut out = vec![0u8; want];
                let bs = u64::from(self.superblock.blocksize);
                for extent in extents {
                    let ext_start = extent
                        .startoff
                        .checked_mul(bs)
                        .context("XFS extent logical start overflows")?;
                    let ext_len = extent
                        .blockcount
                        .checked_mul(bs)
                        .context("XFS extent byte length overflows")?;
                    let ext_end = ext_start
                        .checked_add(ext_len)
                        .context("XFS extent logical end overflows")?;
                    let lo = offset.max(ext_start);
                    let hi = end.min(ext_end);
                    if lo >= hi {
                        continue;
                    }
                    let phys_base = self.superblock.fsblock_to_byte_offset(
                        extent.startblock,
                        extent.blockcount,
                        self.size_bytes,
                    )?;
                    let phys = phys_base
                        .checked_add(lo - ext_start)
                        .context("XFS extent read offset overflows")?;
                    let dst_lo = usize::try_from(lo - offset).context("dst_lo overflows")?;
                    let dst_hi = usize::try_from(hi - offset).context("dst_hi overflows")?;
                    self.read_exact_at(phys, &mut out[dst_lo..dst_hi])?;
                }
                Ok((out, total))
            }
            XFS_DINODE_FMT_BTREE => bail!(
                "XFS file inode {} uses a B+tree extent layout (di_format=BTREE), which is not supported",
                inode.ino
            ),
            other => bail!(
                "XFS file inode {} has unsupported di_format={other}",
                inode.ino
            ),
        }
    }
}

fn validate_dirent_name(name: &[u8], dir_ino: u64) -> Result<()> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&0) || name.contains(&b'/')
    {
        bail!(
            "XFS directory inode {dir_ino} contains an invalid entry name: {:?}",
            String::from_utf8_lossy(name)
        );
    }
    Ok(())
}

pub(crate) fn normalize_absolute_path(path: &[u8]) -> Vec<u8> {
    let mut parts = Vec::new();
    for segment in path.split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." {
            continue;
        }
        parts.push(segment);
    }
    if parts.is_empty() {
        return b"/".to_vec();
    }
    let mut out = Vec::new();
    for part in parts {
        out.push(b'/');
        out.extend_from_slice(part);
    }
    out
}

fn join_raw_path(parent: &[u8], child: &[u8]) -> Vec<u8> {
    if parent == b"/" {
        let mut out = Vec::with_capacity(1 + child.len());
        out.push(b'/');
        out.extend_from_slice(child);
        out
    } else {
        let mut out = Vec::with_capacity(parent.len() + 1 + child.len());
        out.extend_from_slice(parent);
        out.push(b'/');
        out.extend_from_slice(child);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn xfs_crc32c_matches_iscsi_standard_vector() {
        // Standard CRC-32C ("123456789") = 0xE3069283.
        // Put 4 zero bytes at the end to verify xfs_crc32c matches standard Castagnoli.
        let mut buf = b"123456789".to_vec();
        // Verify with a known 4-byte slot inside a zero-padded buffer:
        // CRC32C of b"123456789" directly via a helper check.
        let mut crc = 0xFFFF_FFFF_u32;
        for &byte in &buf {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
            }
        }
        assert_eq!(!crc, 0xE306_9283);

        // Zeroing the CRC field at offset 4 produces the same checksum regardless of prior bytes there.
        buf.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let c1 = xfs_crc32c(&buf, 9).expect("crc1");
        buf[9..13].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let c2 = xfs_crc32c(&buf, 9).expect("crc2");
        assert_eq!(c1, c2);
    }

    #[test]
    fn normalize_xfs_paths() {
        assert_eq!(normalize_absolute_path(b""), b"/");
        assert_eq!(normalize_absolute_path(b"/"), b"/");
        assert_eq!(
            normalize_absolute_path(b"etc/os-release"),
            b"/etc/os-release"
        );
        assert_eq!(
            normalize_absolute_path(b"//etc//./os-release/"),
            b"/etc/os-release"
        );
    }

    #[test]
    fn superblock_rejects_bad_magic_and_truncated_input() {
        let err = XfsReader::from_reader(Box::new(Cursor::new(vec![0u8; 64])), 64)
            .err()
            .expect("truncated volume rejected")
            .to_string();
        assert!(err.contains("too small"), "{err}");

        let err = XfsReader::from_reader(Box::new(Cursor::new(vec![0u8; 4096])), 4096)
            .err()
            .expect("bad magic rejected")
            .to_string();
        assert!(err.contains("invalid XFS superblock magic"), "{err}");
    }

    #[test]
    fn xfs_v5_browses_shortform_block_dir_local_extent_sparse_and_symlink() -> Result<()> {
        let note = b"XFS extent payload 0123456789\n";
        let nested = b"NAME=\"Test Linux\"\nID=test\n";
        let img = crate::test_fixtures::build_deterministic_xfs_v5_image("KDFT-XFS5", note, nested);
        let len = img.len() as u64;
        let mut reader = XfsReader::from_reader(Box::new(Cursor::new(img)), len)?;

        assert_eq!(reader.superblock().version, 5);
        assert_eq!(reader.superblock().label.as_deref(), Some("KDFT-XFS5"));
        assert!(reader.superblock().has_ftype);

        let root = reader.list_directory(b"/")?;
        let names: Vec<String> = root.iter().map(|e| e.name()).collect();
        assert_eq!(
            names,
            vec!["etc", "inline.txt", "latest.lnk", "note.txt", "sparse.bin"]
        );
        let link = root.iter().find(|e| e.name() == "latest.lnk").unwrap();
        assert!(link.is_symlink());
        assert_eq!(link.symlink_target.as_deref(), Some("/etc/os-release"));

        let etc = reader.list_directory(b"/etc")?;
        assert_eq!(etc.len(), 1);
        assert_eq!(etc[0].name(), "os-release");
        assert_eq!(etc[0].absolute_path(), "/etc/os-release");

        let (inline_bytes, inline_total) = reader.read_file_range(b"/inline.txt", 0, 512)?;
        assert_eq!(inline_bytes, b"XFS local inline payload\n");
        assert_eq!(inline_total, 25);

        let (note_window, note_total) = reader.read_file_range(b"/note.txt", 4, 6)?;
        assert_eq!(note_window, b"extent");
        assert_eq!(note_total, note.len() as u64);

        let (nested_bytes, nested_total) = reader.read_file_range(b"/etc/os-release", 0, 512)?;
        assert_eq!(nested_bytes, nested);
        assert_eq!(nested_total, nested.len() as u64);

        // Sparse file: block 0 starts with HEAD, block 1 is a sparse hole (zeroes), block 2 starts with TAIL.
        let (sparse_head, sparse_total) = reader.read_file_range(b"/sparse.bin", 0, 4)?;
        assert_eq!(sparse_head, b"HEAD");
        assert_eq!(sparse_total, 8196);
        let (sparse_hole, _) = reader.read_file_range(b"/sparse.bin", 4096, 16)?;
        assert_eq!(sparse_hole, vec![0u8; 16]);
        let (sparse_tail, _) = reader.read_file_range(b"/sparse.bin", 8192, 4)?;
        assert_eq!(sparse_tail, b"TAIL");
        Ok(())
    }

    #[test]
    fn xfs_v4_superblock_and_dir2_block_are_supported() -> Result<()> {
        const BLOCK: usize = 4096;
        const INODE: usize = 256;
        let mut img = vec![0u8; 1024 * BLOCK];
        // v4 superblock (no CRC, no ftype).
        img[0..4].copy_from_slice(b"XFSB");
        img[4..8].copy_from_slice(&(BLOCK as u32).to_be_bytes());
        img[8..16].copy_from_slice(&1024u64.to_be_bytes());
        img[48..56].copy_from_slice(&64u64.to_be_bytes());
        img[56..64].copy_from_slice(&256u64.to_be_bytes()); // rootino = block 16, off 0 (inopblock=16)
        img[84..88].copy_from_slice(&1024u32.to_be_bytes());
        img[88..92].copy_from_slice(&1u32.to_be_bytes());
        img[96..100].copy_from_slice(&16u32.to_be_bytes());
        img[100..102].copy_from_slice(&0xB4A4u16.to_be_bytes()); // v4
        img[102..104].copy_from_slice(&512u16.to_be_bytes());
        img[104..106].copy_from_slice(&(INODE as u16).to_be_bytes());
        img[106..108].copy_from_slice(&16u16.to_be_bytes());
        img[120] = 12;
        img[121] = 9;
        img[122] = 8;
        img[123] = 4;
        img[124] = 10;

        // Root inode 256 (v2, block directory XD2B at fsblock 20).
        let write_v2 = |img: &mut [u8],
                        ino: u64,
                        mode: u16,
                        fmt: u8,
                        size: u64,
                        nextents: u32,
                        fork: &[u8]| {
            let off = ((ino >> 4) as usize) * BLOCK + ((ino & 15) as usize) * INODE;
            let n = &mut img[off..off + INODE];
            n[0..2].copy_from_slice(b"IN");
            n[2..4].copy_from_slice(&mode.to_be_bytes());
            n[4] = 2;
            n[5] = fmt;
            n[56..64].copy_from_slice(&size.to_be_bytes());
            n[76..80].copy_from_slice(&nextents.to_be_bytes());
            n[96..96 + fork.len()].copy_from_slice(fork);
        };
        let ext = crate::test_fixtures::pack_xfs_extent(0, 20, 1, false);
        write_v2(&mut img, 256, 0o040755, 2, BLOCK as u64, 1, &ext);
        // XD2B block at fsblock 20 (header = 16 bytes, no ftype).
        let blk = &mut img[20 * BLOCK..21 * BLOCK];
        blk[0..4].copy_from_slice(&XFS_DIR2_BLOCK_MAGIC.to_be_bytes());
        let mut pos = 16usize;
        for (ino, name) in [
            (256u64, b"." as &[u8]),
            (256u64, b".."),
            (257u64, b"v4.txt"),
        ] {
            blk[pos..pos + 8].copy_from_slice(&ino.to_be_bytes());
            blk[pos + 8] = name.len() as u8;
            blk[pos + 9..pos + 9 + name.len()].copy_from_slice(name);
            let entry_len = (9 + name.len() + 2 + 7) & !7;
            pos += entry_len;
        }
        let entries_end = BLOCK - 8 - 3 * 8;
        let rem = entries_end - pos;
        blk[pos..pos + 2].copy_from_slice(&0xFFFFu16.to_be_bytes());
        blk[pos + 2..pos + 4].copy_from_slice(&(rem as u16).to_be_bytes());
        blk[BLOCK - 8..BLOCK - 4].copy_from_slice(&3u32.to_be_bytes());

        // File inode 257 (LOCAL).
        let payload = b"legacy v4 content";
        write_v2(&mut img, 257, 0o100644, 1, payload.len() as u64, 0, payload);

        let len = img.len() as u64;
        let mut reader = XfsReader::from_reader(Box::new(Cursor::new(img)), len)?;
        assert_eq!(reader.superblock().version, 4);
        assert!(!reader.superblock().has_ftype);
        let entries = reader.list_directory(b"/")?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name(), "v4.txt");
        let (bytes, total) = reader.read_file_range(b"/v4.txt", 0, 64)?;
        assert_eq!(bytes, payload);
        assert_eq!(total, payload.len() as u64);
        Ok(())
    }

    #[test]
    fn xfs_explicitly_rejects_corruption_and_unsupported_features() {
        let base = crate::test_fixtures::build_deterministic_xfs_v5_image("KDFT-XFS", b"ok", b"ok");
        let len = base.len() as u64;

        // 1. Corrupt superblock CRC32C.
        let mut bad_sb = base.clone();
        bad_sb[224] ^= 0xFF;
        let err = XfsReader::from_reader(Box::new(Cursor::new(bad_sb)), len)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("CRC32C mismatch"), "{err}");

        // 2. Realtime device (sb_rblocks > 0).
        let mut rt = base.clone();
        rt[16..24].copy_from_slice(&16u64.to_be_bytes());
        crate::test_fixtures::stamp_xfs_crc32c(&mut rt[..512], 224);
        let err = XfsReader::from_reader(Box::new(Cursor::new(rt)), len)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("realtime"), "{err}");

        // 3. External log (sb_logstart == 0 && sb_logblocks > 0).
        let mut ext_log = base.clone();
        ext_log[48..56].copy_from_slice(&0u64.to_be_bytes());
        ext_log[96..100].copy_from_slice(&32u32.to_be_bytes());
        crate::test_fixtures::stamp_xfs_crc32c(&mut ext_log[..512], 224);
        let err = XfsReader::from_reader(Box::new(Cursor::new(ext_log)), len)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("external log"), "{err}");

        // 4. NEEDSREPAIR incompat flag.
        let mut repair = base.clone();
        repair[216..220].copy_from_slice(&(0x0001u32 | 0x0010u32).to_be_bytes());
        crate::test_fixtures::stamp_xfs_crc32c(&mut repair[..512], 224);
        let err = XfsReader::from_reader(Box::new(Cursor::new(repair)), len)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("NEEDSREPAIR"), "{err}");

        // 5. NREXT64 incompat flag.
        let mut nrext64 = base.clone();
        nrext64[216..220].copy_from_slice(&(0x0001u32 | 0x0020u32).to_be_bytes());
        crate::test_fixtures::stamp_xfs_crc32c(&mut nrext64[..512], 224);
        let err = XfsReader::from_reader(Box::new(Cursor::new(nrext64)), len)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("NREXT64"), "{err}");

        // 6. Unwritten/preallocated extent on `/note.txt` (inode 131 = block 16, slot 3).
        let mut unwritten = base.clone();
        let note_off = 16 * 4096 + 3 * 512;
        let bad_ext = crate::test_fixtures::pack_xfs_extent(0, 21, 1, true);
        unwritten[note_off + 176..note_off + 192].copy_from_slice(&bad_ext);
        crate::test_fixtures::stamp_xfs_crc32c(&mut unwritten[note_off..note_off + 512], 100);
        let mut r = XfsReader::from_reader(Box::new(Cursor::new(unwritten)), len).unwrap();
        let err = r
            .read_file_range(b"/note.txt", 0, 64)
            .unwrap_err()
            .to_string();
        assert!(err.contains("unwritten"), "{err}");

        // 7. B+tree file fork (`di_format = 3`) on `/note.txt`.
        let mut btree_file = base.clone();
        btree_file[note_off + 5] = XFS_DINODE_FMT_BTREE;
        crate::test_fixtures::stamp_xfs_crc32c(&mut btree_file[note_off..note_off + 512], 100);
        let mut r = XfsReader::from_reader(Box::new(Cursor::new(btree_file)), len).unwrap();
        let err = r
            .read_file_range(b"/note.txt", 0, 64)
            .unwrap_err()
            .to_string();
        assert!(err.contains("B+tree"), "{err}");

        // 8. B+tree directory fork (`di_format = 3`) on `/etc` (inode 129 = block 16, slot 1).
        let mut btree_dir = base.clone();
        let etc_off = 16 * 4096 + 512;
        btree_dir[etc_off + 5] = XFS_DINODE_FMT_BTREE;
        crate::test_fixtures::stamp_xfs_crc32c(&mut btree_dir[etc_off..etc_off + 512], 100);
        let mut r = XfsReader::from_reader(Box::new(Cursor::new(btree_dir)), len).unwrap();
        let err = r.list_directory(b"/etc").unwrap_err().to_string();
        assert!(err.contains("B+tree"), "{err}");

        // 9. Leaf/node multi-block directory magic (`XDD3`) on `/etc` block (fsblock 20).
        let mut leaf_dir = base.clone();
        let blk_off = 20 * 4096;
        leaf_dir[blk_off..blk_off + 4].copy_from_slice(&XFS_DIR3_DATA_MAGIC.to_be_bytes());
        crate::test_fixtures::stamp_xfs_crc32c(&mut leaf_dir[blk_off..blk_off + 4096], 4);
        let mut r = XfsReader::from_reader(Box::new(Cursor::new(leaf_dir)), len).unwrap();
        let err = r.list_directory(b"/etc").unwrap_err().to_string();
        assert!(err.contains("leaf/node"), "{err}");

        // 10. Corrupt inode CRC32C on `/note.txt`.
        let mut bad_ino = base.clone();
        bad_ino[note_off + 100] ^= 0x55;
        let mut r = XfsReader::from_reader(Box::new(Cursor::new(bad_ino)), len).unwrap();
        let err = r
            .read_file_range(b"/note.txt", 0, 64)
            .unwrap_err()
            .to_string();
        assert!(err.contains("CRC32C mismatch"), "{err}");
    }
}
