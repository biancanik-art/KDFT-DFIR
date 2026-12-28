use std::collections::HashSet;
use std::convert::TryFrom;
use std::io;

use anyhow::ensure;
use anyhow::Error;
use positioned_io::ReadAt;

use crate::assumption_failed;
use crate::read_le16;
use crate::read_le32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataMapping {
    Extents,
    LegacyBlockPointers,
}

#[derive(Debug)]
struct Extent {
    /// The docs call this 'block' (like everything else). I've invented a different name.
    part: u32,
    start: u64,
    len: u16,
    initialized: bool,
}

pub struct TreeReader<R> {
    inner: R,
    pos: u64,
    len: u64,
    block_size: u32,
    extents: Vec<Extent>,
}

impl<R> TreeReader<R>
where
    R: ReadAt,
{
    pub(crate) fn new(
        inner: R,
        block_size: u32,
        size: u64,
        core: [u8; crate::INODE_CORE_SIZE],
        checksum_prefix: Option<u32>,
        mapping: DataMapping,
    ) -> Result<TreeReader<R>, Error> {
        let mut load_block = |block| crate::load_disc_bytes(&inner, block_size, block);
        let extents = match mapping {
            DataMapping::Extents => load_extent_tree(&mut load_block, core, checksum_prefix)?,
            DataMapping::LegacyBlockPointers => {
                load_legacy_block_map(&mut load_block, core, block_size, size)?
            }
        };
        Ok(TreeReader::create(inner, block_size, size, extents))
    }

    fn create(inner: R, block_size: u32, size: u64, extents: Vec<Extent>) -> TreeReader<R> {
        TreeReader {
            pos: 0,
            len: size,
            inner,
            extents,
            block_size,
        }
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    pub(crate) fn first_extent_location(&self) -> Result<Option<(u64, u64, u64)>, Error> {
        let block_size = u64::from(self.block_size);
        for extent in self
            .extents
            .iter()
            .filter(|extent| extent.initialized && extent.len > 0)
        {
            let file_offset = u64::from(extent.part)
                .checked_mul(block_size)
                .ok_or_else(|| assumption_failed("extent file offset overflow"))?;
            if file_offset >= self.len {
                continue;
            }
            let filesystem_offset = extent
                .start
                .checked_mul(block_size)
                .ok_or_else(|| assumption_failed("extent filesystem offset overflow"))?;
            let extent_bytes = u64::from(extent.len)
                .checked_mul(block_size)
                .ok_or_else(|| assumption_failed("extent byte length overflow"))?;
            let contiguous_bytes = extent_bytes.min(self.len - file_offset);
            return Ok(Some((file_offset, filesystem_offset, contiguous_bytes)));
        }
        Ok(None)
    }
}

fn push_legacy_data_block(
    extents: &mut Vec<Extent>,
    logical_block: u64,
    physical_block: u32,
) -> Result<(), Error> {
    if physical_block == 0 {
        return Ok(());
    }
    let part = u32::try_from(logical_block)
        .map_err(|_| assumption_failed("legacy inode logical block exceeds u32"))?;
    if let Some(last) = extents.last_mut() {
        let last_logical_end = last
            .part
            .checked_add(u32::from(last.len))
            .ok_or_else(|| assumption_failed("legacy logical block range overflow"))?;
        let last_physical_end = last
            .start
            .checked_add(u64::from(last.len))
            .ok_or_else(|| assumption_failed("legacy physical block range overflow"))?;
        if last_logical_end == part
            && last_physical_end == u64::from(physical_block)
            && last.len < u16::MAX
        {
            last.len += 1;
            return Ok(());
        }
    }
    extents.push(Extent {
        part,
        start: u64::from(physical_block),
        len: 1,
        initialized: true,
    });
    Ok(())
}

fn legacy_level_capacity(pointers_per_block: u64, level: u8) -> Result<u64, Error> {
    let mut capacity = 1u64;
    for _ in 0..level {
        capacity = capacity
            .checked_mul(pointers_per_block)
            .ok_or_else(|| assumption_failed("legacy indirect block capacity overflow"))?;
    }
    Ok(capacity)
}

#[allow(clippy::too_many_arguments)]
fn load_legacy_indirect<F>(
    load_block: &mut F,
    pointer_block: u32,
    level: u8,
    logical_start: u64,
    logical_count: u64,
    pointers_per_block: u64,
    visited_indirect_blocks: &mut HashSet<u32>,
    extents: &mut Vec<Extent>,
) -> Result<(), Error>
where
    F: FnMut(u64) -> Result<Vec<u8>, Error>,
{
    if logical_count == 0 || pointer_block == 0 {
        return Ok(());
    }
    ensure!(
        (1..=3).contains(&level),
        assumption_failed("legacy indirect level must be between one and three")
    );
    ensure!(
        visited_indirect_blocks.insert(pointer_block),
        assumption_failed(format!(
            "legacy indirect block cycle or alias at block {pointer_block}"
        ))
    );

    let data = load_block(u64::from(pointer_block))?;
    let expected_len = usize::try_from(
        pointers_per_block
            .checked_mul(4)
            .ok_or_else(|| assumption_failed("legacy pointer block size overflow"))?,
    )?;
    ensure!(
        data.len() >= expected_len,
        assumption_failed(format!(
            "legacy indirect block is short: {} < {expected_len}",
            data.len()
        ))
    );

    if level == 1 {
        ensure!(
            logical_count <= pointers_per_block,
            assumption_failed("legacy single-indirect request exceeds pointer block")
        );
        for index in 0..logical_count {
            let byte_offset = usize::try_from(index.checked_mul(4).ok_or_else(|| {
                assumption_failed("legacy indirect pointer byte offset overflow")
            })?)?;
            let physical = read_le32(&data[byte_offset..byte_offset + 4]);
            push_legacy_data_block(extents, logical_start + index, physical)?;
        }
        return Ok(());
    }

    let child_capacity = legacy_level_capacity(pointers_per_block, level - 1)?;
    let mut remaining = logical_count;
    let mut child_logical_start = logical_start;
    for index in 0..pointers_per_block {
        if remaining == 0 {
            break;
        }
        let byte_offset =
            usize::try_from(index.checked_mul(4).ok_or_else(|| {
                assumption_failed("legacy indirect pointer byte offset overflow")
            })?)?;
        let child_pointer = read_le32(&data[byte_offset..byte_offset + 4]);
        let child_count = remaining.min(child_capacity);
        load_legacy_indirect(
            load_block,
            child_pointer,
            level - 1,
            child_logical_start,
            child_count,
            pointers_per_block,
            visited_indirect_blocks,
            extents,
        )?;
        child_logical_start = child_logical_start
            .checked_add(child_count)
            .ok_or_else(|| assumption_failed("legacy logical block offset overflow"))?;
        remaining -= child_count;
    }
    ensure!(
        remaining == 0,
        assumption_failed("legacy indirect tree is too small for inode size")
    );
    Ok(())
}

fn load_legacy_block_map<F>(
    load_block: &mut F,
    core: [u8; crate::INODE_CORE_SIZE],
    block_size: u32,
    size: u64,
) -> Result<Vec<Extent>, Error>
where
    F: FnMut(u64) -> Result<Vec<u8>, Error>,
{
    ensure!(
        block_size >= 4 && block_size.is_multiple_of(4),
        assumption_failed(format!(
            "legacy inode requires a block size divisible by four, got {block_size}"
        ))
    );
    if size == 0 {
        return Ok(Vec::new());
    }
    let block_size_u64 = u64::from(block_size);
    let logical_blocks = size
        .checked_add(block_size_u64 - 1)
        .ok_or_else(|| assumption_failed("legacy inode size rounding overflow"))?
        / block_size_u64;
    ensure!(
        logical_blocks <= u64::from(u32::MAX),
        assumption_failed("legacy inode exceeds the supported logical block range")
    );

    let mut pointers = [0u32; 15];
    for (index, pointer) in pointers.iter_mut().enumerate() {
        let offset = index * 4;
        *pointer = read_le32(&core[offset..offset + 4]);
    }
    let pointers_per_block = block_size_u64 / 4;
    let total_capacity = 12u64
        .checked_add(legacy_level_capacity(pointers_per_block, 1)?)
        .and_then(|value| value.checked_add(legacy_level_capacity(pointers_per_block, 2).ok()?))
        .and_then(|value| value.checked_add(legacy_level_capacity(pointers_per_block, 3).ok()?))
        .ok_or_else(|| assumption_failed("legacy inode address capacity overflow"))?;
    ensure!(
        logical_blocks <= total_capacity,
        assumption_failed(format!(
            "legacy inode size needs {logical_blocks} blocks but its pointer tree addresses at most {total_capacity}"
        ))
    );

    let mut extents = Vec::new();
    let direct_count = logical_blocks.min(12);
    for logical in 0..direct_count {
        push_legacy_data_block(&mut extents, logical, pointers[logical as usize])?;
    }
    let mut remaining = logical_blocks - direct_count;
    let mut logical_start = direct_count;
    let mut visited_indirect_blocks = HashSet::new();
    for (level, pointer) in [(1u8, pointers[12]), (2, pointers[13]), (3, pointers[14])] {
        if remaining == 0 {
            break;
        }
        let capacity = legacy_level_capacity(pointers_per_block, level)?;
        let count = remaining.min(capacity);
        load_legacy_indirect(
            load_block,
            pointer,
            level,
            logical_start,
            count,
            pointers_per_block,
            &mut visited_indirect_blocks,
            &mut extents,
        )?;
        logical_start = logical_start
            .checked_add(count)
            .ok_or_else(|| assumption_failed("legacy logical block offset overflow"))?;
        remaining -= count;
    }
    ensure!(
        remaining == 0,
        assumption_failed("legacy inode pointer tree ended before the declared file size")
    );
    Ok(extents)
}

enum FoundPart<'a> {
    Actual(&'a Extent),
    Sparse(u32),
}

fn find_part(part: u32, extents: &[Extent]) -> FoundPart<'_> {
    for extent in extents {
        if part < extent.part {
            // we've gone past it
            return FoundPart::Sparse(extent.part - part);
        }

        let extent_end = extent.part.saturating_add(u32::from(extent.len));
        if part >= extent.part && part < extent_end {
            // we're inside it
            return if extent.initialized {
                FoundPart::Actual(extent)
            } else {
                FoundPart::Sparse(extent_end - part)
            };
        }
    }

    FoundPart::Sparse(u32::MAX)
}

impl<R> io::Read for TreeReader<R>
where
    R: ReadAt,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos == self.len {
            return Ok(0);
        }

        if self.pos > self.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ext4 reader position is beyond end of file",
            ));
        }

        let block_size = u64::from(self.block_size);
        if block_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ext4 block size cannot be zero",
            ));
        }

        let wanted_block = u32::try_from(self.pos / block_size).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "ext4 logical block number exceeds the extent format",
            )
        })?;
        let read_of_this_block = self.pos % block_size;

        match find_part(wanted_block, &self.extents) {
            FoundPart::Actual(extent) => {
                let bytes_through_extent =
                    (block_size * u64::from(wanted_block - extent.part)) + read_of_this_block;
                let remaining_bytes_in_extent =
                    (u64::from(extent.len) * block_size) - bytes_through_extent;
                let to_read = std::cmp::min(remaining_bytes_in_extent, buf.len() as u64) as usize;
                let to_read = std::cmp::min(to_read as u64, self.len - self.pos) as usize;
                let offset = extent
                    .start
                    .checked_mul(block_size)
                    .and_then(|start| start.checked_add(bytes_through_extent))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "ext4 physical extent offset overflow",
                        )
                    })?;
                let read = self.inner.read_at(offset, &mut buf[0..to_read])?;
                self.pos = self
                    .pos
                    .checked_add(read as u64)
                    .ok_or_else(|| io::Error::other("ext4 reader position overflow"))?;
                Ok(read)
            }
            FoundPart::Sparse(max) => {
                let max_bytes = u64::from(max) * block_size;
                let read = std::cmp::min(max_bytes, buf.len() as u64) as usize;
                let read = std::cmp::min(read as u64, self.len - self.pos) as usize;
                zero(&mut buf[0..read]);
                self.pos = self
                    .pos
                    .checked_add(read as u64)
                    .ok_or_else(|| io::Error::other("ext4 reader position overflow"))?;
                Ok(read)
            }
        }
    }
}

impl<R> io::Seek for TreeReader<R>
where
    R: ReadAt,
{
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        let requested = match pos {
            io::SeekFrom::Start(set) => i128::from(set),
            io::SeekFrom::Current(diff) => i128::from(self.pos) + i128::from(diff),
            io::SeekFrom::End(diff) => i128::from(self.len) + i128::from(diff),
        };
        if requested < 0 || requested > i128::from(self.len) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot seek outside ext4 file bounds",
            ));
        }
        self.pos = requested as u64;
        Ok(self.pos)
    }
}

fn add_found_extents<F>(
    load_block: &mut F,
    data: &[u8],
    expected_depth: u16,
    extents: &mut Vec<Extent>,
    checksum_prefix: Option<u32>,
    first_level: bool,
) -> Result<(), Error>
where
    F: FnMut(u64) -> Result<Vec<u8>, Error>,
{
    ensure!(
        data.len() >= 12,
        assumption_failed(format!("extent node is too short: {} bytes", data.len()))
    );
    ensure!(
        0x0a == data[0] && 0xf3 == data[1],
        assumption_failed("invalid extent magic")
    );

    let extent_entries = read_le16(&data[2..]);
    let max_entries = read_le16(&data[4..]);
    let depth = read_le16(&data[6..]);
    // 8..: generation, not used in standard ext4

    ensure!(
        expected_depth == depth,
        assumption_failed(format!("depth incorrect: {} != {}", expected_depth, depth))
    );

    ensure!(
        extent_entries <= max_entries,
        assumption_failed(format!(
            "extent node has {extent_entries} entries but capacity is {max_entries}"
        ))
    );
    let checksum_bytes = usize::from(!first_level && checksum_prefix.is_some()) * 4;
    let usable_len = data.len().saturating_sub(checksum_bytes);
    let entries_end = 12usize
        .checked_add(
            usize::from(extent_entries)
                .checked_mul(12)
                .ok_or_else(|| assumption_failed("extent entry byte count overflow"))?,
        )
        .ok_or_else(|| assumption_failed("extent node byte count overflow"))?;
    ensure!(
        entries_end <= usable_len,
        assumption_failed(format!(
            "extent entries exceed node bounds: need {entries_end}, have {usable_len}"
        ))
    );

    if !first_level && checksum_prefix.is_some() {
        let end_of_entries = data.len() - 4;
        let on_disc = read_le32(&data[end_of_entries..(end_of_entries + 4)]);
        let computed = crate::parse::ext4_style_crc32c_le(
            checksum_prefix.ok_or_else(|| assumption_failed("missing extent checksum prefix"))?,
            &data[..end_of_entries],
        );

        ensure!(
            computed == on_disc,
            assumption_failed(format!(
                "extent checksum mismatch: {:08x} != {:08x} @ {}",
                on_disc,
                computed,
                data.len()
            ),)
        );
    }

    if 0 == depth {
        for en in 0..extent_entries {
            let raw_extent = &data[12 + usize::from(en) * 12..];
            let ee_block = read_le32(raw_extent);
            let encoded_len = read_le16(&raw_extent[4..]);
            let initialized = encoded_len <= 0x8000;
            let ee_len = if initialized {
                encoded_len
            } else {
                encoded_len - 0x8000
            };
            ensure!(
                ee_len != 0,
                assumption_failed("extent has a zero logical length")
            );
            let ee_start_hi = read_le16(&raw_extent[6..]);
            let ee_start_lo = read_le32(&raw_extent[8..]);
            let ee_start = u64::from(ee_start_lo) | (u64::from(ee_start_hi) << 32);

            extents.push(Extent {
                part: ee_block,
                start: ee_start,
                len: ee_len,
                initialized,
            });
        }

        return Ok(());
    }

    for en in 0..extent_entries {
        let extent_idx = &data[12 + usize::from(en) * 12..];
        //            let ei_block = as_u32(extent_idx);
        let ei_leaf_lo = read_le32(&extent_idx[4..]);
        let ei_leaf_hi = read_le16(&extent_idx[8..]);
        let ee_leaf: u64 = u64::from(ei_leaf_lo) + (u64::from(ei_leaf_hi) << 32);
        let data = load_block(ee_leaf)?;
        add_found_extents(
            load_block,
            &data,
            depth - 1,
            extents,
            checksum_prefix,
            false,
        )?;
    }

    Ok(())
}

fn load_extent_tree<F>(
    load_block: &mut F,
    core: [u8; crate::INODE_CORE_SIZE],
    checksum_prefix: Option<u32>,
) -> Result<Vec<Extent>, Error>
where
    F: FnMut(u64) -> Result<Vec<u8>, Error>,
{
    ensure!(
        0x0a == core[0] && 0xf3 == core[1],
        assumption_failed("invalid extent magic")
    );

    let extent_entries = read_le16(&core[2..]);
    // 4..: max; doesn't seem to be useful during read
    let depth = read_le16(&core[6..]);

    ensure!(
        depth <= 5,
        assumption_failed(format!("initial depth too high: {}", depth))
    );

    let mut extents = Vec::with_capacity(usize::from(extent_entries) + usize::from(depth) * 200);

    add_found_extents(
        load_block,
        &core,
        depth,
        &mut extents,
        checksum_prefix,
        true,
    )?;

    extents.sort_by_key(|e| e.part);

    for extent in &extents {
        extent
            .part
            .checked_add(u32::from(extent.len))
            .ok_or_else(|| assumption_failed("extent logical block range overflow"))?;
    }
    for pair in extents.windows(2) {
        let previous_end = pair[0].part + u32::from(pair[0].len);
        ensure!(
            previous_end <= pair[1].part,
            assumption_failed(format!(
                "overlapping extents at logical blocks {} and {}",
                pair[0].part, pair[1].part
            ))
        );
    }

    Ok(extents)
}

fn zero(buf: &mut [u8]) {
    buf.fill(0);
}

#[cfg(test)]
mod tests {
    use std::convert::TryFrom;
    use std::io::{self, Read, Seek};

    use crate::extents::TreeReader;
    use crate::extents::{DataMapping, Extent};

    #[test]
    fn simple_tree() {
        let data = (0..255u8).collect::<Vec<u8>>();
        let size = 4 + 4 * 2;
        let mut reader = TreeReader::create(
            data,
            4,
            u64::try_from(size).expect("infallible u64 conversion"),
            vec![
                Extent {
                    part: 0,
                    start: 10,
                    len: 1,
                    initialized: true,
                },
                Extent {
                    part: 1,
                    start: 20,
                    len: 2,
                    initialized: true,
                },
            ],
        );

        let mut res = Vec::new();
        assert_eq!(size, reader.read_to_end(&mut res).unwrap());

        assert_eq!(vec![40, 41, 42, 43, 80, 81, 82, 83, 84, 85, 86, 87], res);
    }

    #[test]
    fn zero_buf() {
        let mut buf = [7u8; 5];
        assert_eq!(7, buf[0]);
        crate::extents::zero(&mut buf);
        for i in &buf {
            assert_eq!(0, *i);
        }
    }

    #[test]
    fn extent_physical_high_bits_are_shifted_by_32() {
        let mut core = [0u8; crate::INODE_CORE_SIZE];
        core[0..2].copy_from_slice(&0xf30au16.to_le_bytes());
        core[2..4].copy_from_slice(&1u16.to_le_bytes());
        core[4..6].copy_from_slice(&4u16.to_le_bytes());
        core[12..16].copy_from_slice(&3u32.to_le_bytes());
        core[16..18].copy_from_slice(&1u16.to_le_bytes());
        core[18..20].copy_from_slice(&2u16.to_le_bytes());
        core[20..24].copy_from_slice(&7u32.to_le_bytes());

        let extents = super::load_extent_tree(&mut |_| unreachable!(), core, None).unwrap();
        assert_eq!(extents[0].start, (2u64 << 32) | 7);
    }

    #[test]
    fn unwritten_extent_reads_as_zero_and_is_not_a_physical_source() {
        let data = (0..128u8).collect::<Vec<u8>>();
        let mut reader = TreeReader::create(
            data,
            4,
            8,
            vec![
                Extent {
                    part: 0,
                    start: 10,
                    len: 1,
                    initialized: false,
                },
                Extent {
                    part: 1,
                    start: 20,
                    len: 1,
                    initialized: true,
                },
            ],
        );

        assert_eq!(reader.first_extent_location().unwrap(), Some((4, 80, 4)));
        let mut result = Vec::new();
        reader.read_to_end(&mut result).unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 80, 81, 82, 83]);
    }

    #[test]
    fn seek_rejects_positions_outside_file_without_panicking() {
        let mut reader = TreeReader::create(Vec::<u8>::new(), 4, 8, Vec::new());
        assert_eq!(
            reader.seek(io::SeekFrom::End(-1)).unwrap(),
            7,
            "standard negative seek from end should work"
        );
        assert_eq!(
            reader.seek(io::SeekFrom::Current(-8)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            reader.seek(io::SeekFrom::End(1)).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn oversized_logical_block_returns_error_without_panicking() {
        let len = (u64::from(u32::MAX) + 2) * 4;
        let mut reader = TreeReader::create(Vec::<u8>::new(), 4, len, Vec::new());
        reader
            .seek(io::SeekFrom::Start((u64::from(u32::MAX) + 1) * 4))
            .unwrap();
        let mut byte = [0u8; 1];
        assert_eq!(
            reader.read(&mut byte).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn overflowing_physical_extent_offset_is_rejected() {
        let reader = TreeReader::create(
            Vec::<u8>::new(),
            u32::MAX,
            1,
            vec![Extent {
                part: 0,
                start: u64::MAX,
                len: 1,
                initialized: true,
            }],
        );
        assert!(reader.first_extent_location().is_err());
    }

    #[test]
    fn first_extent_location_is_limited_to_logical_file_size() {
        let reader = TreeReader::create(
            Vec::<u8>::new(),
            4,
            6,
            vec![Extent {
                part: 1,
                start: 10,
                len: 3,
                initialized: true,
            }],
        );
        assert_eq!(reader.first_extent_location().unwrap(), Some((4, 40, 2)));
    }

    #[test]
    fn extent_beyond_logical_end_is_not_reported_as_file_data() {
        let reader = TreeReader::create(
            Vec::<u8>::new(),
            4,
            4,
            vec![Extent {
                part: 1,
                start: 10,
                len: 1,
                initialized: true,
            }],
        );
        assert_eq!(reader.first_extent_location().unwrap(), None);
    }

    #[test]
    fn legacy_direct_blocks_preserve_sparse_holes() {
        const BLOCK_SIZE: u32 = 16;
        let mut data = vec![0u8; 16 * 12];
        data[5 * 16..6 * 16].fill(0x55);
        data[7 * 16..8 * 16].fill(0x77);
        let mut core = [0u8; crate::INODE_CORE_SIZE];
        core[0..4].copy_from_slice(&5u32.to_le_bytes());
        core[8..12].copy_from_slice(&7u32.to_le_bytes());

        let mut reader = TreeReader::new(
            data,
            BLOCK_SIZE,
            3 * u64::from(BLOCK_SIZE),
            core,
            None,
            DataMapping::LegacyBlockPointers,
        )
        .unwrap();
        let mut result = Vec::new();
        reader.read_to_end(&mut result).unwrap();
        assert_eq!(&result[..16], &[0x55; 16]);
        assert_eq!(&result[16..32], &[0; 16]);
        assert_eq!(&result[32..48], &[0x77; 16]);
        assert_eq!(reader.first_extent_location().unwrap(), Some((0, 80, 16)));
    }

    #[test]
    fn legacy_single_indirect_block_is_read_after_direct_blocks() {
        const BLOCK_SIZE: u32 = 64;
        let mut data = vec![0u8; 64 * 40];
        let mut core = [0u8; crate::INODE_CORE_SIZE];
        for logical in 0..12usize {
            let physical = u32::try_from(logical + 1).unwrap();
            core[logical * 4..logical * 4 + 4].copy_from_slice(&physical.to_le_bytes());
            data[(logical + 1) * 64..(logical + 2) * 64].fill(u8::try_from(logical + 1).unwrap());
        }
        core[12 * 4..13 * 4].copy_from_slice(&20u32.to_le_bytes());
        data[20 * 64..20 * 64 + 4].copy_from_slice(&30u32.to_le_bytes());
        data[30 * 64..31 * 64].fill(0xEE);

        let mut reader = TreeReader::new(
            data,
            BLOCK_SIZE,
            13 * u64::from(BLOCK_SIZE),
            core,
            None,
            DataMapping::LegacyBlockPointers,
        )
        .unwrap();
        let mut result = Vec::new();
        reader.read_to_end(&mut result).unwrap();
        assert_eq!(result.len(), 13 * 64);
        assert_eq!(&result[12 * 64..13 * 64], &[0xEE; 64]);
    }

    #[test]
    fn legacy_double_and_triple_indirect_trees_are_bounded_and_readable() {
        const BLOCK_SIZE: u32 = 4;
        let mut data = vec![0u8; 4 * 40];
        let mut core = [0u8; crate::INODE_CORE_SIZE];
        for logical in 0..12usize {
            let physical = u32::try_from(logical + 1).unwrap();
            core[logical * 4..logical * 4 + 4].copy_from_slice(&physical.to_le_bytes());
            data[(logical + 1) * 4..(logical + 2) * 4].fill(u8::try_from(logical + 1).unwrap());
        }
        // With a four-byte test block there is one pointer per indirect block,
        // which exercises every level without allocating a large fixture.
        core[12 * 4..13 * 4].copy_from_slice(&20u32.to_le_bytes());
        data[20 * 4..21 * 4].copy_from_slice(&30u32.to_le_bytes());
        core[13 * 4..14 * 4].copy_from_slice(&21u32.to_le_bytes());
        data[21 * 4..22 * 4].copy_from_slice(&22u32.to_le_bytes());
        data[22 * 4..23 * 4].copy_from_slice(&31u32.to_le_bytes());
        core[14 * 4..15 * 4].copy_from_slice(&23u32.to_le_bytes());
        data[23 * 4..24 * 4].copy_from_slice(&24u32.to_le_bytes());
        data[24 * 4..25 * 4].copy_from_slice(&25u32.to_le_bytes());
        data[25 * 4..26 * 4].copy_from_slice(&32u32.to_le_bytes());
        data[30 * 4..31 * 4].fill(0xD1);
        data[31 * 4..32 * 4].fill(0xD2);
        data[32 * 4..33 * 4].fill(0xD3);

        let mut reader = TreeReader::new(
            data,
            BLOCK_SIZE,
            15 * u64::from(BLOCK_SIZE),
            core,
            None,
            DataMapping::LegacyBlockPointers,
        )
        .unwrap();
        let mut result = Vec::new();
        reader.read_to_end(&mut result).unwrap();
        assert_eq!(&result[12 * 4..13 * 4], &[0xD1; 4]);
        assert_eq!(&result[13 * 4..14 * 4], &[0xD2; 4]);
        assert_eq!(&result[14 * 4..15 * 4], &[0xD3; 4]);
    }
}
