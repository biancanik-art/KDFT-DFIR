//! One native event per result, with coordinates taken from physical chunk
//! numbers and the record header—not iteration order (EVTX files can wrap).

use anyhow::{anyhow, Context, Result};
use evtx::{EvtxParser, ParserSettings, SerializedEvtxRecord};
use serde_json::Value;
use std::fs::File;
use std::sync::Arc;

const FILE_HEADER_BYTES: u64 = 4096;
const CHUNK_BYTES: u64 = 65_536;
const RECORD_HEADER_BYTES: u64 = 24;
const RECORD_TRAILER_BYTES: u64 = 4;

pub(crate) struct PositionedRecord {
    pub record: SerializedEvtxRecord<Value>,
    pub coordinates: PositionedCoordinates,
}

#[derive(Debug)]
pub(crate) enum PositionedCoordinates {
    Verified(RecordCoordinates),
    Unproven(String),
}

impl PositionedCoordinates {
    fn from_checked(coordinates: Result<RecordCoordinates>) -> Self {
        match coordinates {
            Ok(coordinates) => Self::Verified(coordinates),
            Err(error) => Self::Unproven(error.to_string()),
        }
    }

    pub fn attach(&self, metadata: &mut Value) {
        match self {
            Self::Verified(coordinates) => coordinates.attach(metadata),
            Self::Unproven(diagnostic) => {
                // A failed coordinate proof is not a failed JSON decode. Keep
                // the native event, but never substitute offset zero or leave
                // a stale exact range attached to the partial observation.
                if let Some(object) = metadata.as_object_mut() {
                    for key in [
                        "evtx_chunk_number",
                        "evtx_chunk_file_offset",
                        "evtx_record_file_offset",
                        "evtx_record_length",
                        "evtx_binxml_file_offset",
                        "evtx_binxml_length",
                        "evtx_record_header_filetime",
                        "evtx_record_offset_basis",
                    ] {
                        object.remove(key);
                    }
                }
                metadata["evtx_record_offset_exact"] = false.into();
                metadata["evtx_record_offset_diagnostic"] = diagnostic.clone().into();
                metadata["evtx_parser_status"] = "partial".into();
                metadata["supported_scope_complete"] = false.into();
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct RecordCoordinates {
    chunk_number: u64,
    chunk_file_offset: u64,
    record_file_offset: u64,
    record_length: u64,
    binxml_file_offset: u64,
    binxml_length: u64,
    header_filetime: u64,
}

impl RecordCoordinates {
    fn checked(
        chunk_number: Option<u64>,
        chunk: &[u8],
        binxml_offset: u64,
        binxml_size: u32,
        source_size: u64,
    ) -> Result<Self> {
        let chunk_number = chunk_number.context("EVTX parser omitted the physical chunk number")?;
        let chunk_file_offset = chunk_number
            .checked_mul(CHUNK_BYTES)
            .and_then(|offset| offset.checked_add(FILE_HEADER_BYTES))
            .context("EVTX chunk coordinate overflow")?;
        let local_start = binxml_offset
            .checked_sub(RECORD_HEADER_BYTES)
            .context("EVTX BinXML begins before its record header")?;
        let start = usize::try_from(local_start).context("EVTX record offset exceeds usize")?;
        let header = chunk
            .get(start..start.saturating_add(RECORD_HEADER_BYTES as usize))
            .context("EVTX record header outside its source chunk")?;
        if header.get(..4) != Some(&[0x2a, 0x2a, 0, 0]) {
            return Err(anyhow!(
                "EVTX record coordinate does not point to record magic"
            ));
        }
        let record_length = u64::from(u32::from_le_bytes(header[4..8].try_into()?));
        let expected = u64::from(binxml_size)
            .checked_add(RECORD_HEADER_BYTES + RECORD_TRAILER_BYTES)
            .context("EVTX record length overflow")?;
        if record_length != expected
            || local_start
                .checked_add(record_length)
                .is_none_or(|end| end > chunk.len() as u64)
        {
            return Err(anyhow!("EVTX record length does not fit its source chunk"));
        }
        let record_file_offset = chunk_file_offset
            .checked_add(local_start)
            .context("EVTX record coordinate overflow")?;
        if record_file_offset
            .checked_add(record_length)
            .is_none_or(|end| end > source_size)
        {
            return Err(anyhow!("EVTX record extends beyond the source file"));
        }
        Ok(Self {
            chunk_number,
            chunk_file_offset,
            record_file_offset,
            record_length,
            binxml_file_offset: chunk_file_offset
                .checked_add(binxml_offset)
                .context("EVTX BinXML coordinate overflow")?,
            binxml_length: u64::from(binxml_size),
            header_filetime: u64::from_le_bytes(header[16..24].try_into()?),
        })
    }

    pub fn attach(&self, metadata: &mut Value) {
        metadata["evtx_chunk_number"] = self.chunk_number.into();
        metadata["evtx_chunk_file_offset"] = self.chunk_file_offset.into();
        metadata["evtx_record_file_offset"] = self.record_file_offset.into();
        metadata["evtx_record_length"] = self.record_length.into();
        metadata["evtx_binxml_file_offset"] = self.binxml_file_offset.into();
        metadata["evtx_binxml_length"] = self.binxml_length.into();
        metadata["evtx_record_header_filetime"] = self.header_filetime.into();
        metadata["evtx_record_offset_exact"] = true.into();
        metadata["evtx_record_offset_basis"] =
            "byte offset within original logical EVTX file; not filesystem/media/container offset"
                .into();
    }
}

pub(crate) fn positioned_records(
    parser: &mut EvtxParser<File>,
    source_size: u64,
) -> impl Iterator<Item = Result<PositionedRecord>> + '_ {
    let settings = Arc::new(ParserSettings::new().indent(false));
    // At most one 64-KiB source chunk's decoded results are retained. The
    // source-level Windows worker pool still parses different logs in parallel.
    parser.chunks().flat_map(move |chunk_result| {
        let batch = (|| -> Result<Vec<Result<PositionedRecord>>> {
            let mut chunk_data = chunk_result?;
            let number = chunk_data.number;
            let mut chunk = chunk_data.parse(Arc::clone(&settings))?;
            Ok(chunk
                .iter()
                .map(|record| {
                    let record = record?;
                    let coordinates =
                        PositionedCoordinates::from_checked(RecordCoordinates::checked(
                            number,
                            record.chunk.data,
                            record.binxml_offset,
                            record.binxml_size,
                            source_size,
                        ));
                    Ok(PositionedRecord {
                        record: record.into_json_value()?,
                        coordinates,
                    })
                })
                .collect())
        })();
        match batch {
            Ok(rows) => rows,
            Err(error) => vec![Err(error)],
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn synthetic_event_log() -> (Vec<u8>, Vec<(usize, usize)>) {
        // A completely synthetic one-chunk EVTX with three empty Event
        // elements. Native System/payload normalization is tested separately.
        let mut bytes = vec![0_u8; (FILE_HEADER_BYTES + CHUNK_BYTES) as usize];
        bytes[..8].copy_from_slice(b"ElfFile\0");
        bytes[24..32].copy_from_slice(&4_u64.to_le_bytes());
        bytes[32..36].copy_from_slice(&128_u32.to_le_bytes());
        bytes[36..38].copy_from_slice(&1_u16.to_le_bytes());
        bytes[38..40].copy_from_slice(&3_u16.to_le_bytes());
        bytes[40..42].copy_from_slice(&4096_u16.to_le_bytes());
        bytes[42..44].copy_from_slice(&1_u16.to_le_bytes());
        let crc = evtx::checksum_ieee(&bytes[..120]);
        bytes[124..128].copy_from_slice(&crc.to_le_bytes());
        let chunk = &mut bytes[4096..];
        chunk[..8].copy_from_slice(b"ElfChnk\0");
        for (at, value) in [(8, 1_u64), (16, 3), (24, 1), (32, 3)] {
            chunk[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        chunk[40..44].copy_from_slice(&128_u32.to_le_bytes());
        let mut cursor = 512_usize;
        let mut starts = Vec::new();
        for id in 1_u64..=3 {
            let mut xml = vec![0x0f, 1, 1, 0, 0x01];
            xml.extend_from_slice(&0_u32.to_le_bytes()); // element data size
            let name_offset = cursor + 24 + xml.len() + 4;
            xml.extend_from_slice(&(name_offset as u32).to_le_bytes());
            xml.extend_from_slice(&0_u32.to_le_bytes()); // next name
            xml.extend_from_slice(&0_u16.to_le_bytes()); // name hash
            xml.extend_from_slice(&5_u16.to_le_bytes());
            xml.extend("Event".encode_utf16().flat_map(u16::to_le_bytes));
            xml.extend_from_slice(&[0, 0, 0x03, 0x00]); // NUL, close empty, EOF
            let size = 28 + xml.len();
            chunk[cursor..cursor + 4].copy_from_slice(&[0x2a, 0x2a, 0, 0]);
            chunk[cursor + 4..cursor + 8].copy_from_slice(&(size as u32).to_le_bytes());
            chunk[cursor + 8..cursor + 16].copy_from_slice(&id.to_le_bytes());
            chunk[cursor + 16..cursor + 24]
                .copy_from_slice(&132_000_000_000_000_000_u64.to_le_bytes());
            chunk[cursor + 24..cursor + 24 + xml.len()].copy_from_slice(&xml);
            chunk[cursor + size - 4..cursor + size].copy_from_slice(&(size as u32).to_le_bytes());
            starts.push((cursor, size));
            cursor += size;
        }
        chunk[44..48].copy_from_slice(&(starts[2].0 as u32).to_le_bytes());
        chunk[48..52].copy_from_slice(&(cursor as u32).to_le_bytes());
        let crc = evtx::checksum_ieee(&chunk[512..cursor]);
        chunk[52..56].copy_from_slice(&crc.to_le_bytes());
        let crc = evtx::checksum_ieee(&[&chunk[..120], &chunk[128..512]].concat());
        chunk[124..128].copy_from_slice(&crc.to_le_bytes());
        (bytes, starts)
    }

    #[test]
    fn positioned_parser_emits_one_result_per_binary_record_and_correct_file_ranges() -> Result<()>
    {
        let (bytes, starts) = synthetic_event_log();
        let directory = std::env::temp_dir().join(format!(
            "kdft-evtx-integrity-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&directory)?;
        let source = directory.join("synthetic.evtx");
        std::fs::write(&source, &bytes)?;
        let mut parser = EvtxParser::from_path(&source)?;
        let records =
            positioned_records(&mut parser, bytes.len() as u64).collect::<Result<Vec<_>>>()?;
        assert_eq!(records.len(), 3);
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.record.event_record_id, index as u64 + 1);
            let coordinates = match &record.coordinates {
                PositionedCoordinates::Verified(coordinates) => coordinates,
                PositionedCoordinates::Unproven(diagnostic) => {
                    return Err(anyhow!("unexpected unproven test coordinate: {diagnostic}"));
                }
            };
            assert_eq!(
                coordinates.record_file_offset,
                4096 + starts[index].0 as u64
            );
            assert_eq!(coordinates.record_length, starts[index].1 as u64);
            let start = coordinates.record_file_offset as usize;
            assert_eq!(&bytes[start..start + 4], &[0x2a, 0x2a, 0, 0]);
            assert_eq!(
                u64::from_le_bytes(bytes[start + 8..start + 16].try_into()?),
                record.record.event_record_id
            );
        }
        assert_eq!(std::fs::read(&source)?, bytes); // read-only source unchanged
        Ok(())
    }

    fn chunk() -> Vec<u8> {
        let mut bytes = vec![0; CHUNK_BYTES as usize];
        bytes[512..516].copy_from_slice(&[0x2a, 0x2a, 0, 0]);
        bytes[516..520].copy_from_slice(&40_u32.to_le_bytes());
        bytes[528..536].copy_from_slice(&132_000_000_000_000_000_u64.to_le_bytes());
        bytes
    }

    #[test]
    fn decoded_records_survive_an_unproven_original_source_range() -> Result<()> {
        let (bytes, starts) = synthetic_event_log();
        let directory = std::env::temp_dir().join(format!(
            "kdft-evtx-coordinate-fallback-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        ));
        std::fs::create_dir(&directory)?;
        let source = directory.join("synthetic.evtx");
        std::fs::write(&source, &bytes)?;
        let mut baseline = EvtxParser::from_path(&source)?;
        let expected = baseline
            .records_json_value()
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_eq!(expected.len(), 3);

        // Model a source boundary that reaches the final record's BinXML but
        // not its trailing size word. Decoding can still succeed, while an
        // exact original-file byte range cannot be proved from that boundary.
        let declared_source_size =
            FILE_HEADER_BYTES + (starts[2].0 + starts[2].1) as u64 - RECORD_TRAILER_BYTES;
        let mut parser = EvtxParser::from_path(&source)?;
        let records =
            positioned_records(&mut parser, declared_source_size).collect::<Result<Vec<_>>>()?;
        assert_eq!(records.len(), 3);
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record.record, expected[index]);
            let mut metadata = serde_json::json!({
                "evtx_parser_status":"parsed",
                "supported_scope_complete":true,
                "evtx_record_file_offset":0,
                "evtx_record_length":28
            });
            record.coordinates.attach(&mut metadata);
            if index < 2 {
                assert_eq!(metadata["evtx_record_offset_exact"], true);
                assert_eq!(metadata["evtx_parser_status"], "parsed");
            } else {
                assert_eq!(metadata["evtx_record_offset_exact"], false);
                assert_eq!(metadata["evtx_parser_status"], "partial");
                assert_eq!(metadata["supported_scope_complete"], false);
                assert!(metadata.get("evtx_record_file_offset").is_none());
                assert!(metadata.get("evtx_record_length").is_none());
                assert!(metadata.get("evtx_record_offset_basis").is_none());
                assert!(metadata["evtx_record_offset_diagnostic"]
                    .as_str()
                    .is_some_and(|diagnostic| diagnostic.contains("beyond the source file")));
            }
        }
        assert_eq!(std::fs::read(&source)?, bytes);
        Ok(())
    }

    #[test]
    fn missing_trailer_coordinates_attach_partial_diagnostic_without_fabricated_offsets() {
        let mut bytes = chunk();
        bytes.truncate(548); // BinXML [536,548) exists; size trailer [548,552) does not.
        let coordinates = PositionedCoordinates::from_checked(RecordCoordinates::checked(
            Some(0),
            &bytes,
            536,
            12,
            4096 + 548,
        ));
        let mut metadata = serde_json::json!({
            "evtx_parser_status":"parsed", "supported_scope_complete":true,
            "evtx_record_file_offset":4608, "evtx_record_offset_exact":true
        });
        coordinates.attach(&mut metadata);
        assert_eq!(metadata["evtx_record_offset_exact"], false);
        assert_eq!(metadata["evtx_parser_status"], "partial");
        assert_eq!(metadata["supported_scope_complete"], false);
        assert!(metadata.get("evtx_record_file_offset").is_none());
        assert!(metadata["evtx_record_offset_diagnostic"]
            .as_str()
            .is_some_and(|diagnostic| diagnostic.contains("source chunk")));
    }

    #[test]
    fn physical_chunk_number_not_stream_ordinal_controls_record_coordinates() -> Result<()> {
        let bytes = chunk();
        // A wrapped log may yield physical chunk 7 first, then chunk 0.
        for number in [7, 0, 3] {
            let coordinates =
                RecordCoordinates::checked(Some(number), &bytes, 536, 12, 4096 + 8 * CHUNK_BYTES)?;
            let mut metadata = serde_json::json!({});
            coordinates.attach(&mut metadata);
            assert_eq!(
                metadata["evtx_record_file_offset"],
                4096 + number * CHUNK_BYTES + 512
            );
            assert_eq!(metadata["evtx_record_length"], 40);
            assert_eq!(
                metadata["evtx_binxml_file_offset"],
                4096 + number * CHUNK_BYTES + 536
            );
            assert_eq!(
                metadata["evtx_record_header_filetime"],
                132_000_000_000_000_000_u64
            );
        }
        Ok(())
    }

    #[test]
    fn record_coordinates_refuse_unproven_or_out_of_bounds_locations() {
        let bytes = chunk();
        assert!(RecordCoordinates::checked(None, &bytes, 536, 12, u64::MAX).is_err());
        assert!(RecordCoordinates::checked(Some(0), &bytes, 20, 12, u64::MAX).is_err());
        assert!(RecordCoordinates::checked(Some(0), &bytes, 536, 99, u64::MAX).is_err());
        assert!(RecordCoordinates::checked(Some(0), &bytes, 536, 12, 4096 + 551).is_err());
        assert!(RecordCoordinates::checked(Some(u64::MAX), &bytes, 536, 12, u64::MAX).is_err());
    }
}
