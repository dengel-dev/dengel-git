//! Parser for pack-*.idx version 2 files.
//!
//! Format source: git-reference/Documentation/gitformat-pack.adoc,
//! section "Version 2 pack-*.idx files".

use crate::object_format::ObjectFormat;
use std::fs;
use std::io;
use std::path::Path;

const IDX_V2_MAGIC: [u8; 4] = [0xff, b't', b'O', b'c'];

#[derive(Debug, Clone)]
pub struct IdxEntry {
    pub oid: String,
    pub offset: u64,
    pub crc32: u32,
}

#[derive(Debug)]
pub struct Idx {
    pub entries: Vec<IdxEntry>,
    /// The checksum of the associated pack, as recorded in this index.
    pub pack_checksum: Vec<u8>,
}

fn invalid(detail: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, detail)
}

fn read_u32_be(bytes: &[u8], at: usize) -> io::Result<u32> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| invalid("index offset overflow"))?;
    let value = bytes
        .get(at..end)
        .ok_or_else(|| invalid("truncated index"))?;
    Ok(u32::from_be_bytes(
        value.try_into().map_err(|_| invalid("truncated index"))?,
    ))
}

fn read_u64_be(bytes: &[u8], at: usize) -> io::Result<u64> {
    let end = at
        .checked_add(8)
        .ok_or_else(|| invalid("index offset overflow"))?;
    let value = bytes
        .get(at..end)
        .ok_or_else(|| invalid("truncated large offset"))?;
    Ok(u64::from_be_bytes(
        value
            .try_into()
            .map_err(|_| invalid("truncated large offset"))?,
    ))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a SHA-1 version-2 index.
pub fn parse(path: &Path) -> io::Result<Idx> {
    parse_with_format(path, ObjectFormat::Sha1)
}

/// Parse and validate a version-2 index using the repository's hash format.
/// The index checksum is checked here. The recorded pack checksum can be
/// compared against the pack trailer by callers that open the associated pack.
pub fn parse_with_format(path: &Path, format: ObjectFormat) -> io::Result<Idx> {
    parse_bytes_with_format(&fs::read(path)?, format)
}

fn parse_bytes_with_format(data: &[u8], format: ObjectFormat) -> io::Result<Idx> {
    let oid_len = format.byte_len();
    let fanout_end = 8 + 256 * 4;
    let minimum = fanout_end + 2 * oid_len;
    if data.len() < minimum || data.get(..4) != Some(&IDX_V2_MAGIC) {
        return Err(invalid("invalid or truncated v2 index header"));
    }
    if read_u32_be(data, 4)? != 2 {
        return Err(invalid("unsupported index version"));
    }
    let checksum_start = data.len() - oid_len;
    let pack_checksum_start = checksum_start - oid_len;
    if format.digest(&data[..checksum_start]) != data[checksum_start..] {
        return Err(invalid("index checksum mismatch"));
    }

    let mut previous = 0u32;
    let mut fanout = [0u32; 256];
    for (i, count) in fanout.iter_mut().enumerate() {
        *count = read_u32_be(data, 8 + i * 4)?;
        if *count < previous {
            return Err(invalid("index fanout is not monotonic"));
        }
        previous = *count;
    }
    let count = usize::try_from(previous).map_err(|_| invalid("index count overflow"))?;
    let table_size = count
        .checked_mul(oid_len + 8)
        .ok_or_else(|| invalid("index size overflow"))?;
    let tables_end = fanout_end
        .checked_add(table_size)
        .ok_or_else(|| invalid("index size overflow"))?;
    if tables_end > pack_checksum_start || !(pack_checksum_start - tables_end).is_multiple_of(8) {
        return Err(invalid("invalid index table lengths"));
    }
    let large_count = (pack_checksum_start - tables_end) / 8;
    let crc_start = fanout_end + count * oid_len;
    let offset_start = crc_start + count * 4;
    let mut entries = Vec::with_capacity(count);
    let mut actual_fanout = [0u32; 256];
    let mut previous_oid: Option<&[u8]> = None;
    for i in 0..count {
        let start = fanout_end + i * oid_len;
        let oid = &data[start..start + oid_len];
        if previous_oid.is_some_and(|prev| prev >= oid) {
            return Err(invalid("index object ids are not strictly sorted"));
        }
        previous_oid = Some(oid);
        actual_fanout[usize::from(oid[0])] += 1;
        let crc32 = read_u32_be(data, crc_start + i * 4)?;
        let raw_offset = read_u32_be(data, offset_start + i * 4)?;
        let offset = if raw_offset & 0x8000_0000 != 0 {
            let index = (raw_offset & 0x7fff_ffff) as usize;
            if index >= large_count {
                return Err(invalid("large offset index out of bounds"));
            }
            read_u64_be(data, tables_end + index * 8)?
        } else {
            u64::from(raw_offset)
        };
        if offset < 12 {
            return Err(invalid("object offset precedes pack entries"));
        }
        entries.push(IdxEntry {
            oid: hex(oid),
            offset,
            crc32,
        });
    }
    let mut cumulative = 0u32;
    for (actual, expected) in actual_fanout.iter().zip(fanout) {
        cumulative = cumulative
            .checked_add(*actual)
            .ok_or_else(|| invalid("fanout overflow"))?;
        if cumulative != expected {
            return Err(invalid("index fanout disagrees with object ids"));
        }
    }
    Ok(Idx {
        entries,
        pack_checksum: data[pack_checksum_start..checksum_start].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::writer::{write_pack_with_format, WriteObject};

    fn index(format: ObjectFormat) -> Vec<u8> {
        write_pack_with_format(
            &[WriteObject {
                kind: 3,
                content: b"index test".to_vec(),
            }],
            format,
        )
        .idx_bytes
    }

    fn resign(data: &mut [u8], format: ObjectFormat) {
        let start = data.len() - format.byte_len();
        let digest = format.digest(&data[..start]);
        data[start..].copy_from_slice(&digest);
    }

    #[test]
    fn rejects_truncated_mixed_and_corrupt_indices() {
        for format in [ObjectFormat::Sha1, ObjectFormat::Sha256] {
            let bytes = index(format);
            assert!(parse_bytes_with_format(&bytes, format).is_ok());
            for len in 0..bytes.len() {
                assert!(parse_bytes_with_format(&bytes[..len], format).is_err());
            }
            let other = if format == ObjectFormat::Sha1 {
                ObjectFormat::Sha256
            } else {
                ObjectFormat::Sha1
            };
            assert!(parse_bytes_with_format(&bytes, other).is_err());
            let mut corrupted = bytes.clone();
            corrupted[8] ^= 1;
            assert!(parse_bytes_with_format(&corrupted, format).is_err());
            resign(&mut corrupted, format);
            assert!(parse_bytes_with_format(&corrupted, format).is_err());

            let mut bad_offset = bytes.clone();
            let offset_start = 8 + 256 * 4 + format.byte_len() + 4;
            bad_offset[offset_start..offset_start + 4]
                .copy_from_slice(&0x8000_0000u32.to_be_bytes());
            resign(&mut bad_offset, format);
            assert!(parse_bytes_with_format(&bad_offset, format).is_err());
        }
    }
}
