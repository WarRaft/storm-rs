//! Archive table parsing and management.
//! Ported from SBaseFileTable.cpp

use std::io::{Read, Seek, SeekFrom};

use crate::constants::*;
use crate::crypto::{decrypt_block, hash_string};
use crate::error::MpqResult;
use crate::types::*;

/// Read and parse the hash table from an MPQ archive.
pub fn read_hash_table<R: Read + Seek>(
    reader: &mut R,
    header: &MpqHeader,
    mpq_offset: u64,
) -> MpqResult<Vec<MpqHash>> {
    let table_size = header.hash_table_size as usize;
    if table_size == 0 {
        return Ok(Vec::new());
    }

    // Calculate table position
    let table_pos = mpq_offset + header.hash_table_pos64();

    // Read raw table data
    let byte_size = table_size * MpqHash::SIZE;
    let mut data = vec![0u8; byte_size];

    reader.seek(SeekFrom::Start(table_pos))?;
    reader.read_exact(&mut data)?;

    // Decrypt the hash table
    decrypt_block(&mut data, MPQ_KEY_HASH_TABLE);

    // Parse entries
    let mut entries = Vec::with_capacity(table_size);
    for i in 0..table_size {
        let offset = i * MpqHash::SIZE;
        let entry = MpqHash {
            hash_check_a: u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]),
            hash_check_b: u32::from_le_bytes([
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ]),
            locale: u16::from_le_bytes([data[offset + 8], data[offset + 9]]),
            platform: data[offset + 10],
            flags: data[offset + 11],
            block_index: u32::from_le_bytes([
                data[offset + 12],
                data[offset + 13],
                data[offset + 14],
                data[offset + 15],
            ]),
        };
        entries.push(entry);
    }

    Ok(entries)
}

/// Read and parse the block table from an MPQ archive.
pub fn read_block_table<R: Read + Seek>(
    reader: &mut R,
    header: &MpqHeader,
    mpq_offset: u64,
) -> MpqResult<Vec<MpqBlock>> {
    let table_size = header.block_table_size as usize;
    if table_size == 0 {
        return Ok(Vec::new());
    }

    // Calculate table position
    let table_pos = mpq_offset + header.block_table_pos64();

    // Read raw table data
    let byte_size = table_size * MpqBlock::SIZE;
    let mut data = vec![0u8; byte_size];

    reader.seek(SeekFrom::Start(table_pos))?;
    reader.read_exact(&mut data)?;

    // Decrypt the block table
    decrypt_block(&mut data, MPQ_KEY_BLOCK_TABLE);

    // Parse entries
    let mut entries = Vec::with_capacity(table_size);
    for i in 0..table_size {
        let offset = i * MpqBlock::SIZE;
        let entry = MpqBlock {
            file_pos: u32::from_le_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]),
            compressed_size: u32::from_le_bytes([
                data[offset + 4],
                data[offset + 5],
                data[offset + 6],
                data[offset + 7],
            ]),
            file_size: u32::from_le_bytes([
                data[offset + 8],
                data[offset + 9],
                data[offset + 10],
                data[offset + 11],
            ]),
            flags: u32::from_le_bytes([
                data[offset + 12],
                data[offset + 13],
                data[offset + 14],
                data[offset + 15],
            ]),
        };
        entries.push(entry);
    }

    Ok(entries)
}

/// Read the hi-block table (for large archives with 64-bit file offsets).
pub fn read_hi_block_table<R: Read + Seek>(
    reader: &mut R,
    header: &MpqHeader,
    mpq_offset: u64,
) -> MpqResult<Vec<u16>> {
    // Only present in v2+ archives
    if header.format_version < MPQ_FORMAT_VERSION_2 {
        return Ok(Vec::new());
    }

    if header.hi_block_table_pos64 == 0 {
        return Ok(Vec::new());
    }

    let table_size = header.block_table_size as usize;
    let table_pos = mpq_offset + header.hi_block_table_pos64;

    let mut data = vec![0u8; table_size * 2];
    reader.seek(SeekFrom::Start(table_pos))?;
    reader.read_exact(&mut data)?;

    let mut entries = Vec::with_capacity(table_size);
    for i in 0..table_size {
        let offset = i * 2;
        entries.push(u16::from_le_bytes([data[offset], data[offset + 1]]));
    }

    Ok(entries)
}

/// The hash entry of file `filename`, as the game's Storm finds it: the
/// probe chain from its slot walked to the first free entry (deleted ones
/// skipped, and those whose block index is past the `block_count` blocks);
/// of the entries with its name, one of `locale` (not 0) at once, else the
/// *last* neutral one (locale and platform 0: a file added again over
/// itself, as protected maps leave them), else the first.
pub fn get_hash_entry<'a>(
    hash_table: &'a [MpqHash],
    block_count: usize,
    filename: &str,
    locale: u16,
) -> Option<&'a MpqHash> {
    let size = hash_table.len();
    if size == 0 || !size.is_power_of_two() {
        return None;
    }
    let hash_a = hash_string(filename, MPQ_HASH_NAME_A);
    let hash_b = hash_string(filename, MPQ_HASH_NAME_B);
    let start = hash_string(filename, MPQ_HASH_TABLE_INDEX) as usize & (size - 1);
    let mut neutral = None;
    let mut first = None;
    for i in 0..size {
        let entry = &hash_table[(start + i) & (size - 1)];
        if entry.is_free() {
            break;
        }
        if entry.is_deleted() || entry.hash_check_a != hash_a || entry.hash_check_b != hash_b {
            continue;
        }
        if entry.masked_block_index() as usize >= block_count {
            continue;
        }
        if locale != 0 && entry.locale == locale {
            return Some(entry);
        }
        if entry.locale == 0 && entry.platform == 0 {
            neutral = Some(entry);
        } else if first.is_none() {
            first = Some(entry);
        }
    }
    neutral.or(first)
}

/// Find a file entry by name.
pub fn find_file_entry<'a>(
    hash_table: &[MpqHash],
    block_table: &'a [MpqBlock],
    filename: &str,
    locale: u16,
) -> Option<(u32, &'a MpqBlock)> {
    let hash_entry = get_hash_entry(hash_table, block_table.len(), filename, locale)?;
    let block_index = hash_entry.masked_block_index();

    if (block_index as usize) < block_table.len() {
        let block = &block_table[block_index as usize];
        if block.exists() {
            return Some((block_index, block));
        }
    }

    None
}

#[cfg(test)]
#[path = "tables.test.rs"]
mod tests;
