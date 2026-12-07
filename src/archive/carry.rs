//! Files carried from one archive into a new one as they're stored, with
//! no name: a protected map's files no name is known for.
//!
//! A file's place in the hash table comes from its name, which isn't
//! known: only where its entry was. Its name's probe started at that place
//! or at a taken place right before it (a probe passes taken places): in
//! the new table, in each copy of the old one it holds (a table bigger by
//! `k`: sizes are powers of two, the name's start one of `c + j * old
//! size`), the entry is put at its place and the places before it kept
//! taken (deleted entries, which a probe passes too). The places a run of
//! the old table's takes are the same for every entry in it.
//!
//! The data is moved as it is, but a file encrypted with a key of its
//! place (`MPQ_FILE_KEY_V2`), encrypted with the key of its new place
//! (the key from its data as compaction finds it: `compact`). Its
//! `(attributes)` values go with it.

use std::collections::{BTreeMap, HashSet};

use crate::archive::MpqArchive;
use crate::constants::*;
use crate::crypto::hash_string;
use crate::error::MpqResult;
use crate::types::MpqHash;

/// A file carried as it's stored (see the module).
#[derive(Debug, Clone)]
pub struct RawFile {
    /// Its hash entries (the same file under several locales, or names),
    /// each with the places its name's start may be at, in a table of
    /// `table` places.
    pub entries: Vec<(MpqHash, Vec<u32>)>,
    pub table: u32,
    /// As stored.
    pub data: Vec<u8>,
    pub file_size: u32,
    pub flags: u32,
    /// Encrypted with a key of its place: that key and the place.
    pub keyed: Option<(u32, u32)>,
    pub crc32: u32,
    pub file_time: u64,
    pub md5: [u8; 16],
}

/// The files of `archive` that neither `names` nor the names it knows
/// find (its `(listfile)`, `(attributes)` and `(signature)` never), to carry (`MpqArchiveBuilder::add_raw`).
pub fn unnamed_files(archive: &MpqArchive, names: &[String]) -> MpqResult<Vec<RawFile>> {
    let known: HashSet<(u32, u32)> = names
        .iter()
        .chain(archive.known_filenames.iter())
        .map(String::as_str)
        // The archive's own: the new archive makes them anew.
        .chain(["(listfile)", "(attributes)", "(signature)"])
        .map(|n| (hash_string(n, MPQ_HASH_NAME_A), hash_string(n, MPQ_HASH_NAME_B)))
        .collect();
    let table = &archive.hash_table;
    let n = table.len();
    let mut by_block: BTreeMap<u32, Vec<(MpqHash, Vec<u32>)>> = BTreeMap::new();
    for (p, h) in table.iter().enumerate() {
        if h.block_index >= HASH_ENTRY_DELETED || (h.block_index as usize) >= archive.block_table.len() {
            continue;
        }
        if known.contains(&(h.hash_check_a, h.hash_check_b)) {
            continue;
        }
        // The taken places right before it (a deleted one is passed too).
        let mut run = 0;
        while run + 1 < n && table[(p + n - run - 1) % n].block_index != HASH_ENTRY_FREE {
            run += 1;
        }
        let starts = (0..=run).map(|r| ((p + n - r) % n) as u32).collect();
        by_block.entry(h.block_index).or_default().push((*h, starts));
    }
    let mut out = Vec::new();
    for (index, entries) in by_block {
        let block = &archive.block_table[index as usize];
        if block.flags & MPQ_FILE_EXISTS == 0 {
            continue;
        }
        let data = archive.read_raw_block(block)?;
        let keyed = if block.flags & MPQ_FILE_ENCRYPTED != 0 && block.flags & MPQ_FILE_KEY_V2 != 0 {
            Some((crate::archive::compact::file_key(archive, index as usize, block, &data)?, block.file_pos))
        } else {
            None
        };
        let attr = archive.attributes.get(index as usize).cloned().flatten().unwrap_or_default();
        out.push(RawFile {
            entries,
            table: n as u32,
            data,
            file_size: block.file_size,
            flags: block.flags,
            keyed,
            crc32: attr.crc32,
            file_time: attr.file_time,
            md5: attr.md5,
        });
    }
    Ok(out)
}

#[cfg(test)]
#[path = "carry.test.rs"]
mod tests;
