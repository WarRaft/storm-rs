use super::*;

fn entry(name: &str, locale: u16, platform: u8, block: u32) -> MpqHash {
    MpqHash {
        hash_check_a: hash_string(name, MPQ_HASH_NAME_A),
        hash_check_b: hash_string(name, MPQ_HASH_NAME_B),
        locale,
        platform,
        flags: 0,
        block_index: block,
    }
}

/// A table of 8 with `entries` laid from `name`'s slot on, the rest free.
fn table(name: &str, entries: &[MpqHash]) -> Vec<MpqHash> {
    let free = MpqHash { hash_check_a: u32::MAX, hash_check_b: u32::MAX, locale: 0xFFFF, platform: 0xFF, flags: 0xFF, block_index: crate::constants::HASH_ENTRY_FREE };
    let mut t = vec![free; 8];
    let start = hash_string(name, MPQ_HASH_TABLE_INDEX) as usize & 7;
    for (i, e) in entries.iter().enumerate() {
        t[(start + i) & 7] = *e;
    }
    t
}

#[test]
fn the_last_neutral_entry_is_the_file() {
    let n = "war3map.j";
    let t = table(n, &[entry(n, 0, 0, 1), entry("other", 0, 0, 2), entry(n, 0, 0, 3)]);
    assert_eq!(get_hash_entry(&t, 4, n, 0).unwrap().block_index, 3);
}

#[test]
fn a_locale_asked_for_first_then_neutral_then_any() {
    let n = "war3map.j";
    let t = table(n, &[entry(n, 0x409, 0, 1), entry(n, 0, 0, 2), entry(n, 0x407, 0, 3)]);
    assert_eq!(get_hash_entry(&t, 4, n, 0x407).unwrap().block_index, 3);
    assert_eq!(get_hash_entry(&t, 4, n, 0).unwrap().block_index, 2);
    let only_locales = table(n, &[entry(n, 0x409, 0, 1), entry(n, 0x407, 0, 3)]);
    assert_eq!(get_hash_entry(&only_locales, 4, n, 0).unwrap().block_index, 1);
}

#[test]
fn the_chain_ends_at_a_free_entry_and_skips_bad_blocks() {
    let n = "war3map.j";
    let mut deleted = entry("x", 0, 0, 0);
    deleted.block_index = crate::constants::HASH_ENTRY_DELETED;
    // A block past the table: not the file; a deleted entry: walked over.
    let t = table(n, &[entry(n, 0, 0, 9), deleted, entry(n, 0, 0, 1)]);
    assert_eq!(get_hash_entry(&t, 4, n, 0).unwrap().block_index, 1);
    // Past a free entry: unreachable, as for the game.
    let mut t = table(n, &[entry("x", 0, 0, 0)]);
    let start = hash_string(n, MPQ_HASH_TABLE_INDEX) as usize & 7;
    t[(start + 2) & 7] = entry(n, 0, 0, 1);
    assert!(get_hash_entry(&t, 4, n, 0).is_none());
}
