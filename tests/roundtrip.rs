//! Archives written by `MpqArchiveBuilder` read back byte for byte.

use storm_rs::archive::MpqArchiveBuilder;
use storm_rs::{MPQ_FILE_COMPRESS, MPQ_FILE_ENCRYPTED, MPQ_FILE_EXISTS, MpqArchive};

#[test]
fn builder_roundtrip() {
    let dir = std::env::temp_dir().join(format!("storm-rt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("t.mpq");

    let tiny = b"library L {}\n".to_vec();
    let small = b"function main takes nothing returns nothing\nendfunction\n".to_vec();
    // Several sectors, some compressible, some not.
    let mut big: Vec<u8> = (0..20_000u32).map(|i| (i % 7) as u8 + b'a').collect();
    big.extend((0..9_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
    let secret = big.clone();

    MpqArchiveBuilder::new(&path)
        .add_file("tiny.zn", tiny.clone())
        .add_file("war3map.j", small.clone())
        .add_file("Scripts\\big.j", big.clone())
        .add_file_with_flags("secret.j", secret.clone(), MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS | MPQ_FILE_ENCRYPTED)
        .add_file("empty.j", Vec::new())
        .build()
        .unwrap();

    let a = MpqArchive::open(&path).unwrap();
    assert_eq!(a.read_file("tiny.zn").unwrap(), tiny);
    assert_eq!(a.read_file("war3map.j").unwrap(), small);
    assert_eq!(a.read_file("scripts/BIG.j").unwrap(), big);
    assert_eq!(a.read_file("secret.j").unwrap(), secret);
    assert_eq!(a.read_file("empty.j").unwrap(), Vec::<u8>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block read with the key its name gives (as the game's reader has it
/// in its file's handle) is the file read by its name.
#[test]
fn a_block_read_with_its_key() {
    let dir = std::env::temp_dir().join(format!("storm-key-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("k.mpq");
    let data: Vec<u8> = (0..30_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    MpqArchiveBuilder::new(&path)
        .add_file_with_flags("war3map.j", data.clone(), MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS | MPQ_FILE_ENCRYPTED)
        .build()
        .unwrap();
    let a = MpqArchive::open(&path).unwrap();
    let b = a.block_of("war3map.j").unwrap();
    let block = &a.block_table[b as usize];
    let key = storm_rs::calculate_file_key("war3map.j", block.file_pos as u64, block.file_size, block.flags);
    assert_eq!(a.read_block_keyed(b, key).unwrap(), data);
    assert!(a.read_block_keyed(b, key ^ 1).is_err() || a.read_block_keyed(b, key ^ 1).unwrap() != data);
    std::fs::remove_dir_all(&dir).ok();
}

/// A file in one unit (compressed whole, encrypted or not) reads back.
#[test]
fn a_file_in_one_unit() {
    let dir = std::env::temp_dir().join(format!("storm-su-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("s.mpq");
    let big: Vec<u8> = (0..5000u32).map(|i| (i % 13) as u8).collect();
    let unit = MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS | storm_rs::MPQ_FILE_SINGLE_UNIT;
    MpqArchiveBuilder::new(&path)
        .add_file_with_flags("one.blp", big.clone(), unit)
        .add_file_with_flags("two.blp", big.clone(), unit | MPQ_FILE_ENCRYPTED)
        .build()
        .unwrap();
    let a = MpqArchive::open(&path).unwrap();
    for name in ["one.blp", "two.blp"] {
        let b = a.block_of(name).unwrap();
        assert!(a.block_table[b as usize].compressed_size < 5000, "{name}: compressed whole");
        assert_eq!(a.read_file(name).unwrap(), big, "{name}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// An archive inside another's file (at no 512-byte boundary, after an
/// archive of its own) opened where it is.
#[test]
fn an_archive_where_it_is() {
    let dir = std::env::temp_dir().join(format!("storm-at-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (outer, inner, both) = (dir.join("outer.mpq"), dir.join("inner.mpq"), dir.join("both.mpq"));
    let data: Vec<u8> = (0..30_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    MpqArchiveBuilder::new(&outer).add_file("outer.txt", b"outer".to_vec()).build().unwrap();
    MpqArchiveBuilder::new(&inner)
        .add_file_with_flags("war3map.j", data.clone(), MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS | MPQ_FILE_ENCRYPTED)
        .build()
        .unwrap();
    let mut file = std::fs::read(&outer).unwrap();
    file.extend_from_slice(&[0; 0x33]);
    let at = file.len() as u64;
    file.extend(std::fs::read(&inner).unwrap());
    std::fs::write(&both, &file).unwrap();
    assert_eq!(MpqArchive::open(&both).unwrap().read_file("outer.txt").unwrap(), b"outer");
    let a = MpqArchive::open_at(&both, at).unwrap();
    assert_eq!(a.mpq_offset, at);
    assert_eq!(a.read_file("war3map.j").unwrap(), data);
    assert!(MpqArchive::open_at(&both, at + 1).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

/// An archive stored whole as another's file (War3x.mpq's C.mpq) opened
/// where it lies; one stored compressed isn't.
#[test]
fn an_archive_inside_another() {
    let dir = std::env::temp_dir().join(format!("storm-inner-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (inner, outer) = (dir.join("C.mpq"), dir.join("War3x.mpq"));
    MpqArchiveBuilder::new(&inner).add_file("ReplaceableTextures\\Cliff\\Cliff0.blp", b"felwood".to_vec()).build().unwrap();
    let bytes = std::fs::read(&inner).unwrap();
    MpqArchiveBuilder::new(&outer)
        .add_file("base.txt", b"base".to_vec())
        .add_file_with_flags("C.mpq", bytes.clone(), MPQ_FILE_EXISTS)
        .add_file_with_flags("Z.mpq", bytes, MPQ_FILE_EXISTS | MPQ_FILE_COMPRESS)
        .build()
        .unwrap();
    let a = MpqArchive::open(&outer).unwrap();
    let c = a.open_inner("C.mpq").unwrap();
    assert_eq!(c.read_file("ReplaceableTextures\\Cliff\\Cliff0.blp").unwrap(), b"felwood");
    assert!(a.open_inner("Z.mpq").is_err());
    assert!(a.open_inner("Q.mpq").is_err());
    std::fs::remove_dir_all(&dir).ok();
}
