use super::*;
use crate::archive::{MpqArchiveBuilder, MpqCreateOptions};

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("storm-carry-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&dir);
    dir
}

#[test]
fn files_without_names_carried_into_a_bigger_table() {
    // A "protected" archive: no listfile, a small table, some encrypted
    // (one with a key of its place).
    let old = temp("old.mpq");
    let names: Vec<String> = (0..40).map(|i| format!("dir\\file{i}.txt")).collect();
    let mut b = MpqArchiveBuilder::new(&old).options(MpqCreateOptions::v1().max_files(64).create_listfile(false).create_attributes(true));
    for (i, n) in names.iter().enumerate() {
        let flags = MPQ_FILE_EXISTS
            | MPQ_FILE_COMPRESS
            | match i % 3 {
                1 => MPQ_FILE_ENCRYPTED,
                2 => MPQ_FILE_ENCRYPTED | MPQ_FILE_KEY_V2,
                _ => 0,
            };
        b = b.add_file_with_flags(n.clone(), format!("content of {n} ").repeat(500).into_bytes(), flags);
    }
    b.prefix(b"HM3W".iter().copied().chain(std::iter::repeat_n(0, 508)).collect()).build().unwrap();
    let archive = MpqArchive::open(&old).unwrap();
    assert_eq!(archive.mpq_offset, 512);

    // Ten of its names known: those come as named files, the rest as stored.
    let known = &names[..10];
    let raws = unnamed_files(&archive, known).unwrap();
    assert_eq!(raws.len(), 30);
    let new = temp("new.mpq");
    let mut b = MpqArchiveBuilder::new(&new).options(MpqCreateOptions::v1().create_attributes(true));
    for n in known {
        b = b.add_file(n.clone(), archive.read_file(n).unwrap());
    }
    // Many more files: the table has to grow past the old one's 64.
    for i in 0..150 {
        b = b.add_file(format!("more\\{i}.txt"), vec![i as u8; 100]);
    }
    for r in raws {
        b = b.add_raw(r);
    }
    b.prefix(vec![7; 512]).build().unwrap();

    let got = MpqArchive::open(&new).unwrap();
    assert_eq!(got.mpq_offset, 512);
    assert!(got.hash_table.len() >= 256);
    for n in &names {
        assert_eq!(got.read_file(n).unwrap(), format!("content of {n} ").repeat(500).into_bytes(), "{n}");
    }
    assert_eq!(got.read_file("more\\149.txt").unwrap(), vec![149u8; 100]);
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
}
