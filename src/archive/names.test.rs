use super::*;
use crate::archive::MpqArchiveBuilder;

#[test]
fn variants_as_the_doctor_makes_them() {
    let v = variants("war3mapImported\\Fire.mdl");
    for n in ["war3mapImported\\Fire.mdx", "war3mapImported\\DISFire.mdl", "war3mapImported\\Fire_PORTRAIT.mdl", "war3mapImported\\Fire_PORTRAIT.mdx"] {
        assert!(v.contains(&n.to_string()), "{n} in {v:?}");
    }
    assert!(variants("DISBTNx.blp").contains(&"BTNx.blp".to_string()));
    assert!(variants("").is_empty());
}

#[test]
fn split_ext_as_python() {
    assert_eq!(split_ext("a\\b.c.mdx"), ("a\\b.c", ".mdx"));
    assert_eq!(split_ext("a.b\\c"), ("a.b\\c", ""));
    assert_eq!(split_ext(".hidden"), (".hidden", ""));
}

#[test]
fn what_a_file_mentions() {
    let text = b"call AddSpecialEffect(\"Abilities\\\\Spells\\\\Fire.mdl\", x, y)\nset s = \"war3mapImported\\\\icon.blp\"\nModel=units\\a b\\c.mdx\n";
    let m = mentioned(text);
    for n in ["Abilities\\Spells\\Fire.mdl", "war3mapImported\\icon.blp", "units\\a b\\c.mdx"] {
        assert!(m.contains(n), "{n} in {m:?}");
    }
    // A model's textures.
    let mut mdx = b"MDLXTEXS".to_vec();
    mdx.extend(268u32.to_le_bytes());
    mdx.extend(0u32.to_le_bytes());
    let mut path = b"Textures\\Skin.blp".to_vec();
    path.resize(260, 0);
    mdx.extend(path);
    mdx.extend(0u32.to_le_bytes());
    assert!(mentioned(&mdx).contains("Textures\\Skin.blp"));
    // An SLK's Dir and File.
    let slk = b"ID;PWXL\nC;X1;Y1;K\"dir\"\nC;X2;K\"file\"\nC;X1;Y2;K\"Doodads\\Rock\"\nC;X2;K\"Rock0\"\nE\n";
    assert!(mentioned(slk).contains("Doodads\\Rock\\Rock0.mdx"));
    // Lua's require.
    assert!(mentioned(b"local m = require(\"lib.util\")").contains("lib\\util.lua"));
}

#[test]
fn content_by_kind() {
    assert!(content_matches("a.blp", b"BLP1...."));
    assert!(!content_matches("a.blp", b"MDLX...."));
    assert!(content_matches("a.j", b"function F takes nothing returns nothing"));
    assert!(!content_matches("a.j", b"\x01\x02binary"));
    assert!(!content_matches("a.txt", b"MDLX"));
}

#[test]
fn a_map_without_a_listfile_gets_its_names_back() {
    let dir = std::env::temp_dir().join(format!("storm-names-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("m.w3x");
    let mut mdx = b"MDLXVERS".to_vec();
    mdx.extend(4u32.to_le_bytes());
    mdx.extend(800u32.to_le_bytes());
    mdx.extend(b"TEXS");
    mdx.extend(268u32.to_le_bytes());
    mdx.extend(0u32.to_le_bytes());
    let mut t = b"war3mapImported\\Skin.blp".to_vec();
    t.resize(260, 0);
    mdx.extend(t);
    mdx.extend(0u32.to_le_bytes());
    MpqArchiveBuilder::new(&path)
        .options(crate::archive::MpqCreateOptions::default().create_listfile(false))
        .add_file("war3map.j", b"function main takes nothing returns nothing\ncall AddSpecialEffect(\"war3mapImported\\\\Fire.mdx\",0,0)\nendfunction\n".to_vec())
        .add_file("war3mapImported\\Fire.mdx", mdx)
        .add_file("war3mapImported\\Skin.blp", b"BLP1 the skin".to_vec())
        .add_file("Units\\Hidden.txt", b"nobody mentions me".to_vec())
        .add_file("Units\\Known.txt", b"a dictionary knows me".to_vec())
        .build()
        .unwrap();
    let a = MpqArchive::open(&path).unwrap();
    let r = recover(&a, &["Units\\Known.txt".to_string(), "Units\\Nothere.txt".to_string()]);
    let names: Vec<&str> = r.names.keys().map(|s| s.as_str()).filter(|n| !n.starts_with('(')).collect();
    assert_eq!(names, ["Units\\Known.txt", "war3map.j", "war3mapImported\\Fire.mdx", "war3mapImported\\Skin.blp"]);
    assert_eq!(r.unnamed.len(), 1, "Units\\Hidden.txt has no name");
    // Written back as its (listfile): read as any archive's.
    drop(a);
    let mut w = crate::archive::MpqArchiveWriter::open(&path).unwrap();
    w.set_listfile(&r.names.keys().cloned().collect::<Vec<_>>());
    w.finish().unwrap();
    let a = MpqArchive::open(&path).unwrap();
    assert!(a.known_filenames.contains("war3mapImported\\Skin.blp"), "{:?}", a.known_filenames);
    assert_eq!(a.read_file("war3mapImported\\Skin.blp").unwrap(), b"BLP1 the skin");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn literals_of_a_script() {
    assert_eq!(literals(b"call F(\"a\\\\b\", \"say \\\"hi\\\"\")\nset s = \"unclosed\nset t = \"x\""), ["a\\b", "say \"hi\"", "x"]);
}

#[test]
fn the_deep_search_tries_every_string_with_every_extension() {
    let dir = std::env::temp_dir().join(format!("storm-deep-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("m.w3x");
    // The script names a model by its name alone, the extension added by code.
    MpqArchiveBuilder::new(&path)
        .options(crate::archive::MpqCreateOptions::default().create_listfile(false))
        .add_file("war3map.j", b"function main takes nothing returns nothing\ncall F(\"Hero\" + EXT)\nendfunction\n".to_vec())
        .add_file("war3mapImported\\Hero.mdx", b"MDLX the hero".to_vec())
        .build()
        .unwrap();
    let a = MpqArchive::open(&path).unwrap();
    let r = recover(&a, &[]);
    assert_eq!(r.unnamed.len(), 1);
    let more = deep(&a, &r.names);
    assert_eq!(more.keys().collect::<Vec<_>>(), ["war3mapImported\\Hero.mdx"]);
    let _ = std::fs::remove_dir_all(&dir);
}
