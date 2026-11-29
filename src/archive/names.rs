//! The names of an archive's files when it doesn't list them (a protected
//! map's `(listfile)` missing, or lying): found from what the map's own
//! files mention and from names known elsewhere, each one taken only when
//! the hash table has it and the file it opens reads whole as what its
//! name says (Devo's Map Doctor's `mpqnames.py`, ported).
//!
//! 1. **What the map mentions** ([`referenced`]): the files every map has
//!    (`war3map.j`, `war3map.w3i` ...) and the game's own a map may
//!    replace, then every path the files found so far mention (in text, a
//!    model's textures, an SLK's `Dir` and `File`), with their
//!    [`variants`] (`.mdl` as `.mdx`, a protector's `DIS`/`PAS` prefix, a
//!    model's portrait), round after round until nothing new opens.
//! 2. **Names known elsewhere** (a dictionary: the game's listfile, names
//!    of other maps), taken as in 1 but never where a file already named
//!    lies (a protector's decoy: a real name over another file's data).
//! 3. **What the files without a name say** ([`derived`]): read with the
//!    key found from their data, a model's own name and textures, a
//!    text's paths; a disabled icon's twin, `.fdf` and `.toc` pairs,
//!    numbered files the script builds (`"Effects\\Fire" + I2S(i)`), every
//!    name crossed with every folder, names with a trailing space.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::archive::MpqArchive;
use crate::constants::{MPQ_HASH_NAME_A, MPQ_HASH_NAME_B};
use crate::crypto::hash_string;

/// What was found: every file named (name → block), and the blocks still
/// without a name.
#[derive(Debug, Default, Clone)]
pub struct Recovered {
    pub names: BTreeMap<String, u32>,
    pub unnamed: Vec<u32>,
}

/// The names of `archive`'s files: its listfile's checked like any other
/// name, `dictionary`'s, and those its files mention (see the module).
pub fn recover(archive: &MpqArchive, dictionary: &[String]) -> Recovered {
    let mut finder = Finder::new(archive);
    let mut seeds: Vec<String> = BASE_NAMES.iter().map(|s| s.to_string()).collect();
    seeds.extend(archive.known_filenames.iter().cloned());
    referenced(&mut finder, &seeds);
    let dict: Vec<String> = dictionary.iter().map(|n| n.replace('/', "\\")).collect();
    finder.try_names(&dict, false);
    derived(&mut finder);
    let named: HashSet<u32> = finder.named.values().copied().collect();
    let unnamed = finder.nameless().into_iter().filter(|b| !named.contains(b)).collect();
    Recovered { names: finder.named.into_iter().collect(), unnamed }
}

/// The deep search, after [`recover`] (`names`: what it found): every
/// string the map's named files hold (a script's or a text's literals,
/// the texts of its binary files between NULs), as it is, under
/// `war3mapImported\` and with every extension a file of a map may have
/// in place of its own, tried against the files still without a name. A
/// path built by the script (`"Units\\" + s + ".mdx"`) or hidden by it
/// isn't found so: nothing in the files spells it. The names found (name
/// → block).
pub fn deep(archive: &MpqArchive, names: &BTreeMap<String, u32>) -> BTreeMap<String, u32> {
    let mut finder = Finder::new(archive);
    for (n, b) in names {
        finder.accept(n, *b);
    }
    let mut strings = BTreeSet::new();
    for (n, b) in names {
        let ext = split_ext(n).1.to_ascii_lowercase();
        let text = TEXT_EXTS.contains(&ext.as_str()) || [".wts", ".wct"].contains(&ext.as_str());
        let binary = MINED_EXTS.contains(&ext.as_str()) && !text && ![".mdx", ".mdl"].contains(&ext.as_str());
        if !text && !binary {
            continue;
        }
        let Ok(d) = archive.read_block(*b, Some(n)) else { continue };
        if text {
            strings.extend(literals(&d));
        } else {
            for s in d.split(|c| *c == 0) {
                if (3..200).contains(&s.len()) && s.iter().all(|c| (0x20..0x7f).contains(c)) {
                    strings.insert(latin1(s));
                }
            }
        }
    }
    let mut candidates = Vec::new();
    for s in &strings {
        let s = s.replace('/', "\\");
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        for base in [s.to_string(), format!("war3mapImported\\{s}")] {
            let root = split_ext(&base).0.to_string();
            candidates.push(base);
            candidates.extend(ANY_EXTS.iter().map(|e| format!("{root}.{e}")));
        }
    }
    let found = finder.try_names(&candidates, true);
    found.into_iter().map(|n| {
        let b = finder.named[&n];
        (n, b)
    }).collect()
}

/// A text's string literals (`"..."`, `\\` read as `\`).
fn literals(data: &[u8]) -> Vec<String> {
    let text = latin1(data);
    let mut out = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '"' {
            continue;
        }
        let mut lit = String::new();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        lit.push(if next == '\\' || next == '"' { next } else { c });
                        if next != '\\' && next != '"' {
                            lit.push(next);
                        }
                    }
                }
                '\n' => break,
                _ => lit.push(c),
            }
            if lit.len() > 200 {
                break;
            }
        }
        if closed && !lit.is_empty() && lit.len() <= 200 {
            out.push(lit);
        }
    }
    out
}

/// Every extension a file of a map may have (the Doctor's list).
const ANY_EXTS: &[&str] = &[
    "mdx", "mdl", "blp", "tga", "dds", "jpg", "jpeg", "png", "gif", "bmp", "psd", "ico", "tif", "tiff", "webp", "wav", "mp3", "flac", "ogg", "mid", "midi", "dls", "aif", "aiff", "avi",
    "ttf", "otf", "fnt", "woff", "j", "ai", "lua", "txt", "slk", "fdf", "toc", "pld", "wts", "wai", "ini", "html", "htm", "xml", "json", "csv", "js", "css", "md", "cfg", "log", "lst", "ts",
    "w3a", "w3b", "w3c", "w3d", "w3e", "w3f", "w3g", "w3h", "w3i", "w3l", "w3m", "w3n", "w3o", "w3q", "w3r", "w3s", "w3t", "w3u", "w3x", "w3z", "w3grp", "wct", "wtg", "wpm", "doo",
    "mmp", "shd", "imp", "mpq", "frag", "vert", "material", "mrf", "ifl", "flt", "m3d", "exe", "dll", "asi", "mix", "bin", "dat", "db", "jc", "key", "sign", "gid", "ccd", "ax", "b00",
    "bak", "cmd", "clh", "exp", "jx", "lnk", "pkg", "was", "xlsx", "3ds", "xxx", "iniconfig", "manifest", "zip", "rar", "7z",
];

/// The files every map has, looked for first.
pub const BASE_NAMES: &[&str] = &[
    "war3map.j", "war3map.lua", "war3map.w3i", "war3map.wts", "war3map.wtg", "war3map.wct", "war3map.w3e",
    "war3map.w3a", "war3map.w3b", "war3map.w3d", "war3map.w3h", "war3map.w3q", "war3map.w3t", "war3map.w3u",
    "war3map.w3c", "war3map.w3s", "war3map.w3r", "war3map.wpm", "war3map.doo", "war3map.shd", "war3map.mmp",
    "war3map.imp", "war3mapMisc.txt", "war3mapSkin.txt", "war3mapExtra.txt", "war3MapUnits.doo", "war3mapMap.blp",
    "war3mapMap.tga", "war3mapPreview.tga", "war3mapPath.tga", "war3mapSkin.w3u", "war3mapSkin.w3t", "war3mapSkin.w3a",
    "war3mapSkin.w3b", "war3mapSkin.w3d", "war3mapSkin.w3h", "war3mapSkin.w3q", "scripts\\war3map.j",
    "conversation.json", "war3map.w3l", "war3mapPostProcessing.txt", "war3map.w3grp", "war3map.soundasset",
    "(listfile)", "(attributes)", "(signature)",
];

/// The game's files a map may replace (looked for as the map's own, and
/// taken only when what they open reads as such a file).
fn game_names() -> Vec<String> {
    let mut out: Vec<String> = ["Scripts\\Blizzard.j", "Scripts\\common.j", "Units\\MiscData.txt", "Units\\MiscGame.txt", "UI\\MiscData.txt", "Doodads\\Doodads.slk", "Doodads\\DoodadSkins.txt"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for n in ["UnitData", "UnitUI", "UnitBalance", "UnitAbilities", "UnitWeapons", "ItemData", "AbilityData", "AbilityBuffData", "UpgradeData", "DestructableData"] {
        out.push(format!("Units\\{n}.slk"));
    }
    for r in ["Campaign", "Human", "Orc", "Undead", "NightElf", "Neutral"] {
        for t in ["Unit", "Ability", "Upgrade"] {
            for s in ["Func", "Strings"] {
                out.push(format!("Units\\{r}{t}{s}.txt"));
            }
        }
    }
    for n in ["ItemFunc", "ItemStrings", "ItemAbilityFunc", "ItemAbilityStrings", "CommonAbilityFunc", "CommonAbilityStrings", "CommandFunc", "CommandStrings"] {
        out.push(format!("Units\\{n}.txt"));
    }
    for n in ["Unit", "Item", "Ability", "Upgrade", "Destructable"] {
        out.push(format!("Units\\{n}Skin.txt"));
    }
    for (folder, names) in TERRAIN {
        out.extend(names.split_whitespace().map(|n| format!("TerrainArt\\{folder}\\{n}.blp")));
    }
    out
}

const TERRAIN: &[(&str, &str)] = &[
    ("Ashenvale", "Ashen_Cliff0 Ashen_Cliff1 Ashen_Dirt Ashen_DirtGrass Ashen_DirtRough Ashen_Grass Ashen_GrassLumpy Ashen_leaves Ashen_Rock Ashen_Vines"),
    ("Barrens", "Barrens_Cliff0 Barrens_Cliff1 Barrens_Desert Barrens_DesertDark Barrens_Dirt Barrens_DirtGrass Barrens_DirtRough Barrens_Grass Barrens_Pebbles Barrens_Rock"),
    ("BlackCitadel", "Citadel_Cliff0 Citadel_Cliff1 Citadel_DarkTiles Citadel_Dirt Citadel_DirtLight Citadel_FlatStones Citadel_LargeBricks Citadel_RoughDirt Citadel_SmallBricks Citadel_SquareTiles"),
    ("Cityscape", "City_BlackMarble City_BrickTiles City_Dirt City_DirtRough City_Grass City_GrassTrim City_RoundTiles City_SquareTiles City_WhiteMarble"),
    ("CityScape", "City_Cliff0 City_Cliff1"),
    ("CityscapeRuins", "Cruins_BlackMarble Cruins_BrickTiles Cruins_Cliff0 Cruins_Cliff1 Cruins_Dirt Cruins_DirtRough Cruins_Grass Cruins_GrassTrim Cruins_RoundTiles Cruins_SquareTiles Cruins_WhiteMarble"),
    ("Dalaran", "Dalaran_BlackMarble Dalaran_BrickTiles Dalaran_Cliff0 Dalaran_Cliff1 Dalaran_Dirt Dalaran_DirtRough Dalaran_Grass Dalaran_GrassTrim Dalaran_RoundTiles Dalaran_SquareTiles Dalaran_WhiteMarble"),
    ("DalaranRuins", "DRuins_BlackMarble DRuins_BrickTiles DRuins_Cliff0 DRuins_Cliff1 DRuins_Dirt DRuins_DirtRough DRuins_Grass DRuins_GrassTrim DRuins_RoundTiles DRuins_SquareTiles DRuins_WhiteMarble"),
    ("Dungeon2", "GBrick GCliff0 GCliff1 GDarkRocks GDirt GGreyStones GLava GLavaCracks GRedStones GSquareTiles"),
    ("Dungeon", "Cave_Brick Cave_Cliff0 Cave_Cliff1 Cave_DarkRocks Cave_Dirt Cave_GreyStones Cave_Lava Cave_LavaCracks Cave_RedStones Cave_SquareTiles"),
    ("Felwood", "Felwood_Cliff0 Felwood_Cliff1 Felwood_Dirt Felwood_DirtRough Felwood_Grass Felwood_Leaves Felwood_Poison Felwood_Rock Felwood_Vines"),
    ("Icecrown", "Ice_BlackBricks Ice_BlackSquares Ice_Cliff0 Ice_Cliff1 Ice_DarkIce Ice_Dirt Ice_DirtRough Ice_Ice Ice_RuneBricks Ice_Snow Ice_TiledBricks"),
    ("LordaeronCapital", "Lordc_BlueMarble Lordc_BrickTiles Lordc_Cliff0 Lordc_Cliff1 Lordc_CobbleTiles Lordc_DiamondTiles Lordc_Dirt Lordc_DirtRough Lordc_Grass Lordc_GrassTrim Lordc_RedMarble Lordc_RoundTiles Lordc_SlabBricks Lordc_SquareTiles Lordc_WhiteMarble"),
    ("LordaeronCapitalRuins", "LordCruins_BlueMarble LordCruins_BrickTiles LordCruins_Cliff0 LordCruins_Cliff1 LordCruins_CobbleTiles LordCruins_DiamondTiles LordCruins_Dirt LordCruins_DirtRough LordCruins_Grass LordCruins_GrassTrim LordCruins_RedMarble LordCruins_RoundTiles LordCruins_SlabBricks LordCruins_SquareTiles LordCruins_WhiteMarble"),
    ("LordaeronFall", "Lordf_Cliff0 Lordf_Cliff1 Lordf_Dirt Lordf_DirtGrass Lordf_DirtRough Lordf_Grass Lordf_GrassDark Lordf_Rock"),
    ("LordaeronSummer", "Lords_Cliff0 Lords_Cliff1 Lords_Dirt Lords_DirtGrass Lords_DirtRough Lords_Grass Lords_GrassDark Lords_Rock"),
    ("LordaeronWinter", "Lordw_Cliff0 Lordw_Cliff1 Lordw_Dirt Lordw_DirtRough Lordw_Grass Lordw_Rock Lordw_Snow Lordw_SnowGrass"),
    ("Misc", "alpha Alpha_Cliff0 misc_CharredEarth misc_ScorchedEarth"),
    ("Northrend", "North_Cliff0 North_Cliff1 North_dirt North_dirtdark North_Grass North_ice North_rock North_Snow North_SnowRock"),
    ("Outland", "Outland_Abyss Outland_Cliff0 Outland_Cliff1 Outland_Dirt Outland_DirtCracked Outland_DirtLight Outland_FlatStones Outland_FlatStonesLight Outland_Rock Outland_RoughDirt"),
    ("Ruins", "Ruins_Cliff0 Ruins_Cliff1 Ruins_Dirt Ruins_DirtGrass Ruins_DirtRough Ruins_Grass Ruins_GrassDark Ruins_LargeBricks Ruins_RoundTiles Ruins_Sand Ruins_SmallBricks"),
    ("Undercity", "UC_BrickTiles UC_BrokenMarble UC_CircularTiles UC_Cliff0 UC_Cliff1 UC_Dirt UC_Dirt_rough UC_GlyphBricks UC_Naxx_BrickTiles UC_Naxx_MetalTiles UC_SewerBricks"),
    ("Village", "Village_Cliff0 Village_Cliff1 Village_CobblePath Village_Crops Village_Dirt Village_DirtRough Village_GrassShort Village_GrassThick Village_Rocks Village_StonePath"),
    ("VillageFall", "VillageFall_CobblePath VillageFall_Crops VillageFall_Dirt VillageFall_DirtRough VillageFall_GrassShort VillageFall_GrassThick VillageFall_Rocks VillageFall_StonePath VillagFall_Cliff0 VillagFall_Cliff1"),
];

/// A name as the archive compares names: `\`, any case.
fn key(name: &str) -> String {
    name.replace('/', "\\").to_ascii_uppercase()
}

/// `name` split as Python's `os.path.splitext` does (`\` the separator):
/// the extension from the base name's last `.` past its leading ones.
fn split_ext(name: &str) -> (&str, &str) {
    let base_at = name.rfind('\\').map_or(0, |i| i + 1);
    let base = &name[base_at..];
    let lead = base.len() - base.trim_start_matches('.').len();
    match base[lead..].rfind('.') {
        Some(i) => name.split_at(base_at + lead + i),
        None => (name, ""),
    }
}

/// `name`'s folder (with its `\`, or empty) and base name.
fn split_folder(name: &str) -> (&str, &str) {
    match name.rfind('\\') {
        Some(i) => (&name[..=i], &name[i + 1..]),
        None => ("", name),
    }
}

/// Extensions that stand for each other (a model `.mdl` shipped as
/// `.mdx`, an image as another format).
const EXT_EQUIV: &[&[&str]] = &[
    &[".w3m", ".w3x", ".mpq", ".pud"],
    &[".txt", ".ini"],
    &[".j", ".lua"],
    &[".wav", ".mp3", ".ogg", ".flac", ".aif", ".aiff"],
    &[".mdl", ".mdx"],
    &[".blp", ".tga", ".jpg", ".dds", ".gif", ".png"],
    &[".ttf", ".otf", ".woff"],
];

/// What protectors put before a file's name (and icons have).
const PROTECTOR_PREFIXES: &[&str] = &["DIS", "PAS", "DISDIS", "DISPAS"];

/// The names `name` may stand for (the Doctor's `variants`): its
/// extension's equivalents, a protector's prefix taken off or put on, a
/// model's portrait; three rounds of these, `cap` at most.
pub fn variants(name: &str) -> Vec<String> {
    const CAP: usize = 48;
    const ROUNDS: usize = 3;
    let name = name.trim();
    if name.is_empty() {
        return Vec::new();
    }
    let mut current: BTreeSet<String> = BTreeSet::from([name.to_string()]);
    let mut direct = BTreeSet::new();
    for r in 0..ROUNDS {
        let mut new = current.clone();
        for n in &current {
            if r > 0 && new.len() >= CAP {
                break;
            }
            let (root, ext) = split_ext(n);
            let e = ext.to_ascii_lowercase();
            for group in EXT_EQUIV.iter().filter(|g| g.contains(&e.as_str())) {
                for other in group.iter().filter(|x| **x != e) {
                    new.insert(format!("{root}{other}"));
                }
            }
            let (folder, base) = split_folder(root);
            let upper = base.to_ascii_uppercase();
            for p in PROTECTOR_PREFIXES {
                if upper.starts_with(p) {
                    let x = base[p.len()..].trim_start_matches(['_', '-', ' ']);
                    new.insert(format!("{folder}{x}{ext}"));
                } else {
                    new.insert(format!("{folder}{p}{base}{ext}"));
                    new.insert(format!("{folder}{p}_{base}{ext}"));
                }
            }
            if !root.to_ascii_uppercase().ends_with("_PORTRAIT") {
                new.insert(format!("{root}_PORTRAIT{ext}"));
            }
        }
        if r == 0 {
            direct = new.clone();
        }
        let done = new == current || new.len() >= CAP;
        current = new;
        if done {
            break;
        }
    }
    let mut out: Vec<String> = if direct.len() >= CAP {
        direct.into_iter().take(CAP).collect()
    } else {
        let rest: Vec<String> = current.difference(&direct).take(CAP - direct.len()).cloned().collect();
        direct.into_iter().chain(rest).collect()
    };
    out.retain(|n| !n.is_empty());
    let (root, ext) = split_ext(name);
    if ext.eq_ignore_ascii_case(".mdl") && !root.to_ascii_uppercase().ends_with("_PORTRAIT") {
        out.push(format!("{root}_PORTRAIT.mdx"));
    }
    out
}

/// The extensions a path a file mentions ends with.
const PATH_EXTS: &[&str] = &[
    "mdx", "mdl", "blp", "tga", "jpg", "dds", "gif", "png", "wav", "mp3", "ogg", "flac", "aiff", "aif", "ttf", "otf", "woff", "fdf", "toc", "slk", "ini", "txt",
    "j", "lua", "w3a", "w3t", "w3u", "w3d", "w3b", "w3h", "w3q", "w3i", "w3e", "w3r", "w3c", "w3s", "wts", "doo", "shd", "wpm", "mmp", "imp", "pld", "xlsx",
];

/// The extension of `PATH_EXTS` at `data[at..]` (just past a `.`), as the
/// Doctor's pattern takes it: the first of the list that matches.
fn path_ext_at(data: &[u8], at: usize) -> Option<usize> {
    PATH_EXTS.iter().find(|e| data.len() >= at + e.len() && data[at..at + e.len()].eq_ignore_ascii_case(e.as_bytes())).map(|e| e.len())
}

fn path_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-\\/. []()+!#$%&@^~{}=".contains(&c)
}

fn path_first_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"_-\\/.[(!#$%&@^~{=".contains(&c)
}

/// Every path `data` mentions as text: a run of path characters (180 at
/// most) ending with a known extension.
fn paths(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut from = 0;
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'.' {
            i += 1;
            continue;
        }
        let Some(len) = path_ext_at(data, i + 1) else {
            i += 1;
            continue;
        };
        let end = i + 1 + len;
        let mut start = i;
        while start > from && i - (start - 1) <= 180 && path_char(data[start - 1]) {
            start -= 1;
        }
        while start < i && !path_first_char(data[start]) {
            start += 1;
        }
        if start < i || path_first_char(data[i]) {
            out.push(&data[start..end]);
            from = end;
        }
        i = end;
    }
    out
}

fn latin1(b: &[u8]) -> String {
    b.iter().map(|c| *c as char).collect()
}

/// Texts between NULs ending with a known extension (an object's model).
fn nul_values(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(dot) = data[i..].iter().position(|c| *c == b'.').map(|p| p + i) {
        i = dot + 1;
        let Some(len) = path_ext_at(data, dot + 1) else { continue };
        if data.get(dot + 1 + len) != Some(&0) {
            continue;
        }
        let mut j = dot;
        let lim = dot.saturating_sub(200);
        while j > lim && (0x20..=0x7e).contains(&data[j - 1]) {
            j -= 1;
        }
        if j < dot && j > 0 && data[j - 1] == 0 {
            out.push(latin1(&data[j..dot + 1 + len]));
        }
    }
    out
}

/// A model's textures (`TEXS`).
fn mdx_textures(data: &[u8]) -> Vec<String> {
    let Some(i) = find(data, b"TEXS") else { return Vec::new() };
    let Some(size) = data.get(i + 4..i + 8).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else { return Vec::new() };
    if size % 268 != 0 || i + 8 + size > data.len() {
        return Vec::new();
    }
    (0..size / 268)
        .filter_map(|k| {
            let at = i + 8 + k * 268 + 4;
            let raw = &data[at..at + 260];
            let t = latin1(&raw[..raw.iter().position(|c| *c == 0).unwrap_or(raw.len())]).replace('/', "\\");
            let t = t.trim();
            (!t.is_empty()).then(|| t.to_string())
        })
        .collect()
}

/// A model's own name (`MODL`).
fn mdx_name(data: &[u8]) -> String {
    let mut p = 4;
    while p + 8 <= data.len() {
        let size = u32::from_le_bytes(data[p + 4..p + 8].try_into().unwrap()) as usize;
        if &data[p..p + 4] == b"MODL" {
            let raw = &data[(p + 8).min(data.len())..(p + 88).min(data.len())];
            return latin1(&raw[..raw.iter().position(|c| *c == 0).unwrap_or(raw.len())]).trim().to_string();
        }
        p += 8 + size;
    }
    String::new()
}

fn find(data: &[u8], what: &[u8]) -> Option<usize> {
    data.windows(what.len()).position(|w| w == what)
}

const MODEL_TEXTURE_EXTS: &[&str] = &[".mdx", ".mdl", ".blp", ".tga", ".dds", ".jpg"];

/// The files an SLK names in its `Dir` and `File` columns (a doodad's or
/// destructable's model), with a model's and a texture's extensions.
fn slk_dir_file(data: &[u8]) -> Vec<String> {
    let text = latin1(data);
    let (mut x, mut y) = (0usize, 0usize);
    let mut cells: HashMap<(usize, usize), String> = HashMap::new();
    for line in text.lines() {
        let mut fields = line.split(';');
        if fields.next() != Some("C") {
            continue;
        }
        let mut value = None;
        for f in fields {
            match f.as_bytes().first() {
                Some(b'X') => x = f[1..].parse().unwrap_or(x),
                Some(b'Y') => y = f[1..].parse().unwrap_or(y),
                Some(b'K') => value = Some(f[1..].trim_matches('"').to_string()),
                _ => {}
            }
        }
        if let Some(v) = value {
            cells.insert((x, y), v);
        }
    }
    let column = |name: &str| cells.iter().find(|((_, y), v)| *y == 1 && v.eq_ignore_ascii_case(name)).map(|((x, _), _)| *x);
    let (Some(cd), Some(cf)) = (column("dir"), column("file")) else { return Vec::new() };
    let rows: BTreeSet<usize> = cells.keys().map(|(_, y)| *y).filter(|y| *y > 1).collect();
    let mut out = Vec::new();
    for row in rows {
        let get = |c| cells.get(&(c, row)).map(|v| v.trim().replace('/', "\\").trim_matches('\\').to_string()).unwrap_or_default();
        let (d, f) = (get(cd), get(cf));
        if d.is_empty() || f.is_empty() || d == "-" || f == "-" || f == "_" {
            continue;
        }
        let path = format!("{d}\\{f}");
        let (_, ext) = split_ext(&f);
        let root = if MODEL_TEXTURE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) { split_ext(&path).0.to_string() } else { path.clone() };
        out.extend(MODEL_TEXTURE_EXTS.iter().map(|e| format!("{root}{e}")));
        out.extend(MODEL_TEXTURE_EXTS.iter().map(|e| format!("{path}{e}")));
        out.push(path);
    }
    out
}

/// Every name `data` mentions (the Doctor's `mine_bytes`).
pub fn mentioned(data: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if data.starts_with(b"MDLX") {
        out.extend(mdx_textures(data));
    } else if data.starts_with(b"ID;") {
        out.extend(slk_dir_file(data));
    }
    if data.contains(&0) {
        out.extend(nul_values(data).into_iter().map(|v| v.replace('/', "\\")));
    }
    out.retain(|n| !n.contains("..\\"));
    for m in paths(data) {
        let s = latin1(m).replace('/', "\\");
        let s = s.trim().trim_matches(['"', '\'', ' ', '\t', '\r', '\n', '\0']).to_string();
        if s.is_empty() || s.contains("..\\") {
            continue;
        }
        let mut readings = vec![s.clone()];
        if let Some((_, after)) = s.rsplit_once('=') {
            readings.push(after.trim().to_string());
        }
        if s.contains(' ') {
            let words: Vec<&str> = s.split(' ').collect();
            if let Some(i) = words.iter().position(|w| w.contains('\\')).filter(|i| *i > 0) {
                readings.push(words[i..].join(" "));
            }
            readings.push(words[words.len() - 1].to_string());
        }
        for r in readings.into_iter().filter(|r| !r.is_empty()) {
            let mut single = String::with_capacity(r.len());
            for c in r.chars() {
                if !(c == '\\' && single.ends_with('\\')) {
                    single.push(c);
                }
            }
            out.insert(r);
            out.insert(single);
        }
    }
    // Lua's `require "a.b"`: a\b.lua, a\b\init.lua.
    let text = latin1(data);
    let mut rest = text.as_str();
    while let Some(i) = rest.find("require") {
        rest = &rest[i + 7..];
        let t = rest.trim_start_matches([' ', '\t', '(']);
        let Some(q) = t.chars().next().filter(|c| *c == '"' || *c == '\'') else { continue };
        let Some(end) = t[1..].find(q) else { continue };
        let module = t[1..1 + end].replace('/', "\\");
        if module.is_empty() || module.len() > 120 {
            continue;
        }
        let path = module.replace('.', "\\");
        out.insert(format!("{path}.lua"));
        out.insert(format!("{path}\\init.lua"));
        out.insert(format!("{module}.lua"));
    }
    out
}

/// Starts of files of a kind, by extension.
const SIGNATURES: &[(&str, &[&[u8]])] = &[
    (".blp", &[b"BLP1", b"BLP2", b"BLX1"]),
    (".mdx", &[b"MDLX"]),
    (".w3x", &[b"HM3W"]),
    (".w3m", &[b"HM3W"]),
    (".w3n", &[b"HM3W", b"MPQ\x1a"]),
    (".wav", &[b"RIFF"]),
    (".mp3", &[b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"]),
    (".jpg", &[b"\xff\xd8\xff"]),
    (".dds", &[b"DDS "]),
    (".exe", &[b"MZ"]),
    (".dll", &[b"MZ"]),
    (".asi", &[b"MZ"]),
    (".mix", &[b"MZ"]),
    (".m3d", &[b"MZ"]),
    (".flt", &[b"MZ"]),
    (".ogg", &[b"OggS"]),
    (".png", &[b"\x89PNG"]),
    (".flac", &[b"fLaC", b"ID3"]),
    (".aif", &[b"FORM"]),
    (".aiff", &[b"FORM"]),
    (".woff", &[b"wOFF"]),
    (".gif", &[b"GIF87a", b"GIF89a"]),
    (".zip", &[b"PK\x03\x04"]),
    (".rar", &[b"Rar!"]),
    (".7z", &[b"7z\xbc\xaf"]),
];

const TEXT_EXTS: &[&str] = &[".ai", ".j", ".txt", ".fdf", ".toc", ".slk", ".html", ".pld", ".lua", ".ini", ".js", ".css", ".wai", ".htm", ".xml", ".json", ".md", ".csv"];

/// Does `data` read as a file named `name` would (its kind's start; a
/// text without control characters)?
pub fn content_matches(name: &str, data: &[u8]) -> bool {
    let ext = split_ext(name).1.to_ascii_lowercase();
    if let Some((_, starts)) = SIGNATURES.iter().find(|(e, _)| *e == ext) {
        return starts.iter().any(|s| data.starts_with(s));
    }
    if TEXT_EXTS.contains(&ext.as_str()) {
        let head = &data[..data.len().min(4096)];
        if SIGNATURES.iter().flat_map(|(_, s)| s.iter()).any(|s| head.starts_with(s)) {
            return false;
        }
        return !head.iter().any(|c| (*c < 9 || (13 < *c && *c < 32)) && ![27, 30, 31].contains(c));
    }
    true
}

/// The names found and the archive they're looked for in.
struct Finder<'a> {
    archive: &'a MpqArchive,
    /// The hash table's names, as their two hashes.
    pairs: HashSet<(u32, u32)>,
    named: HashMap<String, u32>,
    keys: HashSet<String>,
    tested: HashSet<String>,
}

impl<'a> Finder<'a> {
    fn new(archive: &'a MpqArchive) -> Finder<'a> {
        let pairs = archive.hash_table.iter().filter(|h| !h.is_free() && !h.is_deleted()).map(|h| (h.hash_check_a, h.hash_check_b)).collect();
        Finder { archive, pairs, named: HashMap::new(), keys: HashSet::new(), tested: HashSet::new() }
    }

    fn in_table(&self, name: &str) -> bool {
        self.pairs.contains(&(hash_string(name, MPQ_HASH_NAME_A), hash_string(name, MPQ_HASH_NAME_B)))
    }

    /// The blocks the hash table leads to that no name found opens.
    fn nameless(&self) -> Vec<u32> {
        let named: HashSet<u32> = self.named.values().copied().collect();
        self.archive.pointed_blocks().into_iter().filter(|b| !named.contains(b)).collect()
    }

    /// Block `block` read as `name`, whole and as its kind (an empty
    /// file is any kind: a map's way to silence a game's file).
    fn reads_as(&self, block: u32, name: &str) -> Option<Vec<u8>> {
        let data = self.archive.read_block(block, Some(name)).ok()?;
        (data.is_empty() || content_matches(name, &data)).then_some(data)
    }

    fn accept(&mut self, name: &str, block: u32) {
        self.keys.insert(key(name));
        self.named.insert(name.to_string(), block);
    }

    /// Of `names`, those that open a file reading as their kind, taken;
    /// `nameless_only`: a file no name opens yet. A name that opens data
    /// a named file lies over (a protector's decoy) isn't. What was taken.
    fn try_names(&mut self, names: &[String], nameless_only: bool) -> Vec<String> {
        let nameless: HashSet<u32> = if nameless_only { self.nameless().into_iter().collect() } else { HashSet::new() };
        let mut spans: Vec<(u64, u64)> = self.named.values().filter_map(|b| self.span(*b)).collect();
        spans.sort_unstable();
        let mut taken = Vec::new();
        let mut candidates: Vec<&String> = names.iter().filter(|n| !n.is_empty() && !self.keys.contains(&key(n)) && !self.tested.contains(*n)).collect();
        candidates.sort();
        candidates.dedup();
        for n in candidates {
            self.tested.insert(n.clone());
            if !self.in_table(n) || self.keys.contains(&key(n)) {
                continue;
            }
            let Some(block) = self.archive.block_of(n) else { continue };
            if nameless_only && !nameless.contains(&block) {
                continue;
            }
            if self.named.values().any(|b| *b == block) {
                continue;
            }
            if let Some((s, e)) = self.span(block)
                && e > s
                && spans.iter().any(|(a, b)| *a < e && s < *b)
            {
                continue;
            }
            let Some(data) = self.reads_as(block, n) else { continue };
            if data.is_empty() {
                continue;
            }
            self.accept(n, block);
            if let Some(span) = self.span(block) {
                spans.push(span);
            }
            taken.push(n.clone());
        }
        taken
    }

    /// Where block `block`'s data lies.
    fn span(&self, block: u32) -> Option<(u64, u64)> {
        let b = self.archive.block_table.get(block as usize)?;
        Some((b.file_pos as u64, b.file_pos as u64 + b.compressed_size as u64))
    }
}

/// Step 1 (see the module): `seeds` and the game's files a map replaces,
/// then what they mention, round after round.
fn referenced(f: &mut Finder, seeds: &[String]) {
    let mut queue = Vec::new();
    for n in seeds {
        let n = n.replace('/', "\\");
        if f.keys.contains(&key(&n)) {
            continue;
        }
        if let Some(b) = f.archive.block_of(&n)
            && f.reads_as(b, &n).is_some()
        {
            f.accept(&n, b);
            queue.push(n);
        }
    }
    for n in game_names() {
        if let Some(b) = f.archive.block_of(&n)
            && !f.keys.contains(&key(&n))
            && let Some(d) = f.reads_as(b, &n)
            && (!d.is_empty() || n.ends_with(".txt") || n.ends_with(".slk"))
        {
            f.accept(&n, b);
            queue.push(n);
        }
    }
    while !queue.is_empty() {
        let mut candidates = BTreeSet::new();
        for n in std::mem::take(&mut queue) {
            let Ok(d) = f.archive.read_block(f.named[&n], Some(&n)) else { continue };
            for c in mentioned(&d[..d.len().min(16 << 20)]) {
                candidates.extend(variants(&c));
            }
        }
        let list: Vec<String> = candidates.into_iter().filter(|c| !f.keys.contains(&key(c)) && f.in_table(c)).collect();
        for c in list {
            if f.keys.contains(&key(&c)) {
                continue;
            }
            if let Some(b) = f.archive.block_of(&c)
                && f.reads_as(b, &c).is_some()
            {
                f.accept(&c, b);
                queue.push(c);
            }
        }
    }
}

const DISABLED_FOLDER: &str = "ReplaceableTextures\\CommandButtonsDisabled\\";
const IMAGE_EXTS: &[&str] = &[".blp", ".tga", ".dds"];
const MODEL_EXTS: &[&str] = &[".mdx", ".mdl"];
const IMPORTED_FOLDERS: &[&str] = &["", "war3mapImported\\"];
const ICON_FOLDERS: &[&str] = &["", "ReplaceableTextures\\CommandButtons\\", DISABLED_FOLDER, "ReplaceableTextures\\PassiveButtons\\", "war3mapImported\\"];
const ICON_PREFIXES: &[&str] = &["", "BTN", "DISBTN", "PASBTN", "PAS", "ATC", "DISPAS", "DISATC"];
const LONG_ICON_PREFIXES: &[&str] = &["DISBTN", "DISPAS", "DISATC", "PASBTN", "BTN", "PAS", "ATC"];
const CROSS_FOLDERS: &[&str] = &["", "scripts", "Fonts", "war3mapImported", "ReplaceableTextures\\CommandButtons", "ReplaceableTextures\\CommandButtonsDisabled", "ReplaceableTextures\\PassiveButtons"];
const MINED_EXTS: &[&str] = &[
    ".j", ".lua", ".txt", ".ini", ".slk", ".wts", ".w3i", ".doo", ".wtg", ".wct", ".imp", ".mdx", ".mdl", ".fdf", ".toc", ".pld", ".json", ".xml", ".html", ".w3a", ".w3t", ".w3u", ".w3d",
    ".w3b", ".w3h", ".w3q", ".w3e", ".w3r", ".w3c", ".w3s", ".wpm", ".mmp",
];
const CROSS_CAP: usize = 2_000_000;
const TWINS_CAP: usize = 2_000_000;

fn has_ext(base: &str) -> bool {
    let (_, e) = split_ext(base);
    (3..=5).contains(&e.len()) && e[1..].chars().all(|c| c.is_ascii_alphanumeric())
}

/// An icon's prefix (`BTN`, `DISBTN` ...) and the rest of its name.
fn icon_core(root: &str) -> (&str, &str) {
    let up = root.to_ascii_uppercase();
    for p in LONG_ICON_PREFIXES {
        if up.starts_with(p) && root.len() > p.len() {
            return (&root[..p.len()], &root[p.len()..]);
        }
    }
    ("", root)
}

/// The names an icon's twins may have: its core under every icon prefix
/// and folder.
fn icon_twins(name: &str) -> Vec<String> {
    let base = split_folder(name).1;
    let (root, ext) = split_ext(base);
    if root.len() < 2 || !IMAGE_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
        return Vec::new();
    }
    let (_, core) = icon_core(root);
    let cores: Vec<&str> = if core == root { vec![root] } else { vec![root, core] };
    let exts: Vec<&str> = if ext.eq_ignore_ascii_case(".blp") { vec![ext] } else { vec![ext, ".blp"] };
    let mut out = Vec::new();
    for c in &cores {
        for p in ICON_PREFIXES {
            for folder in ICON_FOLDERS {
                for e in &exts {
                    out.push(format!("{folder}{p}{c}{e}"));
                }
            }
        }
    }
    out.dedup();
    out
}

fn looks_like_icon(name: &str) -> bool {
    let (folder, base) = split_folder(name);
    !icon_core(split_ext(base).0).0.is_empty() || folder.to_ascii_uppercase().contains("BUTTONS")
}

/// A script's string literals that look like a path without its number
/// and extension (`"war3mapImported\\Fire"` for `Fire1.mdx` ...).
fn path_prefixes(script: &[u8]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let text = latin1(script);
    for lit in text.split('"').skip(1).step_by(2) {
        if lit.len() > 120 || lit.contains('\n') {
            continue;
        }
        let s = lit.replace("\\\\", "\\").replace('/', "\\");
        let ok_chars = |part: &str, space: bool| part.chars().all(|c| c.is_ascii_alphanumeric() || "_-.()[]".contains(c) || (space && c == ' '));
        let mut parts = s.split('\\');
        let first = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();
        if first.is_empty() || !ok_chars(first, false) || rest.is_empty() || !rest.iter().all(|p| ok_chars(p, true)) {
            continue;
        }
        if has_ext(&s) || !s.chars().any(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        out.insert(s);
    }
    out
}

/// `prefixes` with numbers (0 to 999, and 2 and 3 digits with zeros) and
/// `exts` after them.
fn numbered(prefixes: &BTreeSet<String>, exts: &[&str]) -> Vec<String> {
    let mut nums: Vec<String> = (0..1000).map(|i| i.to_string()).collect();
    nums.extend((0..10).map(|i| format!("{i:02}")));
    nums.extend((0..100).map(|i| format!("{i:03}")));
    let mut out = Vec::new();
    for p in prefixes {
        for n in &nums {
            for e in exts {
                out.push(format!("{p}{n}{e}"));
            }
        }
    }
    out
}

/// The folders names are in, the usual ones first, then by how many
/// names are in them.
fn crossed_folders<'n>(names: impl Iterator<Item = &'n String>) -> Vec<String> {
    let mut seen: HashMap<String, String> = HashMap::new();
    let mut uses: HashMap<String, usize> = HashMap::new();
    for f in CROSS_FOLDERS {
        seen.entry(f.to_ascii_uppercase()).or_insert_with(|| f.to_string());
    }
    for n in names {
        let pieces: Vec<&str> = n.trim_matches('\\').split('\\').collect();
        for i in 1..pieces.len() {
            let folder = pieces[..i].join("\\");
            let k = folder.to_ascii_uppercase();
            seen.entry(k.clone()).or_insert(folder);
            *uses.entry(k).or_default() += 1;
        }
    }
    let fixed: Vec<String> = CROSS_FOLDERS.iter().map(|f| f.to_ascii_uppercase()).collect();
    let mut rest: Vec<&String> = seen.keys().filter(|k| !fixed.contains(k)).collect();
    rest.sort_by(|a, b| uses.get(*b).unwrap_or(&0).cmp(uses.get(*a).unwrap_or(&0)).then(a.cmp(b)));
    fixed.iter().chain(rest).map(|k| seen[k].clone()).collect()
}

/// The base names with an extension of `names`.
fn crossed_bases<'n>(names: impl Iterator<Item = &'n String>) -> Vec<String> {
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for n in names {
        let b = split_folder(n).1.trim();
        if !b.is_empty() && has_ext(b) {
            seen.entry(b.to_ascii_uppercase()).or_insert_with(|| b.to_string());
        }
    }
    seen.into_values().collect()
}

/// Step 3 (see the module): what the files without a name say.
fn derived(f: &mut Finder) {
    let nameless = f.nameless();
    if nameless.is_empty() {
        return;
    }
    let mut models: BTreeMap<u32, (String, Vec<String>)> = BTreeMap::new();
    let mut from_texts = BTreeSet::new();
    for b in &nameless {
        let Some(block) = f.archive.block_table.get(*b as usize) else { continue };
        if block.file_size > 64 << 20 {
            continue;
        }
        let Ok(d) = f.archive.read_block(*b, None) else { continue };
        if d.starts_with(b"MDLX") {
            models.insert(*b, (mdx_name(&d), mdx_textures(&d)));
        } else if d.len() <= 8 << 20 && content_matches("x.txt", &d) {
            for c in mentioned(&d) {
                from_texts.extend(variants(&c));
            }
        }
    }
    let known: Vec<String> = f.named.keys().cloned().collect();
    let mut cand: Vec<String> = Vec::new();
    for n in &known {
        let (root, ext) = split_ext(split_folder(n).1);
        let e = ext.to_ascii_lowercase();
        if IMAGE_EXTS.contains(&e.as_str()) && !root.to_ascii_uppercase().starts_with("DIS") {
            cand.extend(IMAGE_EXTS.iter().map(|x| format!("{DISABLED_FOLDER}DIS{root}{x}")));
        }
        if e == ".fdf" || e == ".toc" {
            cand.push(format!("{}{}", &n[..n.len() - 4], if e == ".fdf" { ".toc" } else { ".fdf" }));
        }
    }
    let mut prefixes = BTreeSet::new();
    for n in &known {
        let base = split_folder(n).1.to_ascii_lowercase();
        if (base == "war3map.lua" || base == "war3map.j")
            && let Ok(d) = f.archive.read_block(f.named[n], Some(n))
        {
            prefixes.extend(path_prefixes(&d));
        }
    }
    let exts: Vec<&str> = MODEL_EXTS.iter().chain(IMAGE_EXTS).copied().collect();
    cand.extend(numbered(&prefixes, &exts));
    cand.extend(from_texts.iter().cloned());
    let mut cited: BTreeSet<String> = from_texts.clone();
    for (_, textures) in models.values() {
        cited.extend(textures.iter().cloned());
    }
    let mut cross = Cross::default();
    let mut new_ones = f.try_names(&cand, true);
    let crossed = cross.pairs(f, &cited);
    new_ones.extend(f.try_names(&crossed, true));
    let mut new_cited = BTreeSet::new();
    loop {
        let mut cand = Vec::new();
        let folder_of = |n: &str| split_folder(n).0.to_string();
        let mut model_folders: BTreeSet<String> = IMPORTED_FOLDERS.iter().map(|s| s.to_string()).collect();
        model_folders.extend(f.named.keys().filter(|n| MODEL_EXTS.iter().any(|e| n.to_ascii_lowercase().ends_with(e))).map(|n| folder_of(n)));
        let nameless: HashSet<u32> = f.nameless().into_iter().collect();
        for (b, (inner, textures)) in &models {
            if !nameless.contains(b) {
                continue;
            }
            let mut folders = model_folders.clone();
            folders.extend(textures.iter().map(|t| folder_of(t)));
            let mut bases: BTreeSet<String> = textures.iter().map(|t| split_ext(split_folder(t).1).0.to_string()).collect();
            bases.extend([inner.clone(), inner.replace(' ', ""), inner.replace(' ', "_")]);
            bases.remove("");
            for base in &bases {
                for p in &folders {
                    cand.push(format!("{p}{base}.mdx"));
                    if !base.to_ascii_uppercase().ends_with("_PORTRAIT") {
                        cand.push(format!("{p}{base}_Portrait.mdx"));
                    }
                }
            }
        }
        let mut seen_textures = HashSet::new();
        for (_, textures) in models.values() {
            for t in textures {
                if seen_textures.insert(t.clone()) {
                    cand.extend(variants(t));
                    cand.extend(IMPORTED_FOLDERS.iter().map(|p| format!("{p}{}", split_folder(t).1)));
                }
            }
        }
        for n in &new_ones {
            if !MINED_EXTS.contains(&split_ext(n).1.to_ascii_lowercase().as_str()) {
                continue;
            }
            let Ok(d) = f.archive.read_block(f.named[n], Some(n)) else { continue };
            for c in mentioned(&d[..d.len().min(16 << 20)]) {
                cand.extend(variants(&c));
                new_cited.insert(c);
            }
        }
        new_ones = f.try_names(&cand, true);
        let crossed = cross.pairs(f, &std::mem::take(&mut new_cited));
        new_ones.extend(f.try_names(&crossed, true));
        if new_ones.is_empty() {
            break;
        }
    }
    // The twins of every icon found, as long as they bring more.
    let mut images: Vec<String> = f.named.keys().filter(|n| IMAGE_EXTS.iter().any(|e| n.to_ascii_lowercase().ends_with(e))).cloned().collect();
    images.sort();
    let mut seen_images: HashSet<String> = HashSet::new();
    while !images.is_empty() && !f.nameless().is_empty() {
        if images.len() * ICON_PREFIXES.len() * ICON_FOLDERS.len() * 2 > TWINS_CAP {
            images.retain(|n| looks_like_icon(n));
        }
        let mut twins: Vec<String> = images.iter().flat_map(|n| icon_twins(n)).collect();
        twins.truncate(TWINS_CAP);
        seen_images.extend(images.iter().cloned());
        let gained = f.try_names(&twins, true);
        images = gained.into_iter().filter(|n| !seen_images.contains(n)).collect();
        images.sort();
    }
}

/// Every base name crossed with every folder, done a part at a time as
/// names come (the Doctor's `cross_pair`).
#[derive(Default)]
struct Cross {
    bases: Vec<String>,
    folders: Vec<String>,
    seen_bases: HashSet<String>,
    seen_folders: HashSet<String>,
}

impl Cross {
    /// The names in the hash table made of the new bases of `cited` and
    /// the new folders of the names found, with what came before; and
    /// `cited` with a trailing space or two.
    fn pairs(&mut self, f: &Finder, cited: &BTreeSet<String>) -> Vec<String> {
        let new_bases: Vec<String> = crossed_bases(cited.iter()).into_iter().filter(|b| !self.seen_bases.contains(&b.to_ascii_uppercase())).collect();
        let new_folders: Vec<String> = crossed_folders(f.named.keys()).into_iter().filter(|p| !self.seen_folders.contains(&p.to_ascii_uppercase())).collect();
        if new_bases.is_empty() && new_folders.is_empty() {
            return Vec::new();
        }
        self.seen_bases.extend(new_bases.iter().map(|b| b.to_ascii_uppercase()));
        self.seen_folders.extend(new_folders.iter().map(|p| p.to_ascii_uppercase()));
        let all_bases: Vec<String> = self.bases.iter().chain(&new_bases).cloned().collect();
        let mut out = scan(f, &all_bases, &new_folders);
        out.extend(scan(f, &new_bases, &self.folders));
        for c in cited.iter().filter(|c| !f.keys.contains(&key(c))) {
            let t = c.trim_end_matches(' ');
            if has_ext(t) {
                for s in [" ", "  "] {
                    let n = format!("{t}{s}");
                    if f.in_table(&n) {
                        out.push(n);
                    }
                }
            }
        }
        self.bases.extend(new_bases);
        self.folders.extend(new_folders);
        out
    }
}

/// `folders` × `bases` in the hash table (`CROSS_CAP` pairs at most).
fn scan(f: &Finder, bases: &[String], folders: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut done = 0;
    'all: for folder in folders {
        for b in bases {
            if done >= CROSS_CAP {
                break 'all;
            }
            let n = if folder.is_empty() { b.clone() } else { format!("{folder}\\{b}") };
            done += 1;
            if !f.keys.contains(&key(&n)) && f.in_table(&n) {
                out.push(n);
            }
        }
    }
    out
}

#[cfg(test)]
#[path = "names.test.rs"]
mod tests;
