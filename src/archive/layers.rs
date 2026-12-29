//! Files from archives and folders laid over each other, the way a game
//! reads its data: each folder's archives in a given order, each over the
//! ones before, then the folder itself over them; a later folder over an
//! earlier one. Warcraft III, for one, opens `War3.mpq`, `War3x.mpq`,
//! `War3xLocal.mpq`, `War3Patch.mpq`, and a loose file in its folder wins
//! over all of them.
//!
//! More layers go on top with [`Layers::push`]: a folder, an archive (a
//! map), or a single file (under its own name: a `(listfile)` naming a
//! map's files below it), each over everything before it; a map's files
//! over the game's, the way the game loads a map.
//!
//! Names ([`Layers::names`]) are what each layer has, and what every
//! `(listfile)` among them names: an archive's own, a folder's, a file's.
//!
//! A file is named the way an archive names it, `Units\UnitData.slk`; `/`
//! works too, and on disk any case matches.

use std::path::{Path, PathBuf};

use super::MpqArchive;

/// Warcraft III's archives, in the order it opens them: each over the
/// ones before. [`Layers::open`] them from a game folder.
pub const WAR3_ARCHIVES: [&str; 4] = ["War3.mpq", "War3x.mpq", "War3xLocal.mpq", "War3Patch.mpq"];

/// Files of another kind of store, laid over the rest as an archive is
/// ([`Layers::push_store`]): a game's CASC storage, say. Names come as
/// [`Layers`] takes them, `\`-separated, any case.
pub trait Store: std::fmt::Debug + Send + Sync {
    /// Where it has `name`, if it does.
    fn find(&self, name: &str) -> Option<Source>;
    /// `name`'s bytes, if it has them and they read.
    fn read(&self, name: &str) -> Option<Vec<u8>>;
    /// The names it has, as [`Layers`] takes them; none when it can't
    /// say.
    fn names(&self) -> Vec<String> {
        Vec::new()
    }
    /// Every copy it has of `name`, lowest first, where it keeps several
    /// over each other (a game's mods: its locale's over its own); the one
    /// [`read`](Self::read) gives, by itself, by default.
    fn copies(&self, name: &str) -> Vec<Vec<u8>> {
        self.read(name).into_iter().collect()
    }
}

/// One place a file can come from.
#[derive(Debug)]
enum Layer {
    Archive(Box<MpqArchive>),
    Folder(PathBuf),
    /// One file, under its own name.
    File(PathBuf),
    Store(Box<dyn Store>),
}

/// Where a file was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// In this archive (one inside another: `War3x.mpq/C.mpq`).
    Archive(PathBuf),
    /// This file on disk.
    File(PathBuf),
    /// In the store at this path (a game's CASC storage), under this name.
    Storage(PathBuf, String),
}

/// Archives and folders over each other: see the module docs.
#[derive(Debug, Default)]
pub struct Layers {
    /// Lowest first; a lookup walks them from the top.
    layers: Vec<Layer>,
}

impl Layers {
    /// Opens `folders`, lowest first: in each, the archives named
    /// `archives` (in that order, matched in any case), then the folder.
    /// Never fails: an archive that can't be opened is left out and
    /// reported (`path: error`), and the rest still apply. A folder that
    /// doesn't exist adds nothing.
    pub fn open(folders: &[PathBuf], archives: &[&str]) -> (Layers, Vec<String>) {
        Layers::open_with_inner(folders, archives, None)
    }

    /// [`open`](Self::open), with `inner` (an archive stored in one of
    /// them: a tileset's `C.mpq`) right under each folder's last archive:
    /// as Game.dll opens `%c.mpq` (priority 6, War3Patch.mpq's 8, War3.mpq
    /// and War3x.mpq's 2 and 3), the one Storm finds, in the highest
    /// archive below that has it, opened where it lies.
    pub fn open_with_inner(folders: &[PathBuf], archives: &[&str], inner: Option<&str>) -> (Layers, Vec<String>) {
        let mut out = Layers::default();
        let mut errors = Vec::new();
        for folder in folders {
            let first = out.layers.len();
            for (i, name) in archives.iter().enumerate() {
                if let Some(inner) = inner.filter(|_| i + 1 == archives.len()) {
                    let holder = out.layers[first..].iter().rev().find_map(|l| match l {
                        Layer::Archive(a) if a.has_file(inner) => Some(a),
                        _ => None,
                    });
                    match holder.map(|a| (a.path.clone(), a.open_inner(inner))) {
                        Some((_, Ok(archive))) => out.layers.push(Layer::Archive(Box::new(archive))),
                        Some((path, Err(e))) => errors.push(format!("{path}: {inner}: {e}")),
                        None => {}
                    }
                }
                let Some(path) = find_entry(folder, name) else { continue };
                if !path.is_file() {
                    continue;
                }
                match MpqArchive::open(&path) {
                    Ok(archive) => out.layers.push(Layer::Archive(Box::new(archive))),
                    Err(e) => errors.push(format!("{}: {e}", path.display())),
                }
            }
            if folder.is_dir() {
                out.layers.push(Layer::Folder(folder.clone()));
            }
        }
        (out, errors)
    }

    /// Puts `path` on top of the layers: a folder as it is, an archive (a
    /// map: `.w3x`, `.w3m`, `.mpq`) opened, any other file as itself,
    /// under its own name. Fails, adding nothing, when it isn't there or
    /// the archive can't be opened.
    pub fn push(&mut self, path: &Path) -> Result<(), String> {
        if path.is_dir() {
            self.layers.push(Layer::Folder(path.to_path_buf()));
            return Ok(());
        }
        if !path.is_file() {
            return Err(format!("{}: no such folder or file", path.display()));
        }
        let archive_ext = path.extension().and_then(|e| e.to_str()).is_some_and(|e| ["w3x", "w3m", "mpq", "w3n"].iter().any(|a| e.eq_ignore_ascii_case(a)));
        if !archive_ext {
            self.layers.push(Layer::File(path.to_path_buf()));
            return Ok(());
        }
        let archive = MpqArchive::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        self.layers.push(Layer::Archive(Box::new(archive)));
        Ok(())
    }

    /// Opens the archive at `path` anew where it's among the layers: it was
    /// written over, and its files lie elsewhere now. Fails, leaving the
    /// layer as it was, when it can't be opened.
    pub fn reopen(&mut self, path: &Path) -> Result<(), String> {
        for layer in &mut self.layers {
            if let Layer::Archive(a) = layer
                && Path::new(&a.path) == path
            {
                **a = MpqArchive::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
        Ok(())
    }

    /// Puts `files` on top of the layers.
    pub fn push_store(&mut self, store: Box<dyn Store>) {
        self.layers.push(Layer::Store(store));
    }

    /// Puts `other`'s layers on top of these, in their order.
    pub fn extend(&mut self, other: Layers) {
        self.layers.extend(other.layers);
    }

    /// Whether nothing was opened.
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// How many layers there are (what [`holders`](Self::holders) counts).
    pub fn len(&self) -> usize {
        self.layers.len()
    }

    /// Where `name` comes from: the topmost layer that has it.
    pub fn find(&self, name: &str) -> Option<Source> {
        let name = clean_name(name)?;
        self.layers.iter().rev().find_map(|layer| layer.find(&name))
    }

    /// The contents of `name` from the topmost layer that has it, and
    /// where it came from. A layer that has the file but can't read it is
    /// skipped, so the layer below it answers.
    pub fn read(&self, name: &str) -> Option<(Vec<u8>, Source)> {
        let name = clean_name(name)?;
        self.layers.iter().rev().find_map(|layer| layer.read(&name))
    }

    /// Every file's name the layers know, `\`-separated, sorted, each
    /// once (in any case: the topmost layer's spelling): an archive's by
    /// its listfile, a folder's by walking it, a store's by what it says.
    pub fn names(&self) -> Vec<String> {
        let mut seen = std::collections::HashMap::new();
        for layer in self.layers.iter().rev() {
            let names = match layer {
                Layer::Archive(a) => a.list_files(),
                Layer::Folder(dir) => walk(dir),
                Layer::File(path) => file_name(path).into_iter().collect(),
                Layer::Store(f) => f.names(),
            };
            for n in names {
                seen.entry(n.to_ascii_lowercase()).or_insert(n);
            }
        }
        // What every `(listfile)` names, each layer's copy: a map's files
        // a listfile beside it knows that its own doesn't.
        for i in self.holders(LISTFILE) {
            for bytes in self.copies_in(i, LISTFILE) {
                for n in String::from_utf8_lossy(&bytes).lines().filter_map(|l| clean_name(l.trim())) {
                    seen.entry(n.to_ascii_lowercase()).or_insert(n);
                }
            }
        }
        let mut out: Vec<String> = seen.into_values().collect();
        out.sort_by_key(|n| n.to_ascii_lowercase());
        out
    }

    /// Every layer that has `name`, lowest first, by its place in the
    /// stack (for [`read_in`](Self::read_in)). For a caller that reads
    /// more than the topmost copy: a file and the changes to it that
    /// layers add, say.
    pub fn holders(&self, name: &str) -> Vec<usize> {
        let Some(name) = clean_name(name) else { return Vec::new() };
        (0..self.layers.len()).filter(|&i| self.layers[i].find(&name).is_some()).collect()
    }

    /// Every copy of `name` layer `layer` has, lowest first: a store's
    /// copies over each other ([`Store::copies`]), else its one.
    pub fn copies_in(&self, layer: usize, name: &str) -> Vec<Vec<u8>> {
        let Some(name) = clean_name(name) else { return Vec::new() };
        match self.layers.get(layer) {
            Some(Layer::Store(f)) => f.copies(&name),
            Some(l) => l.read(&name).map(|(b, _)| b).into_iter().collect(),
            None => Vec::new(),
        }
    }

    /// The contents of `name` from layer `layer` alone (a place
    /// [`holders`](Self::holders) gives), and where it came from.
    pub fn read_in(&self, layer: usize, name: &str) -> Option<(Vec<u8>, Source)> {
        self.layers.get(layer)?.read(&clean_name(name)?)
    }
}

impl Layer {
    /// Where this layer has `name` (a clean name), if it does.
    fn find(&self, name: &str) -> Option<Source> {
        match self {
            Layer::Archive(a) => a.has_file(name).then(|| Source::Archive(a.place())),
            Layer::Folder(dir) => find_file(dir, name).map(Source::File),
            Layer::File(path) => file_name(path).filter(|n| n.eq_ignore_ascii_case(name)).map(|_| Source::File(path.clone())),
            Layer::Store(f) => f.find(name),
        }
    }

    /// This layer's `name` (a clean name), if it has it and it reads.
    fn read(&self, name: &str) -> Option<(Vec<u8>, Source)> {
        match self {
            Layer::Archive(a) => {
                if !a.has_file(name) {
                    return None;
                }
                let data = a.read_file(name).ok()?;
                Some((data, Source::Archive(a.place())))
            }
            Layer::Folder(dir) => {
                let path = find_file(dir, name)?;
                let data = std::fs::read(&path).ok()?;
                Some((data, Source::File(path)))
            }
            Layer::File(path) => {
                file_name(path).filter(|n| n.eq_ignore_ascii_case(name))?;
                Some((std::fs::read(path).ok()?, Source::File(path.clone())))
            }
            Layer::Store(f) => {
                let source = f.find(name)?;
                Some((f.read(name)?, source))
            }
        }
    }
}

/// An archive's list of its files' names.
const LISTFILE: &str = "(listfile)";

/// A file layer's name: the file's own.
fn file_name(path: &Path) -> Option<String> {
    path.file_name().map(|n| n.to_string_lossy().into_owned())
}

/// The files under `dir`, `\`-separated from it.
fn walk(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((path, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else { continue };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let full = if prefix.is_empty() { name.clone() } else { format!("{prefix}\\{name}") };
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push((e.path(), full)),
                Ok(t) if t.is_file() => out.push(full),
                _ => {}
            }
        }
    }
    out
}

/// `name` as an archive names it: `\`-separated, without empty, `.` or
/// `..` parts. `None` when nothing is left or it tries to climb out.
fn clean_name(name: &str) -> Option<String> {
    let mut parts = Vec::new();
    for part in name.split(['\\', '/']) {
        match part {
            "" | "." => {}
            ".." => return None,
            p => parts.push(p),
        }
    }
    (!parts.is_empty()).then(|| parts.join("\\"))
}

/// The file `name` (`\`-separated) under `dir`, matching each part in
/// any case.
fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    let mut path = dir.to_path_buf();
    for part in name.split('\\') {
        path = find_entry(&path, part)?;
    }
    path.is_file().then_some(path)
}

/// The entry `name` of `dir`, under its name on disk: that exact name, or
/// else the entry whose name matches it in any case. Read from the folder,
/// not checked with `exists`, which on a case-insensitive disk would say
/// yes under the name asked for.
pub fn find_entry(dir: &Path, name: &str) -> Option<PathBuf> {
    let names: Vec<std::ffi::OsString> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.file_name())
        .collect();
    let found = names
        .iter()
        .find(|n| n.to_str() == Some(name))
        .or_else(|| names.iter().find(|n| n.to_str().is_some_and(|n| n.eq_ignore_ascii_case(name))))?;
    Some(dir.join(found))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::MpqArchiveBuilder;

    #[test]
    fn layers_stack_and_a_folder_wins() {
        let dir = std::env::temp_dir().join(format!("storm-layers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let game = dir.join("game");
        std::fs::create_dir_all(game.join("Units")).unwrap();
        MpqArchiveBuilder::new(game.join("base.mpq"))
            .add_file("a.txt", b"base".to_vec())
            .add_file("Units\\b.txt", b"base".to_vec())
            .build()
            .unwrap();
        MpqArchiveBuilder::new(game.join("PATCH.mpq"))
            .add_file("a.txt", b"patch".to_vec())
            .build()
            .unwrap();
        std::fs::write(game.join("Units").join("b.txt"), "loose").unwrap();
        let (layers, errors) = Layers::open(std::slice::from_ref(&game), &["base.mpq", "patch.mpq", "missing.mpq"]);
        assert!(errors.is_empty(), "{errors:?}");
        let text = |n: &str| layers.read(n).map(|(d, _)| String::from_utf8(d).unwrap());
        assert_eq!(text("a.txt").as_deref(), Some("patch"));
        assert_eq!(text("units/B.TXT").as_deref(), Some("loose"));
        assert_eq!(layers.find("Units/b.txt"), Some(Source::File(game.join("Units").join("b.txt"))));
        assert_eq!(text("..\\a.txt"), None);
        assert_eq!(text("nope.txt"), None);
        // Each copy, by its layer: base.mpq, PATCH.mpq, the folder.
        assert_eq!(layers.holders("A.TXT"), vec![0, 1]);
        assert_eq!(layers.holders("units\\b.txt"), vec![0, 2]);
        assert!(layers.holders("nope.txt").is_empty());
        let copy = |i: usize, n: &str| layers.read_in(i, n).map(|(d, _)| String::from_utf8(d).unwrap());
        assert_eq!(copy(0, "a.txt").as_deref(), Some("base"));
        assert_eq!(copy(0, "Units/b.txt").as_deref(), Some("base"));
        assert_eq!(copy(2, "Units/b.txt").as_deref(), Some("loose"));
        assert_eq!(copy(2, "a.txt"), None);
        assert_eq!(copy(9, "a.txt"), None);
        assert!(Layers::open(&[dir.join("none")], &["base.mpq"]).0.is_empty());
    }

    #[test]
    fn pushed_roots_go_on_top() {
        let dir = std::env::temp_dir().join(format!("storm-layers-roots-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let game = dir.join("game");
        let root = dir.join("root");
        std::fs::create_dir_all(&game).unwrap();
        std::fs::create_dir_all(root.join("UI")).unwrap();
        std::fs::write(game.join("a.txt"), "game").unwrap();
        std::fs::write(game.join("b.txt"), "game").unwrap();
        std::fs::write(game.join("c.txt"), "game").unwrap();
        MpqArchiveBuilder::new(dir.join("Map.w3x"))
            .add_file("a.txt", b"map".to_vec())
            .add_file("b.txt", b"map".to_vec())
            .build()
            .unwrap();
        std::fs::write(root.join("B.TXT"), "root").unwrap();
        let (mut layers, _) = Layers::open(std::slice::from_ref(&game), &[]);
        layers.push(&dir.join("Map.w3x")).unwrap();
        layers.push(&root).unwrap();
        let text = |n: &str| layers.read(n).map(|(d, _)| String::from_utf8(d).unwrap());
        assert_eq!(text("a.txt").as_deref(), Some("map"));
        assert_eq!(text("b.txt").as_deref(), Some("root"));
        assert_eq!(text("C.txt").as_deref(), Some("game"));
        assert_eq!(layers.find("a.txt"), Some(Source::Archive(dir.join("Map.w3x"))));
        assert!(layers.push(&dir.join("none")).unwrap_err().contains("no such folder"));
        std::fs::write(dir.join("junk.w3x"), "no").unwrap();
        assert!(layers.push(&dir.join("junk.w3x")).is_err());
    }

    /// A file pushed is a layer of itself, under its name; what every
    /// `(listfile)` names is among the names.
    #[test]
    fn a_file_a_layer_and_every_listfile_named() {
        let dir = std::env::temp_dir().join(format!("storm-layers-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("root")).unwrap();
        MpqArchiveBuilder::new(dir.join("map.w3x")).add_file("a.txt", b"map".to_vec()).build().unwrap();
        std::fs::write(dir.join("(listfile)"), "Units\\hidden.mdx\r\nwar3map.j\r\n").unwrap();
        std::fs::write(dir.join("root").join("(listfile)"), "Doodads/x.mdx\n").unwrap();
        let mut layers = Layers::default();
        layers.push(&dir.join("map.w3x")).unwrap();
        layers.push(&dir.join("(listfile)")).unwrap();
        layers.push(&dir.join("root")).unwrap();
        assert_eq!(layers.find("(LISTFILE)"), Some(Source::File(dir.join("root").join("(listfile)"))));
        assert_eq!(layers.holders("(listfile)"), vec![0, 1, 2]);
        assert_eq!(layers.read_in(1, "(listfile)").unwrap().1, Source::File(dir.join("(listfile)")));
        let names = layers.names();
        for n in ["a.txt", "Units\\hidden.mdx", "war3map.j", "Doodads\\x.mdx"] {
            assert!(names.iter().any(|m| m == n), "{n} in {names:?}");
        }
        std::fs::write(dir.join("notes.txt"), "x").unwrap();
        layers.push(&dir.join("notes.txt")).unwrap();
        assert_eq!(layers.read("NOTES.TXT").unwrap().0, b"x");
        assert_eq!(layers.read("root\\notes.txt"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store of another kind over a folder: it wins where it has a file.
    #[test]
    fn a_store_laid_over_the_rest() {
        #[derive(Debug)]
        struct One;
        impl Store for One {
            fn find(&self, name: &str) -> Option<Source> {
                (name.eq_ignore_ascii_case("Units\\a.txt")).then(|| Source::Storage(PathBuf::from("/store"), "a".into()))
            }
            fn read(&self, name: &str) -> Option<Vec<u8>> {
                self.find(name).map(|_| b"store".to_vec())
            }
        }
        let dir = std::env::temp_dir().join(format!("storm-layers-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Units")).unwrap();
        std::fs::write(dir.join("Units").join("a.txt"), b"folder").unwrap();
        std::fs::write(dir.join("Units").join("b.txt"), b"folder b").unwrap();
        let (mut layers, _) = Layers::open(std::slice::from_ref(&dir), &[]);
        layers.push_store(Box::new(One));
        assert_eq!(layers.read("units/a.txt").unwrap(), (b"store".to_vec(), Source::Storage(PathBuf::from("/store"), "a".into())));
        assert_eq!(layers.read("Units\\b.txt").unwrap().0, b"folder b");
        assert_eq!(layers.holders("Units/a.txt"), vec![0, 1]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A store's copies of a file, lowest first; a folder's one.
    #[test]
    fn every_copy_a_store_keeps() {
        #[derive(Debug)]
        struct Two;
        impl Store for Two {
            fn find(&self, _: &str) -> Option<Source> {
                Some(Source::Storage(PathBuf::from("/store"), "a".into()))
            }
            fn read(&self, _: &str) -> Option<Vec<u8>> {
                Some(b"top".to_vec())
            }
            fn copies(&self, _: &str) -> Vec<Vec<u8>> {
                vec![b"base".to_vec(), b"top".to_vec()]
            }
        }
        let dir = std::env::temp_dir().join(format!("storm-layers-copies-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"folder").unwrap();
        let (mut layers, _) = Layers::open(std::slice::from_ref(&dir), &[]);
        layers.push_store(Box::new(Two));
        assert_eq!(layers.copies_in(0, "a.txt"), [b"folder".to_vec()]);
        assert_eq!(layers.copies_in(1, "a.txt"), [b"base".to_vec(), b"top".to_vec()]);
        assert!(layers.copies_in(2, "a.txt").is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Every name: a folder's walked, a store's as it says, each once.
    #[test]
    fn every_name_of_every_layer_once() {
        #[derive(Debug)]
        struct Named;
        impl Store for Named {
            fn find(&self, _: &str) -> Option<Source> {
                None
            }
            fn read(&self, _: &str) -> Option<Vec<u8>> {
                None
            }
            fn names(&self) -> Vec<String> {
                vec!["UNITS\\A.txt".into(), "Sound\\c.wav".into()]
            }
        }
        let dir = std::env::temp_dir().join(format!("storm-layers-names-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Units")).unwrap();
        std::fs::write(dir.join("Units").join("a.txt"), b"a").unwrap();
        std::fs::write(dir.join("Units").join("b.txt"), b"b").unwrap();
        let (mut layers, _) = Layers::open(std::slice::from_ref(&dir), &[]);
        layers.push_store(Box::new(Named));
        assert_eq!(layers.names(), ["Sound\\c.wav", "UNITS\\A.txt", "Units\\b.txt"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}