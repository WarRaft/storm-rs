# storm-rs

A Rust port of [StormLib](https://github.com/ladislav-zezula/StormLib) — a library for reading and writing MPQ (MoPaQ) archives, used by Blizzard Entertainment games.

## Features

- **Read & Write**: Full support for creating, reading, and modifying MPQ archives.
- **Compression**: Supports ZLIB, PKWARE (Implode), LZMA, Huffman, and ADPCM compression.
- **Encryption**: Supports file encryption and decryption.
- **Patching**: Support for incremental patching (BSDIFF40).
- **Standard Compliance**: Compatible with standard MPQ tools and specifications.

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
storm-rs = { git = "https://github.com/WarRaft/storm-rs" }
```

## Usage

### Reading an Archive

```rust
use storm_rs::MpqArchive;

let archive = MpqArchive::open("archive.mpq")?;
if archive.has_file("file.txt") {
    let content = archive.read_file("file.txt")?;
    println!("Content: {:?}", String::from_utf8_lossy(&content));
}
```

### Creating an Archive

```rust
use storm_rs::{MpqArchiveWriter, MpqCreateOptions, AddFileOptions, create_archive};

// Create empty archive
create_archive("new.mpq", &MpqCreateOptions::v1())?;

// Add files
let mut writer = MpqArchiveWriter::open("new.mpq")?;
writer.add_file("hello.txt", b"Hello World", &AddFileOptions::default())?;
writer.finish()?;
```

### Tools: listing, extracting, building from a folder

`storm_rs::archive::files` holds what a tool needs over the files as a
whole, so the CLI and other front ends (an MCP server) share it:

```rust
use storm_rs::archive::{MpqArchive, extract_path};

let mut map = MpqArchive::open("map.w3x")?;
map.add_external_listfile("listfile.txt")?; // a map without (listfile)
for file in map.find_files(&["war3map.*", "Units/*.txt"]) {
    // `None` for a name like `..\evil.j`, which would leave the folder.
    if let Some(path) = extract_path("out".as_ref(), &file.name) {
        map.extract_file(&file.name, path)?;
    }
}
println!("{} files have no known name", map.unnamed_count());
```

`named_files()` lists the files with a known name (from the listfile, an
external one, and the archive's own `(listfile)`, `(attributes)`,
`(signature)`); `find_files(masks)` filters them by StormLib masks;
`MpqArchiveBuilder::add_folder(dir)` adds every file under a folder.

### Layers: a game's files

`archive::Layers` reads files the way a game does, from archives and
folders laid over each other: in each folder its archives in a given
order, each over the ones before, then the folder's own files over them;
a later folder over an earlier one. Names match in any case on disk.

```rust
use storm_rs::archive::{Layers, WAR3_ARCHIVES};

// War3.mpq, War3x.mpq, War3xLocal.mpq, War3Patch.mpq, then loose files.
let (game, errors) = Layers::open(&["C:/Games/Warcraft III".into()], &WAR3_ARCHIVES);
let (bytes, from) = game.read("Units\\UnitData.slk").unwrap();
```

`read` gives the topmost copy. A caller that needs more than that (a file
and the changes later layers make to it) asks `holders(name)` for every
layer that has it, lowest first, and reads each copy with
`read_in(layer, name)`.

### Compacting

`archive::compact::compact_archive(path)` gives back the space of files
replaced or removed, as StormLib's `SFileCompactArchive`, and safely for
maps: what's before the MPQ header (a map's `HM3W`) is kept; the hash
table entry for entry and the block table index for index (so
`(attributes)` stays right); the data spans the blocks cover packed in
their order (blocks sharing data, as protected maps' do, keep sharing
it); no names needed: a file encrypted with a key of its place
(`MPQ_FILE_KEY_V2`) is encrypted again for its new place, its key from
its name if known, else found from its data (the sector offset table, a
WAVE/EXE/XML start), or the archive is left as it was. A header's size is
its version's (protected maps write anything there). Real maps
(`MAPS`, `real_maps_compact_to_the_same_files`) read the same after it.

An uncompressed encrypted file that isn't one unit is in sectors, each
encrypted with its own key (`key + i`), as StormLib and the game store
it (`crypto::crypt_file_data`).

## Command line

The workspace's `cli` crate is the `storm` command, built on the library:

```sh
cargo install --path cli        # or: cargo run -p storm-cli -- <command> ...
```

```text
storm info    <archive> [--json]                  the header, the tables, how many files have no name
storm list    <archive> [<mask>...] [-l] [--json] the files, sorted; -l: sizes and flags
storm cat     <archive> <name>                    a file's bytes to stdout
storm extract <archive> [<mask>...] [-o <dir>]    files into <dir>, folders from the names
storm verify  <archive> [<mask>...] [--json]      CRC32 / MD5 from (attributes), sector CRCs
storm create  <archive> <dir>                     a new archive of every file under <dir>
storm add     <archive> <file> [<name>]           add or replace a file
storm remove  <archive> <name>...                 remove files
storm rename  <archive> <old> <new>               rename a file
```

- Names inside an archive use `\` (`Units\HumanUnitFunc.txt`); `/` works
  too. Masks are StormLib's: `*` and `?`, any case, over the whole name.
- `--listfile <file>` (repeatable) gives names to an archive's files that
  its own `(listfile)` doesn't: protected maps have none.
- `--json` prints one JSON document, for tools.
- Exit codes: 0 done, 1 failed (a bad file in `verify`, a file that
  couldn't be extracted), 2 wrong arguments.
- `extract` never writes outside its folder: a name like `..\x` is
  skipped and reported.

## Layout

- the repository root is the library, `storm-rs`;
- `cli/` is `storm-cli`, the `storm` command: arguments and output only;
  what the commands do is the library's (`archive::files`).

## Examples

Check the `examples/` directory for more comprehensive usage:

- `create_archive.rs`: Creating archives and adding files.
- `read_archive.rs`: Reading and extracting files.
- `modify_archive.rs`: Renaming, deleting, and updating files.
- `patch_archive.rs`: Applying incremental patches.

Run examples with:

```bash
cargo run --example create_archive
```

## Acknowledgments

This project is a Rust port of [StormLib](https://github.com/ladislav-zezula/StormLib), originally developed by **Ladislav Zezula**. Without his extensive work on documenting and implementing the MPQ format, this project would not be possible.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Roadmap: what Devo's Map Doctor reads

[Devo's Map Doctor](https://github.com/devoltzz/devos-map-doctor)'s
`doctor/mpq` reads protected maps as the game does, finds their files'
names and writes archives. Everything of it the game itself does comes
here, by one rule: **what the game reads, this reads, the way the game
reads it** (no repairing an archive to read it). Each rule is checked
against the Doctor's reader on a corpus of maps (`examples/dump_names`:
the same names read by both, compared by MD5) and against Waric's Storm
(`../Waric/common/mpq.c`).

1. **Reading as the game** (`mpqread.py`, what `mpqdoctor.py` and
   `sprotect_fix.py` know of protectors' tricks):
   - [x] a file's hash entry: the probe chain to its first free entry,
     the last neutral entry of a name (`get_hash_entry`);
   - [ ] the header found at any 512-byte boundary, its size and the
     tables' counts as the game masks them (`& 0x0FFFFFFF`), table
     positions wrapping at 32 bits, block flags masked to what Warcraft
     III knows;
   - [ ] a file's stored size the game doesn't use (uncompressed files),
     a sector table ending before it (the slack not read);
   - [ ] sector compression as the game takes it: a sector as long as
     its size stored as it is, the masks of chains (sparse after zlib or
     bzip2, the sound ones), an imploded sector without a mask;
   - [ ] SProtect's scrambled tables;
   - [ ] the key of an encrypted file without a name, from its sector
     table or its content (`detect_sector_keys`, `detect_content_key`).
2. **W3XE** (`w3xe.py`): the Reforged campaigns' maps, the whole archive
   in AES-256-CCM under an xorshift32 layer, read as the game reads them.
3. [x] **Names** (`mpqnames.py`; `archive::names::recover`): the names of a map without
   a `(listfile)`, from what its files mention (paths in text, a model's
   textures, an SLK's folder), their variants (a disabled icon's twin,
   numbered files, folders crossed with names) and a shared list of names
   (the caller's: wc3-rs gives the game's listfile), each checked by the
   file it opens. On the 16 maps of `../maps` it leaves as many files
   nameless as the Doctor or fewer, 5 to 20 times faster
   (`examples/recover_names`); the Doctor's `names/learned.txt` adds none
   there. Written back with `MpqArchiveWriter::set_listfile`.
4. **Writing** (`mpq_rebuild.py`, `mpqadd.py`, `mpqreplace.py`,
   `mpqpatch.py`, `mpq_recompress.py`): a clean archive of a set of
   files, files added and replaced (in place when they fit), many at once,
   sectors compressed with the best deflate (zopfli).
5. **A map's name in the game's list** (`hm3w_names.py`): the `HM3W`
   header [x] read (`MpqArchive::map_header`), [ ] written.
6. **Imports the editor drops or the game never loads** (`import_lint.py`):
   a lint of `war3map.imp` (in wc3-rs).

Left out, as the game doesn't read them or they aren't the game's: the
KK and xmload platforms' containers (`kk_*.py`, `xm_*.py`), W3Protect's
script strings (`w3protect.py`), rebuilding an archive whose tables the
game can't read (`carver.py`, `ntfs_undo.py`, `mpqdoctor.fix`), and
StormLib as a second reader (`stormlib_dll.py`).
