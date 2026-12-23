# storm-rs

MPQ archives in Rust: a port of Ladislav Zezula's
[StormLib](https://github.com/ladislav-zezula/StormLib) — read, write,
compress (zlib, PKWARE, LZMA, Huffman, ADPCM), encrypt, patch (BSDIFF40);
plus what tools need over files as a whole, a game's layered files, safe
compaction and name recovery. The `storm` CLI is in `cli/`. Used by wc3-rs,
wc3-mcp, wc3-run and the rest.

## At a glance

- **Code:** `src/archive/` (`MpqArchive`, `MpqArchiveWriter`,
  `MpqArchiveBuilder`, `files` — listing/extracting for every front end,
  `Layers`, `compact`, `names::recover`), `src/compression/`,
  `src/crypto.rs` (`crypt_file_data`), `src/file/`, `src/verify.rs`;
  `cli/` (`storm-cli`: arguments and output only).
- **Build / test:** `cargo test` (real maps: `MAPS`,
  `real_maps_compact_to_the_same_files`). Examples: `create_archive`,
  `read_archive`, `modify_archive`, `patch_archive`, `dump_names`,
  `recover_names`.
- **Related:** Devo's Map Doctor (`../devos-map-doctor-main`, `doctor/mpq`)
  and Waric's Storm (`../Waric/common/mpq.c`) — the references for reading
  as the game.

## Rules

- **What the game reads, this reads, the way the game reads it** — no
  repairing an archive to read it. Each rule is checked against the
  Doctor's reader on a corpus (`examples/dump_names`: the same names by
  both, compared by MD5) and against Waric.
- **`extract` never writes outside its folder:** `extract_path` gives
  `None` for `..\evil.j`; the CLI skips and reports it.
- **Compaction is safe for maps** (`compact::compact_archive`, as
  `SFileCompactArchive`): bytes before the MPQ header (`HM3W`) kept; hash
  table entry for entry and block table index for index (so
  `(attributes)` stays right); data spans packed in block order (shared
  data stays shared, as in protected maps); no names needed — a
  `MPQ_FILE_KEY_V2` file is re-encrypted for its new place, its key from
  its name if known, else found from its data (sector offset table, a
  WAVE/EXE/XML start), else the archive is left as it was. A header's size
  is its version's (protected maps write anything there). Real maps read
  the same after it.
- An uncompressed encrypted file that isn't one unit is stored in sectors,
  each with its own key (`key + i`), as StormLib and the game do.

## Reference

- **Names:** `named_files()` — from the listfile, external listfiles
  (`add_external_listfile`), and `(listfile)`, `(attributes)`,
  `(signature)`; `find_files(masks)` by StormLib masks; `unnamed_count()`;
  `MpqArchiveBuilder::add_folder(dir)`.
- **`Layers`:** files as a game reads them: in each folder its archives in
  the given order (`WAR3_ARCHIVES`: War3.mpq, War3x.mpq, War3xLocal.mpq,
  War3Patch.mpq), each over the earlier, then the folder's loose files over
  them; a later folder over an earlier; names in any case on disk. `read`
  gives the topmost copy; `holders(name)` every layer that has it (lowest
  first), `read_in(layer, name)` each. `open_with_inner(.., inner)` puts
  an archive stored in them (a tileset's `C.mpq`) under each folder's last
  archive, as Game.dll does: the one in the highest archive below.
- **`MpqArchive::open_inner(name)`:** an archive stored whole (not
  compressed, not encrypted) as one of this one's files, opened where it
  lies (`open_at`), as Storm opens War3x.mpq's `C.mpq`.
- **CLI** (`cargo install --path cli`):

```text
storm info    <archive> [--json]                  header, tables, nameless count
storm list    <archive> [<mask>...] [-l] [--json] files sorted; -l sizes, flags
storm cat     <archive> <name>                    bytes to stdout
storm extract <archive> [<mask>...] [-o <dir>]    into <dir>
storm verify  <archive> [<mask>...] [--json]      CRC32 / MD5 from (attributes), sector CRCs
storm create  <archive> <dir>
storm add     <archive> <file> [<name>]
storm remove  <archive> <name>...
storm rename  <archive> <old> <new>
```

  Names use `\` (`/` works); masks `*` `?`, any case, whole name;
  `--listfile <file>` (repeatable) names files a protected map's missing
  `(listfile)` doesn't; exit 0 done, 1 failed, 2 wrong arguments.

## Status: what the Map Doctor reads, brought here

1. **Reading as the game** (`mpqread.py`, `mpqdoctor.py`,
   `sprotect_fix.py`):
   - [x] a file's hash entry: the probe chain to its first free entry, the
     last neutral entry of a name (`get_hash_entry`);
   - [ ] header at any 512-byte boundary, its size and table counts masked
     as the game does (`& 0x0FFFFFFF`), table positions wrapping at 32
     bits, block flags masked to what WC3 knows;
   - [ ] a stored size the game doesn't use (uncompressed files), a sector
     table ending before it;
   - [ ] sector compression as the game takes it: a sector as long as its
     size stored as is, chain masks (sparse after zlib or bzip2, sound
     ones), an imploded sector without a mask;
   - [ ] SProtect's scrambled tables;
   - [ ] an encrypted nameless file's key from its sector table or content
     (`detect_sector_keys`, `detect_content_key`).
2. [ ] **W3XE** (`w3xe.py`): Reforged campaign maps, the archive in
   AES-256-CCM under an xorshift32 layer.
3. [x] **Names** (`mpqnames.py`; `archive::names::recover`): a map without
   `(listfile)` — from what its files mention (text paths, model textures,
   an SLK's folder), variants (disabled-icon twins, numbered files,
   folders × names) and a shared list (wc3-rs gives the game's listfile),
   each checked by opening. On `../maps`' 16 maps: as few or fewer
   nameless than the Doctor, 5–20× faster; its `names/learned.txt` adds
   none. Written back by `MpqArchiveWriter::set_listfile`.
   A hash table with no place left for a file grows twice as big
   (`grow_hash_table`): files of no known name by the table laid down
   twice, each still found; a removed file's place is taken again.
4. [ ] **Writing** (`mpq_rebuild.py`, `mpqadd.py`, `mpqreplace.py`,
   `mpqpatch.py`, `mpq_recompress.py`): a clean archive of a set of files,
   add/replace (in place when they fit), many at once, best deflate
   (zopfli).
5. **A map's name in the game's list** (`hm3w_names.py`): `HM3W` [x] read
   (`MpqArchive::map_header`), [ ] written.
6. [ ] **Imports the editor drops or the game never loads**
   (`import_lint.py`): a `war3map.imp` lint in wc3-rs.

Left out (not read by the game, or not the game's): KK and xmload
containers (`kk_*.py`, `xm_*.py`), W3Protect's script strings
(`w3protect.py`), rebuilding archives whose tables the game can't read
(`carver.py`, `ntfs_undo.py`, `mpqdoctor.fix`), StormLib as a second
reader (`stormlib_dll.py`).
