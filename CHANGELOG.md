# Changelog

## 1.0.1 - 2026-12-16

### Changed
- Depend on the v1.0.0 release of ys-lnk-parser (`tag = "v1.0.0"`) instead of its main branch, so
  a project can pin both crates to releases and build ys-lnk-parser once. (@YamatoSecurity)

## 1.0.0 - 2026-12-16

### Changed
- License: ys-jump-lists-parser is now copyright Shirofune Security Co., Ltd. and released under the
  Reciprocal Public License 1.5 (RPL-1.5) instead of MIT OR Apache-2.0. Upstream's code stays under
  MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`). Every Rust file carries the copyright and the
  RPL License Notice; those changed from upstream also name it, with its copyright and license.
  (@YamatoSecurity)
- The crate is named after its repository, `ys-jump-lists-parser` (its library is still
  `jumplist`), version 1.0.0, by Florian Amette and Zach Mathis (@yamatosecurity), on Rust's 2024
  edition, and requires Rust 1.99. Links are read by ys-lnk-parser 1.0.0 (renamed from
  `sootmark-shell`). (@YamatoSecurity)

## 0.1.0 (ys-jump-lists-parser)

First version: the jump list and compound file code of sootmark-shell (Sootmark/shell), as
ys-lnk-parser 0.4.0 improved it, made its own crate (`ys-jump-lists`, library `jumplist`), with
links read by ys-lnk-parser. (@YamatoSecurity)

### Added
- `parse` and `JumpList`: either kind of jump list; `Options` (the code page of links' ANSI text).
- `automatic`: the `DestList` header (`Header`: pinned count, counter, last entry number,
  revision), each entry's checksum, score and property store, the `DestListPropertyStore` stream
  (`Automatic::properties`), streams no entry names with their links (`Automatic::unlisted`), the
  compound file's streams, `Destination::display_path` (shell namespace GUIDs named).
- `custom`: the class of objects that aren't links (`Category::other_objects`), the bytes after
  the last category (`Custom::trailing`) and the links left in them from an earlier version of the
  list (`Custom::leftover`).
- `appid`: application names by AppID, from an MIT-licensed table (714 IDs).
- `compound::is_compound`, `compound::same_name` and `CompoundFile::find_stream`.
- Tests on every automatic fixture against a reference parser (136 entries) and olefile, on lists built in the
  tests, and on damaged lists.

### Changed
- `Destination::access_count` is `interaction_count`; `Automatic::version` is `Automatic::version()`
  (from `header`).
- From `DestList` version 2 on, entries run to the end of the stream (zeros are padding); a header count that disagrees is a problem.
- A custom category whose footer is missing, or with an entry that isn't a link, is kept.

### Fixed
- A compound file that ends inside its last sector (as Windows 11 writes them) lost the streams
  ending there: the jump list read no entries.
- An entry's property store was assumed empty, so an entry with one shifted every later entry.
- A host name stored in UTF-16 was cut after its first character.
- Stream names are matched without regard to case, as compound files compare them, in
  `CompoundFile::stream` too: an entry whose stream is named `A` for entry `a`
  read no link, and `stream("destlist")` found no `DestList`.
- An entry whose stream is missing, and a stream the file cuts short, are problems.
