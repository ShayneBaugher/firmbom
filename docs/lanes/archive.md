# Lane notes: archive (unpack/archive)

## 1. Split and multi-part archives (`handlers/arc_split.py`)

**Opened.** `X.001 X.002 ...`, `X.part-aa ...`, `X.<archive ext>.aa ...` (byte concatenation) and spanned zip
`X.z01 ... X.zip` (central directory rewritten to absolute offsets, disk numbers zero; the 4-byte spanning marker at
the start of the first disk is dropped). Verified: the joined 7z, tar.gz and zip are opened by the ordinary handlers and
their members hash-compared with the payloads the sets were cut from (parts made by `7z -v`, `split`, `zip -s`).

**Named, closed.** Zip64 spanned sets (warning, not joined; not verified: no sample could be built small enough).
A set with a missing part (`missing part 2`) is reported and never joined. Old RAR volumes (`.r00`, `.partNN.rar`):
the RAR handler already follows them from disk; concatenation does not make a RAR, so they are untouched.

**How the parts are found.** A handler sees only its own blob. Two entry points:

* `ArcSplit` (handler): when the first part is read from disk under its real name (`firmbom scan acme.7z.001`), the
  siblings in the same directory are found and the joined archive is emitted as a member.
* `arc_split.join_entries(entries, blob_path, store)`: for containers whose members are parts (an unpacked vendor
  release, `scan_dir`). **Needs a 3-line engine hook** (lane salvage owns `engine.py`): call it in
  `Extractor._attach` (or just before) and append the returned entries; see `_JoiningExtractor` in
  `tests/test_arc_split.py` for the exact wiring, which opens split zip, 7z, tar.gz sets end to end via `scan_dir`.
  The same hook point would let the RAR handler find volumes inside extracted trees (today only from disk).

The result of a join is checked by the format that opens it (zip CRC, 7z CRC, gzip trailer), not by the joiner.

## 2a. Android backup (`handlers/arc_androidbackup.py`)

**Opened** (unencrypted, versions 1-5, compressed or not): the zlib stream is read to its end (Adler-32 verified), the
tar is emitted and opened by the tar handler. **Named, closed**: `AES-256` backups (version, PBKDF2 rounds in the
warning; the password is not known). Verified on a backup made by android-backup-extractor 1.2.0 (independent
implementation): the extracted tar is byte-identical to the one packed. Not verified on a backup produced by a phone.
