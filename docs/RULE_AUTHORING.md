# Writing detection rules

firmbom identifies components from rules kept in data, never in code. There are two rule languages:

| Kind | Where | Best for |
|---|---|---|
| Signature entries | `src/firmbom/data/signatures/<letter>.json` | version banners, split banners, release-key tables, defined symbols, presence markers |
| YARA rules | `src/firmbom/data/rules/*.yar`, a pack, or `--yara-rules` | anything YARA's conditions express better (counts, offsets, `elf`/`pe` modules) |

Both lead to the same place: a hit is a sighting, and everything after detection (labeling, CPE and PURL,
vulnerability matching) treats them alike. YARA specifics, meta fields and the precision gate are in
[YARA_RULES.md](YARA_RULES.md).

## A signature entry

An entry goes in the shard named after the first letter of its id (`data/signatures/l.json` for `libfoo`;
ids that start with a digit go in `0-9.json`), one entry per line, appended at the end of the shard.
`python tools/signature_shards.py --format` rewrites a shard in that form.

Keep product identities, aliases, release keys and patterns in the data file. A detector implements the
matching primitive, never a product.

- **Identity**: a stable `id` (never reused; a rename uses `superseded_by`), `name`, `supplier`, `cpe`
  (vendor:product), `purl_type`, `type`, `category`, `origin`, `license`. Copy the shape of the nearest
  existing entry.
- **Matching**:
  - `patterns`: the product's own version banner;
  - `near_patterns` with `near_window`: a banner the program assembles from adjacent strings (GNU tools);
  - `anchors`: distinctive corroboration that must appear too;
  - `markers` with `markers_min`: presence identifiers and messages (imported symbol names never count);
  - `exports` with `exports_min`, or `export_pattern`: the API the library *defines*;
  - `namespaces` with `namespaces_min`: the C++ namespaces a header-only library's code defines (`asio`), counted
    over global and weak definitions;
  - `version_keys`: release keys mapped through a reviewed table (SQLite's source id → 3.24.0);
  - `version_formats`: how a release is spelled when it is not plain dotted numbers.
- **Context**: `file_hints`, `hint_files`, `hint_patterns` (where the component is expected), `members` (the files
  a project installs), `variant_of` (a fork and its parent).
- **Evidence channels stay apart.** A banner quoted by a client, an imported symbol and a dependency declaration
  are not the presence of a library's code.
- **Releases.** Keep the detected distributor release intact for package matching; record the upstream release
  separately when the evidence establishes it. A soname, symbol version or table fingerprint can establish a range
  or presence when the exact release is unavailable: report the range, do not guess.

## Samples

Every new or changed entry carries `samples`: at least one positive sample with the expected identity and
version, uncommon release spellings it covers, and a lookalike or mention that must not match, plus any
overlapping fork. Use invented product names in tests.

Every field, its type and its meaning are in the schema,
[`data/schemas/firmbom-signature.schema.json`](../src/firmbom/data/schemas/firmbom-signature.schema.json). A field
the schema does not list fails the check: add it to the schema, with its description, in the same change that
teaches the loader (`analyze/rules/index.py`) to read it.

## Checks

```
python tools/rules_check.py --base origin/main
python -m pytest -q tests/test_signatures.py tests/test_yara_rules.py
```

`rules_check.py` validates the schema, compiles every regex, refuses duplicate ids and references to unknown ids,
and with `--base` refuses an added or changed entry without positive samples or symbol samples. `tools/gate.py`
runs it when a shard changed.

Then the closed-source bench and corpus C: no new false component, no lost component, no new version error.
