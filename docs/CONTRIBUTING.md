# Contributing to firmbom

Read [ARCHITECTURE.md](ARCHITECTURE.md) for where code goes and [RULES.md](RULES.md) for what every change
must respect. This page says how to add each kind of thing and which checks to run.

## Set up

```
pip install -e .[dev,brotli]
python -m pytest -q                       # the suite; timing-sensitive tests carry the "timing" marker
python -m pytest -q -m "not timing"       # what to run on a busy machine
```

On Windows, if the default temp directory is not writable, pass `--basetemp <a writable directory>`.

## A format

1. Add `src/firmbom/extract/handlers/<format>.py` with a `Handler` subclass and list it in `HANDLERS`.
2. Give it a stable `name`, the `magics` it is found by, and a `probe` that validates lengths, offsets and
   checksums before returning a `Match`. Use `carvable=False` when the format can only be recognised at the
   start of a file. Set `isolate=True` if it uses a third-party parser.
3. Emit members through `ExtractContext` (`ctx.add_file`, `add_dir`, `add_symlink`, `add_other`); call
   `ctx.check()` in loops; set `ctx.consumed` when the format states its length; keep temporary files under
   `ctx.tempdir()`. Raise `NotThisFormat` on a rejected container and `ctx.warn()` on recoverable truncation.
4. Test valid, truncated, corrupt and nested inputs, and inputs with absurd length fields. Fixtures under
   300 KB go in `tests/fixtures/<format>/` with a `README.md` saying how they were built.
5. Run the extraction tests and `firmbom formats`. Corpora G and H measure extraction.

## A detector

1. Add `src/firmbom/analyze/detectors/<name>.py` with `DETECTORS = [fn]`, `fn(view, facts) -> list[Candidate]`.
2. Read files through `view` (`ScanView`: `files()`, `leaf_files()`, `fs_roots` with `get`, `glob`, `text`) and
   parsed metadata through `facts` (`FactCache`: `elf`, `pe`, `macho`, `strings`).
3. Every `Candidate` carries `Evidence` naming the method, the virtual path and the text seen. Product names and
   tables go in a data file under `src/firmbom/data/`, read by one loader.
4. Shared helpers come from `firmbom.core`, never from `compose` or `output` (the architecture test refuses it).
5. Test with invented product names. Rescore the corpus the detector affects and the closed-source bench.

## A rule

Signature and YARA rules: [RULE_AUTHORING.md](RULE_AUTHORING.md). Every new rule carries a positive sample and a
lookalike that must not match. Run `python -m pytest -q tests/test_signatures.py tests/test_yara_rules.py`, then
the closed-source bench.

## A knowledge lookup or pack

Pack kinds, the pack store and how a scan chooses packs: [KNOWLEDGE_PACKS.md](KNOWLEDGE_PACKS.md). Build tools
live in `tools/` and write packs outside the repository. Corpus A is measured with and without packs.

## A labeler pass

Labeler changes are single-writer work: announce them in `BRANCHES.md`. A pass is one step in the ordered list
`compose` runs; it reads and changes the component state and must leave every file with at most one owning
component. Test with saved sightings, then rescore corpora A and B and the closed-source bench.

## A vulnerability feed, comparator or check

Feeds are fetched and built by `firmbom vulndb`; comparators per ecosystem must agree with that ecosystem's own
implementation (metric `V.comparator_agreement`); an applicability check in `src/firmbom/applic/checks/` returns a
verdict with its basis, or unknown. Rescore corpus F.

## A writer

`src/firmbom/output/<format>.py`, byte-stable output, schema-validated in the tests.

## The gates

| Check | Command | When |
|---|---|---|
| Suite | `python -m pytest -q` | always |
| Module boundaries, size limits, docs links | part of the suite | always |
| Lint for real errors | `ruff check src tests tools bench` | always |
| Same output | `python tools/refactor_check.py --base HEAD~1` | a commit whose message starts with `refactor:` |
| Closed-source bench | `bench/closed-source`: `evaluate.py SCANS --truth truth -v` | detection, knowledge, labeling or rule changes |
| Tuning rescore | `python -m bench card --split tuning` for the affected corpus | detection, knowledge, labeling, vulnerability changes |
| All of the above for the change at hand | `python tools/gate.py` | before every push |

The architecture test lists today's exceptions in `tests/architecture_allowlist.json`. When you fix one,
delete its entry in the same commit; the test fails until you do.
