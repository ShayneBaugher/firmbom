"""Check the signature rules (data/signatures/*.json) before they merge (rule data gate, docs/RULE_AUTHORING.md).

    python tools/rules_check.py                      # the checked-out shards
    python tools/rules_check.py --base origin/main   # also: entries added since BASE carry samples

Checks:
- every shard validates against data/schemas/firmbom-signature.schema.json (needs jsonschema), is in the
  one-entry-per-line form, and holds only the ids that belong in it (tools/signature_shards.py);
- ids are unique; every regex compiles; ids named by variant_of, superseded_by and renamed_to exist;
- with --base: every entry added or changed since BASE has samples (at least one positive, or symbols), so its
  behaviour is pinned by tests/test_signatures.py::test_data_pack_self_samples.

Exit status 0 when clean, 1 with a list of problems.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "firmbom" / "data"
RULES = DATA / "signatures"
SCHEMA = DATA / "schemas" / "firmbom-signature.schema.json"

REGEX_LISTS = ("patterns", "near_patterns", "hint_patterns", "hint_files", "owner_files", "members", "copy_patterns",
               "name_patterns", "instantiation_patterns", "version_formats", "marker_patterns")
REGEX_ONE = ("export_pattern", "release_form", "header_release")
REGEX_MAPS = ("shaped_formats", "version_files")  # both keys and values are regexes
ID_REFS = ("variant_of", "superseded_by", "renamed_to")


def check(entries: list[dict]) -> list[str]:
    problems: list[str] = []
    try:
        import jsonschema
    except ImportError:
        problems.append("jsonschema is not installed: schema not checked (pip install firmbom[dev])")
    else:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        for err in jsonschema.Draft202012Validator(schema).iter_errors(entries):
            path = list(err.absolute_path)
            who = entries[path[0]].get("id", path[0]) if path and isinstance(path[0], int) else "file"
            problems.append(f"{who}: schema: {'/'.join(map(str, path[1:]))}: {err.message[:200]}")
    ids: dict[str, int] = {}
    for e in entries:
        sid = e.get("id")
        ids[sid] = ids.get(sid, 0) + 1
    problems += [f"{sid}: duplicate id ({n} entries)" for sid, n in ids.items() if n > 1]
    for e in entries:
        sid = e.get("id")
        pats = [p for k in REGEX_LISTS for p in e.get(k) or []]
        pats += [e[k] for k in REGEX_ONE if e.get(k)]
        pats += [p for k in REGEX_MAPS for kv in (e.get(k) or {}).items() for p in kv]
        for p in pats:
            try:
                re.compile(p)
            except re.error as exc:
                problems.append(f"{sid}: regex {p!r} does not compile: {exc}")
        for k in ID_REFS:
            for ref in e.get(k) or []:
                if ref not in ids:
                    problems.append(f"{sid}: {k} names unknown id {ref!r}")
    return problems


def shards() -> dict[str, list[dict]]:
    return {p.name: json.loads(p.read_text(encoding="utf-8")) for p in sorted(RULES.glob("*.json"))}


def placement(by_shard: dict[str, list[dict]]) -> list[str]:
    sys.path.insert(0, str(ROOT / "tools"))
    import signature_shards as ss
    out = []
    for name, entries in by_shard.items():
        if (RULES / name).read_text(encoding="utf-8") != ss.dumps(entries):
            out.append(f"{name}: not in the one-entry-per-line form (python tools/signature_shards.py --format)")
        out += [f"{e.get('id')}: belongs in {ss.shard_name(str(e.get('id')))}, not {name}"
                for e in entries if ss.shard_name(str(e.get("id"))) != name]
    return out


def entries_at(base: str) -> list[dict]:
    """The signature entries at revision ``base``: its shards, or the single signatures.json it had before."""
    def show(path: str) -> bytes:
        return subprocess.run(["git", "-C", str(ROOT), "show", f"{base}:{path}"], capture_output=True,
                              check=True).stdout

    listing = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "--name-only", f"{base}",
                              "src/firmbom/data/signatures/"], capture_output=True, text=True).stdout.split()
    files = sorted(p for p in listing if p.endswith(".json"))
    if files:
        return [e for p in files for e in json.load(io.BytesIO(show(p)))]
    return list(json.loads(show("src/firmbom/data/signatures.json")))


def changed_without_samples(entries: list[dict], base: str) -> list[str]:
    before = {e.get("id"): e for e in entries_at(base)}
    out = []
    for e in entries:
        if before.get(e.get("id")) == e:
            continue
        s = e.get("samples") or {}
        if not (s.get("positive") or s.get("symbols")):
            out.append(f"{e.get('id')}: {'changed' if e.get('id') in before else 'new'} since {base} without "
                       "samples (add samples.positive or samples.symbols)")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--base", help="also require samples on entries added or changed since this revision")
    a = ap.parse_args(argv)
    by_shard = shards()
    entries = [e for es in by_shard.values() for e in es]
    problems = placement(by_shard) + check(entries)
    if a.base:
        problems += changed_without_samples(entries, a.base)
    for p in problems:
        print(p)
    print(f"{len(entries)} rules, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
