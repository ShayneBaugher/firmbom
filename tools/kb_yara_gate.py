#!/usr/bin/env python3
"""Gate the generated YARA rules (src/firmbom/data/rules/kb-generated.yar) against negatives.

    python tools/kb_yara_gate.py analyse --rules kb-generated.yar --neg-files neg-files.json --truth TRUTH_DIR \\
        --raw RAW_DIR [RAW_DIR ...] -o gated.yar --report gated.gate.json

The generated rules (tools/kb_yara_rules.py) are built from release packages, never run against a real image's
files. The gate runs them over images whose component list is known (the closed-source bench's extracted images
and their truth) and keeps a rule only where it does not name a component the image does not hold:

1. static filters on every rule string (``string_filter``): a string that quotes another release ("requires X 1.5
   or higher"), a bare format or an error message that any program of the same family prints is no evidence;
2. every rule that still matches a file of an image whose truth lacks the component is *tightened* (the strings
   it matched there are dropped, and the condition re-derived) if it still matches the releases it matched before
   (the generator's raw per-release strings, ``--raw``), otherwise *removed*;
3. the result and every decision are written to the report (rule, image, file, the matched strings).

The output depends only on its inputs. The negative corpus is read-only.
"""

from __future__ import annotations

import argparse
import json
import lzma
import math
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import kb_yara_rules as gen  # noqa: E402

RETAIN = 0.9  # a tightened rule must still match this share of the releases the rule matched before
MIN_STRINGS = 6
NAMELESS_MIN_STRINGS = 12
NAMELESS_MIN_MATCH = 6

_RULE = re.compile(r"^rule (\w+) \{$")
_STR = re.compile(r'^    (\$[sn]\d+|\$v\d+) = "(.*)" ascii$')


# --------------------------------------------------------------------------------------------- the rule text

class Rule:
    """One generated rule: meta lines, strings by role ($s, $n, $v), the condition's N."""

    def __init__(self, ident: str, meta: list[str], s: list[str], n: list[str], v: list[str], need: int, has_v: bool):
        self.ident, self.meta, self.s, self.n, self.v, self.need, self.has_v = ident, meta, s, n, v, need, has_v

    def render(self) -> str:
        out = [f"rule {self.ident} {{", "  meta:", *self.meta, "  strings:"]
        out += [f'    $s{i} = "{t}" ascii' for i, t in enumerate(self.s)]
        out += [f'    $n{i} = "{t}" ascii' for i, t in enumerate(self.n)]
        out += [f'    $v{i} = "{t}" ascii' for i, t in enumerate(self.v)]
        cond = f"{self.need} of ($s*)" + (" and any of ($n*)" if self.n else "") + (" and #v0 >= 0" if self.v else "")
        out += ["  condition:", f"    {cond}", "}", ""]
        return "\n".join(out)


def parse(text: str) -> tuple[str, list[Rule]]:
    """(the file's leading comment lines, its rules)."""
    head, rules = [], []
    cur = None
    for line in text.splitlines():
        m = _RULE.match(line)
        if m:
            cur = {"ident": m.group(1), "meta": [], "s": [], "n": [], "v": [], "need": 0, "sect": None}
            continue
        if cur is None:
            if line.startswith("//"):
                head.append(line)
            continue
        if line == "}":
            rules.append(Rule(cur["ident"], cur["meta"], cur["s"], cur["n"], cur["v"], cur["need"], bool(cur["v"])))
            cur = None
        elif line.strip() in ("meta:", "strings:", "condition:"):
            cur["sect"] = line.strip()[:-1]
        elif cur["sect"] == "meta":
            cur["meta"].append(line)
        elif cur["sect"] == "strings":
            m = _STR.match(line)
            if not m:
                raise ValueError(f"{cur['ident']}: unexpected string line {line!r}")
            cur[m.group(1)[1]].append(m.group(2))
        elif cur["sect"] == "condition" and line.strip():
            m = re.match(r"\s*(\d+) of \(\$s\*\)", line)
            if not m:
                raise ValueError(f"{cur['ident']}: unexpected condition {line!r}")
            cur["need"] = int(m.group(1))
    return "\n".join(head), rules


def unescape(s: str) -> str:
    """The text of a rule string as the bytes it matches (the generator escapes only backslash and quote)."""
    return s.replace('\\"', '"').replace("\\\\", "\\")


# ------------------------------------------------------------------------------------------ static filters

_FORMATTY = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?[a-zA-Z]")


def rule_tokens(rule: "Rule") -> set[str]:
    """Spellings of the rule's project that its own strings carry (the generator's name tokens)."""
    meta = dict(re.findall(r'^\s*(\w+) = "(.*)"$', "\n".join(rule.meta), re.M))
    names = {project_of(rule.ident).replace("_", "-"), project_of(rule.ident), meta.get("name", ""),
             meta.get("extends", ""), meta.get("id", "").split(":", 1)[-1]}
    out: set[str] = set()
    for n in names:
        if n:
            out |= gen.name_tokens(n)
    return out


def string_filter(s: str, tokens: set[str]) -> str | None:
    """Why a rule string is no evidence of its project (None: it may stay). ``s`` as in the rule file."""
    t = unescape(s)
    if gen.cites_release(t):
        return "cites another release"
    if gen.generic_message(t, tokens):
        return "generic message"
    return None


# ------------------------------------------------------------------------------------------------ truth

def _norm_key(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def truth_keys(truth_dir: Path) -> dict[str, set[str]]:
    """image -> the name keys (firmbom.sbomtools.compare.keys) of every component of its truth (third-party and vendor)."""
    from firmbom.sbomtools.compare import keys

    def walk(cs):
        for c in cs or []:
            yield c
            yield from walk(c.get("components"))
    out: dict[str, set[str]] = {}
    for f in sorted(Path(truth_dir).glob("*.cdx.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        ks: set[str] = set()
        for c in walk(d.get("components")):
            props = {p.get("name"): p.get("value") for p in c.get("properties") or [] if isinstance(p, dict)}
            alt = [a.strip() for a in (props.get("truth:aliases") or "").split(",") if a.strip()]
            ks |= keys({"name": c.get("name") or "", "purl": c.get("purl"), "cpe": c.get("cpe"), "alt": alt})
        out[f.name[:-len(".cdx.json")]] = ks
    return out


def rule_keys(rule: Rule, db) -> set[str]:
    """The name keys of what a rule identifies: its meta name / extended signature, id, CPE."""
    from firmbom.sbomtools.compare import keys
    meta = dict(re.findall(r'^\s*(\w+) = "(.*)"$', "\n".join(rule.meta), re.M))
    ext, name, rid = meta.get("extends"), meta.get("name"), meta.get("id", "")
    sig = db.signatures.get(ext) if ext else None
    names = [x for x in (name, ext, rid.split(":", 1)[-1] if rid else None, getattr(sig, "name", None)) if x]
    ks: set[str] = set()
    for n in names:
        ks |= keys({"name": n, "purl": None, "cpe": getattr(sig, "cpe", None) or meta.get("cpe"), "alt": []})
        ks.add(_norm_key(n))
        if n.lower().startswith("lib") and len(n) > 6:
            ks.add(_norm_key(n[3:]))
    return {k for k in ks if k}


def explained(rule_ks: set[str], image_ks: set[str]) -> bool:
    if rule_ks & image_ks:
        return True
    low = {k[3:] for k in image_ks if k.startswith("lib") and len(k) > 6} | {k for k in image_ks}
    return bool(rule_ks & low)


# --------------------------------------------------------------------------------------------- raw releases

def project_of(ident: str) -> str:
    return re.sub(r"_bin\d+$", "", ident[3:])


class Raw:
    """The generator's per-release string sets of the projects, found by the rule identifier's project part."""

    def __init__(self, dirs: list[Path]):
        self.files: dict[str, list[Path]] = defaultdict(list)
        for d in dirs:
            for p in sorted(Path(d, "raw").glob("*.json.xz")):
                name = p.name[:-len(".json.xz")]
                self.files[re.sub(r"[^A-Za-z0-9_]", "_", name)].append(p)

    def releases(self, ident: str) -> list[set[str]]:
        out: list[set[str]] = []
        for p in self.files.get(project_of(ident), []):
            with lzma.open(p, "rt", encoding="utf-8") as f:
                for r in json.load(f)["releases"]:
                    if r["strings"]:
                        out.append(set(r["strings"]))
        return out


def _esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def satisfied(rule: Rule, rel: set[str]) -> bool:
    have = sum(1 for t in rule.s if unescape(t) in rel)
    return have >= rule.need and (not rule.n or any(unescape(t) in rel for t in rule.n))


def retarget(rule: Rule, drop: set[str]) -> Rule | None:
    """The rule without the strings in ``drop`` (texts, escaped as in the file); the condition keeps its N where
    enough strings remain. None when nothing sound is left (too few strings, or no name anchor and not enough
    unique ones to stand without it)."""
    s = [t for t in rule.s if t not in drop]
    n = [t for t in rule.n if t not in drop]
    v = rule.v
    need = rule.need
    if rule.n and not n:  # the name anchors are gone: the rule must stand as a nameless one
        if len(s) < NAMELESS_MIN_STRINGS or need < NAMELESS_MIN_MATCH:
            return None
    if len(s) < max(MIN_STRINGS, need):
        return None
    return Rule(rule.ident, rule.meta, s, n, v, need, bool(v))


# ------------------------------------------------------------------------------------------------ negatives

def blob_names(neg_root: Path) -> dict[tuple[str, str], str]:
    """(image, sha256 of a blob) -> the path of a component file of the image's own scan holding it, so the report
    names a file of the firmware and not a content-addressed blob."""
    def walk(cs):
        for c in cs or []:
            yield c
            yield from walk(c.get("components"))
    out: dict[tuple[str, str], str] = {}
    for sbom in sorted(Path(neg_root).glob("*/out*/sbom.cdx.json")):
        img = sbom.parent.parent.name
        try:
            d = json.loads(sbom.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for c in walk(d.get("components")):
            sha = next((h.get("content") for h in c.get("hashes") or [] if h.get("alg") == "SHA-256"), None)
            occ = [o.get("location") for o in (c.get("evidence") or {}).get("occurrences", []) if o.get("location")]
            if sha and occ:
                out.setdefault((img, sha), sorted(occ)[0])
    return out


def scan_negatives(rules: list[Rule], files: list[tuple[str, str]], shas: dict | None = None,
                   progress: bool = False) -> dict[str, list[dict]]:
    """rule identifier -> [{"image", "file", "matched": [string text ...]}] for every file one of the rules matches."""
    import time

    import yara
    compiled = yara.compile(source="\n".join(r.render() for r in rules))
    by = {r.ident: r for r in rules}
    hits: dict[str, list[dict]] = defaultdict(list)
    t0 = time.time()
    for i, (img, path) in enumerate(files):
        try:
            ms = compiled.match(filepath=path, timeout=60)
        except yara.Error:
            continue
        for m in ms:
            r = by[m.rule]
            texts = {"$s": r.s, "$n": r.n, "$v": r.v}
            matched = sorted({unescape(texts[sid[:2]][int(sid[2:])]) for s in m.strings for sid in [s.identifier]
                              if sid[:2] in texts and int(sid[2:]) < len(texts[sid[:2]]) and sid[:2] != "$v"})
            sha = Path(path).name
            hits[m.rule].append({"image": img, "file": (shas or {}).get((img, sha)) or path, "blob": sha,
                                 "matched": matched})
        if progress and i % 2000 == 0:
            print(f"  {i}/{len(files)} files, {time.time() - t0:.0f}s", flush=True)
    return hits


# ---------------------------------------------------------------------------------------------- the pipeline

def tighten(rule: Rule, drop: dict[str, str], positives: list[set[str]]) -> Rule | None:
    """The rule without the strings of ``drop``, if it still matches the releases it matched (RETAIN of them)."""
    new = retarget(rule, set(drop))
    if new is None or not positives:
        return None
    ok = sum(1 for rel in positives if satisfied(new, rel))
    return new if ok >= RETAIN * len(positives) else None


def analyse(rules_path: Path, neg_files: Path, truth_dir: Path, raw_dirs: list[Path], neg_root: Path | None,
            out: Path, report_path: Path, progress: bool = False) -> int:
    from firmbom.analyze.rules import index as S
    db = S.load_database(None, "")
    head, rules = parse(Path(rules_path).read_text(encoding="utf-8"))
    raw = Raw(raw_dirs)
    tk = truth_keys(truth_dir)
    files = [(a, b) for a, b in json.loads(Path(neg_files).read_text(encoding="utf-8")) if a in tk]
    shas = blob_names(neg_root) if neg_root else {}
    original = {r.ident: r for r in rules}
    keys_of = {r.ident: rule_keys(r, db) for r in rules}
    positives: dict[str, list[set[str]]] = {}
    for r in rules:
        # (each release reduced to the rule's own strings: the raw sets are far larger than the rules)
        mine = {unescape(t) for t in [*r.s, *r.n]}
        positives[r.ident] = [rel & mine for rel in raw.releases(r.ident) if satisfied(r, rel)]
    report: dict[str, dict] = {}
    cur: dict[str, Rule] = {}
    # 1. the static string filters, rule by rule; a rule that would stop matching its releases keeps the string
    for r in rules:
        toks = rule_tokens(r)
        why = {t: w for t in [*r.s, *r.n] for w in [string_filter(t, toks)] if w}
        new = r
        kept: dict[str, str] = {}
        if why:
            for attempt in (why, {t: w for t, w in why.items() if w == "cites another release"}):
                if not attempt:
                    continue
                cand = tighten(r, attempt, positives[r.ident]) if positives[r.ident] else (
                    retarget(r, set(attempt)) if all(w == "cites another release" for w in attempt.values()) else None)
                if cand is not None:
                    new, kept = cand, attempt
                    break
        if kept:
            report[r.ident] = {"action": "tightened", "dropped": [{"string": unescape(t), "reason": w}
                                                                  for t, w in sorted(kept.items())]}
        cur[r.ident] = new
    # 2. negatives: tighten or remove what still names a component the image does not hold
    scan_files = files
    removed: set[str] = set()
    for rounds in range(6):
        live = [cur[i] for i in sorted(cur) if i not in removed]
        hits = scan_negatives(live, scan_files, shas, progress)
        if rounds == 0:  # tightening only removes matches: later rounds look at the files that matched at all
            seen = {(h["image"], h["blob"]) for hs in hits.values() for h in hs}
            scan_files = [(a, b) for a, b in files if (a, Path(b).name) in seen]
        bad = {i: [h for h in hs if not explained(keys_of[i], tk[h["image"]])] for i, hs in hits.items()}
        bad = {i: hs for i, hs in bad.items() if hs}
        if not bad:
            break
        for ident in sorted(bad):
            hs = bad[ident]
            rep = report.setdefault(ident, {"action": "tightened", "dropped": []})
            rep["negatives"] = hs[:20]
            offending = {t for h in hs for t in h["matched"]}
            drop = {t: f"matched in {h['image']}: {h['file']}" for h in hs for t in h["matched"]}
            by_text = {unescape(t): t for t in [*cur[ident].s, *cur[ident].n]}
            drop_esc = {by_text[t]: why for t, why in drop.items() if t in by_text}
            new = tighten(cur[ident], drop_esc, positives[ident])
            if new is None:
                removed.add(ident)
                rep["action"] = "removed"
                rep["reason"] = (f"matches {len(hs)} file(s) of images whose truth lacks it; without the "
                                 f"{len(offending)} string(s) matched there it no longer matches its releases")
            else:
                rep["dropped"] += [{"string": unescape(t), "reason": w} for t, w in sorted(drop_esc.items())]
                cur[ident] = new
    final = [cur[i] for i in sorted(cur) if i not in removed]
    if "kb_yara_gate" not in head:
        head += ("\n// Gated by tools/kb_yara_gate.py against the closed-source bench images (strings that cite another "
                 "release or are\n// generic messages dropped, rules naming components the images lack tightened or "
                 "removed): see kb-generated.gate.json.")
    Path(out).write_text(head + "\n\n" + "\n".join(r.render() for r in final), encoding="utf-8", newline="\n")
    import yara
    yara.compile(filepath=str(out))
    summary = {"rules_in": len(rules), "rules_out": len(final), "removed": sorted(removed),
               "tightened": sorted(i for i, r in report.items() if r["action"] == "tightened"),
               "strings_dropped": {"cites another release": 0, "generic message": 0, "negative": 0}}
    for r in report.values():
        for d in r.get("dropped", []):
            k = "negative" if d["reason"].startswith("matched in") else d["reason"]
            summary["strings_dropped"][k] += 1
    Path(report_path).write_text(json.dumps({"summary": summary, "rules": report}, indent=1, sort_keys=True) + "\n",
                                 encoding="utf-8")
    print(json.dumps(summary["strings_dropped"]), "removed", len(removed), "tightened", len(summary["tightened"]),
          "rules", len(rules), "->", len(final))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyse")
    a.add_argument("--rules", type=Path, required=True)
    a.add_argument("--neg-files", type=Path, required=True, help='JSON list of [image, file] of the negative corpus')
    a.add_argument("--truth", type=Path, required=True)
    a.add_argument("--raw", type=Path, nargs="+", required=True, help="generator work directories (with raw/)")
    a.add_argument("--neg-root", type=Path, help="directory of the images' kept work directories (file names)")
    a.add_argument("-o", "--output", type=Path, required=True)
    a.add_argument("--report", type=Path, required=True)
    a.add_argument("--progress", action="store_true")
    o = ap.parse_args(argv)
    try:  # a gate must not compete with other runs
        import ctypes
        ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x40)
    except Exception:  # noqa: BLE001 - not Windows
        pass
    return analyse(o.rules, o.neg_files, o.truth, o.raw, o.neg_root, o.output, o.report, o.progress)


if __name__ == "__main__":
    raise SystemExit(main())
