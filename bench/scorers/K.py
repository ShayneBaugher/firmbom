"""Scorer for corpus K (licence detection).

Metrics (tuning or heldout split):

* ``K.spdx_text_accuracy``: share of SPDX-text items (plain and reformatted) whose concluded licence set is exactly
  the truth id.
* ``K.precision`` / ``K.recall``: micro-averaged over licence ids on the Debian items (set of ids in the truth
  expression against the set of ids firmbom concluded for the ``acme-<id>`` component).
* ``K.margin_vs_scancode``: micro-F1 of firmbom minus micro-F1 of ScanCode over both item kinds, using the same id
  sets. ScanCode runs (``scancode`` in its own venv, ``D:\\firmbom-bench\\venvs\\scancode``) over the licence file
  of each item (``usr/share/licenses/.../LICENSE`` or ``usr/share/doc/.../copyright``) with ``--license``;
  its predicted ids are every SPDX key it reports for that file. Its predictions are cached under
  ``runs/K/scancode/baseline/<split>.json`` (they do not depend on the firmbom commit).

* ``K.copyright_holder_precision`` / ``K.copyright_holder_recall`` (added with the copyright work; separate from the
  licence metrics): micro-averaged over the Debian items, holder names of the copyright file's ``Copyright:`` lines
  (``copyright_truth_holders``) against the holders of the component's ``copyright`` statements in scan.json, both
  read by the scorer's own ``holder_name`` (no firmbom code). Recall is the share of named holders firmbom attaches.

Pure matching functions (``expr_ids``, ``item_row``, ``summarise``) do not touch the filesystem and are unit tested in
``bench/tests/test_k.py``.
"""

from __future__ import annotations

import concurrent.futures
import json
import re
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any, Iterable

from ..common import data_root, run_firmbom, runs_dir, split_of
from ..corpora.K import items as k_items
from ..corpora._k_debian import parse_dep5_all_licences, to_spdx
from ..scorecard import save_result

CORPUS = "K"
VULNDB = Path(r"D:\firmbom-work\tmp\vulndb-all.sqlite")
SCANCODE = Path(r"D:\firmbom-bench\venvs\scancode\Scripts\scancode.exe")
OPS = {"AND", "OR", "WITH", "and", "or", "with"}


def expr_ids(expr: str | Iterable[str] | None) -> set[str]:
    """Licence ids in an SPDX-like expression or list of expressions. ``X WITH Y`` keeps X only."""
    if expr is None:
        return set()
    parts = [expr] if isinstance(expr, str) else list(expr)
    ids: set[str] = set()
    for p in parts:
        p = re.sub(r"\s+(?:WITH|with)\s+[A-Za-z0-9.+\-]+", "", p)
        for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9.+\-:]*", p):
            if tok not in OPS:
                ids.add(tok)
    return ids


def item_row(kind: str, variant: str, truth_ids: Iterable[str], pred_ids: Iterable[str]) -> dict[str, Any]:
    t, p = set(truth_ids), set(pred_ids)
    return {"kind": kind, "variant": variant, "truth": sorted(t), "pred": sorted(p),
            "exact": t == p, "tp": len(t & p), "fp": len(p - t), "fn": len(t - p)}


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return prec, rec, f1


def summarise(rows: list[dict[str, Any]]) -> dict[str, float]:
    spdx = [r for r in rows if r["kind"] == "spdx_text"]
    deb = [r for r in rows if r["kind"] == "debian_copyright"]
    out: dict[str, float] = {}
    if spdx:
        out["K.spdx_text_accuracy"] = sum(r["exact"] for r in spdx) / len(spdx)
    if deb:
        # headline: the package's declared licences, every 'Files:' paragraph (items whose paragraphs all map to
        # SPDX ids); the 'Files: *' paragraph alone is kept as a second view
        full = [r for r in deb if r.get("all") is not None]
        if full:
            tp = sum(r["all"]["tp"] for r in full)
            fp = sum(r["all"]["fp"] for r in full)
            fn = sum(r["all"]["fn"] for r in full)
            out["K.precision"], out["K.recall"], _ = _prf(tp, fp, fn)
        tp = sum(r["tp"] for r in deb)
        fp = sum(r["fp"] for r in deb)
        fn = sum(r["fn"] for r in deb)
        out["K.precision_files_star"], out["K.recall_files_star"], _ = _prf(tp, fp, fn)
    if rows:
        tp = sum(r["tp"] for r in rows)
        fp = sum(r["fp"] for r in rows)
        fn = sum(r["fn"] for r in rows)
        out["_f1_all"] = _prf(tp, fp, fn)[2]
    return out


def _firmbom_licences(scan_json: Path, component: str) -> list[str] | None:
    """Licence strings of the component named ``component`` in a firmbom scan.json; None if absent."""
    doc = json.loads(scan_json.read_text(encoding="utf-8"))
    found = False
    lics: list[str] = []
    for c in doc.get("components", []):
        if c.get("name") == component:
            found = True
            lics.extend(c.get("licenses") or [])
    return lics if found else None


def _firmbom_copyright(scan_json: Path, component: str) -> list[str] | None:
    """Copyright statements of the component named ``component`` in a firmbom scan.json; None if absent."""
    doc = json.loads(scan_json.read_text(encoding="utf-8"))
    for c in doc.get("components", []):
        if c.get("name") == component:
            return list(c.get("copyright") or [])
    return None


_LEAD = re.compile(r"(?i)^(?:copyright\b|\(c\)|©|:)\s*")
_YEARS = re.compile(r"^(?:\d{4}(?:\s*[-–,/]\s*\d{2,4})*[\s,.]*)+")
_HOLDER_END = re.compile(r"(?i)all rights reserved|<|\(|\[|;|\s+https?://|,?\s+e-?mail\b|\s+\||(?-i:(?<!\b[A-Z])\.\s+(?=[A-Z]))")
_NOT_A_HOLDER = re.compile(r"(?i)\bcopyright\b|\blicen[cs]e\b|^(?:the\s+)?(?:holders?|owners?|authors?|name of)\b|"
                           r"^(?:held|for|of|and|or|in|to|this|see|all|by)\b")


def holder_name(statement: str) -> str | None:
    """The holder of one copyright statement, lower case: leading "Copyright", "(C)" and "©" marks, the years
    and a "by" are removed, the name ends at "All rights reserved", an address, a bracket or a semicolon, words
    with an "@" are dropped and a final period is ignored ("Copyright (C) 1995-2024 Jean-loup Gailly
    <jloup@gzip.org>" -> "jean-loup gailly"). None when nothing that names someone is left ("none", a year alone,
    a template). The scorer's own rule; it is applied alike to the truth file and to firmbom's statements."""
    s = " ".join((statement or "").split()).replace("Â©", "©")
    prev = None
    while prev != s:
        prev = s
        s = _LEAD.sub("", s)
        s = _YEARS.sub("", s)
    s = re.sub(r"(?i)^by\s+", "", s)
    s = _HOLDER_END.split(s, maxsplit=1)[0]
    s = " ".join(w for w in s.split() if "@" not in w)
    s = s.strip(" \t.,:;-\"'©").lower()
    if len(s) < 2 or not re.search(r"[a-z]", s) or s in ("none", "n/a", "pd", "public domain", "unknown"):
        return None
    if _NOT_A_HOLDER.search(s):
        return None
    return s


def copyright_truth_holders(copyright_text: str) -> set[str]:
    """Holder names (lower case) of the ``Copyright:`` lines of a DEP-5 file: the field's first line and each
    continuation line is one statement (``holder_name``). Statements that name no holder are left out."""
    stmts: list[str] = []
    in_field = False
    for line in copyright_text.splitlines():
        if line.startswith("Copyright:"):
            stmts.append(line[len("Copyright:"):].strip())
            in_field = True
        elif in_field and line[:1] in (" ", "\t"):
            stmts.append(line.strip())
        else:
            in_field = False
    out: set[str] = set()
    for s in stmts:
        n = holder_name(s)
        if n is not None:
            out.add(n)
    return out


def copyright_holder_counts(truth: set[str], pred_statements: list[str]) -> tuple[int, int, int]:
    """(tp, fp, fn) of holder names: predicted holders are the ``holder_name`` of firmbom's statements."""
    pred = {n for n in (holder_name(s) for s in pred_statements) if n is not None}
    return len(truth & pred), len(pred - truth), len(truth - pred)


def _run_firmbom_items(its: list[tuple[str, Path, Path]], commit: str) -> dict[str, list[str] | None]:
    base = runs_dir(CORPUS, "firmbom", commit)

    def one(item: tuple[str, Path, Path]) -> tuple[str, list[str] | None]:
        iid, tar, _ = item
        out = base / iid
        if not (out / "scan.json").exists():
            run_firmbom(tar, out, args=["--vulndb", str(VULNDB)])
        if not (out / "scan.json").exists():
            return iid, None
        return iid, _firmbom_licences(out / "scan.json", f"acme-{iid}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        return dict(ex.map(one, its))


def _licence_member(tar: Path) -> tuple[str, bytes]:
    with tarfile.open(tar, "r") as t:
        for m in t.getmembers():
            if m.isfile() and (m.name.startswith("usr/share/licenses/") or
                               re.fullmatch(r"usr/share/doc/[^/]+/copyright", m.name)):
                return m.name, t.extractfile(m).read()
    raise RuntimeError(f"no licence file in {tar}")


def _scancode_items(its: list[tuple[str, Path, Path]], split: str) -> dict[str, list[str]]:
    cache = data_root() / "runs" / CORPUS / "scancode" / "baseline" / f"{split}.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    tmp = data_root() / "tmp" / "K-scancode" / split
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True, exist_ok=True)
    for iid, tar, _ in its:
        _, body = _licence_member(tar)
        (tmp / f"{iid}.txt").write_bytes(body)
    report = tmp.parent / f"scancode-{split}.json"
    subprocess.run([str(SCANCODE), "--license", "--processes", "4", "--quiet", "--json-pp", str(report),
                    str(tmp)], check=True, timeout=7200, capture_output=True, text=True)
    doc = json.loads(report.read_text(encoding="utf-8"))
    preds: dict[str, list[str]] = {iid: [] for iid, _, _ in its}
    for f in doc.get("files", []):
        stem = Path(f["path"]).stem
        if stem in preds:
            # ScanCode 32.x: one entry per detection with its SPDX expression (older releases used "licenses").
            exprs = [d.get("license_expression_spdx") for d in f.get("license_detections", [])]
            exprs += [lic.get("spdx_license_key") for lic in f.get("licenses", [])]
            preds[stem] = sorted(expr_ids([e for e in exprs if e]))
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(preds, indent=1, sort_keys=True), encoding="utf-8")
    return preds


def _rows(its, preds: dict[str, list[str] | None]) -> list[dict[str, Any]]:
    rows = []
    for iid, tar, tpath in its:
        truth = json.loads(tpath.read_text(encoding="utf-8"))
        pred = preds.get(iid)
        pred_ids = expr_ids(pred) if pred is not None else set()
        r = item_row(truth["kind"], truth.get("variant", "debian"), truth["ids"], pred_ids)
        r["item"] = iid
        r["missing"] = pred is None
        if truth["kind"] == "debian_copyright":
            all_ids = all_stanza_ids(_licence_member(tar)[1].decode("utf-8", errors="replace"))
            r["all"] = None if all_ids is None else item_row(truth["kind"], "all", all_ids, pred_ids)
        rows.append(r)
    return rows


def all_stanza_ids(copyright_text: str) -> set[str] | None:
    """SPDX ids of every 'Files:' paragraph's licence; None when any of them has no SPDX mapping."""
    ids: set[str] = set()
    for lic in parse_dep5_all_licences(copyright_text):
        mapped = to_spdx(lic)
        if mapped is None:
            return None
        ids.update(mapped[1])
    return ids or None


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    its = [it for it in k_items() if split_of(CORPUS, it[0]) == split]
    if not its:
        raise RuntimeError(f"no {split} items for K; build the corpus first")
    if tool == "scancode":
        raw = _scancode_items(its, split)
        preds: dict[str, list[str] | None] = {k: v for k, v in raw.items()}
        rows = _rows(its, preds)
        m = summarise(rows)
        m.pop("_f1_all", None)
        metrics = {f"K.scancode.{k[2:]}": v for k, v in m.items()}
        save_result(split, commit, "K_scancode", metrics, detail={"items": len(rows)})
        return metrics

    preds = _run_firmbom_items(its, commit)
    rows = _rows(its, preds)
    m = summarise(rows)
    f1_fb = m.pop("_f1_all")
    metrics = dict(m)
    base = _scancode_items(its, split)
    base_rows = _rows(its, base)
    f1_sc = summarise(base_rows)["_f1_all"]
    metrics["K.margin_vs_scancode"] = f1_fb - f1_sc
    # K.copyright_holder_*: holders of the Debian items' Copyright: fields against the copyright statements firmbom
    # attaches to the component (a separate metric; the licence metrics above do not use it)
    cp_tp = cp_fp = cp_fn = cp_items = 0
    for iid, tar, tpath in its:
        if json.loads(tpath.read_text(encoding="utf-8"))["kind"] != "debian_copyright":
            continue
        scan = runs_dir(CORPUS, "firmbom", commit) / iid / "scan.json"
        stmts = _firmbom_copyright(scan, f"acme-{iid}") if scan.exists() else None
        if stmts is None:
            continue
        truth = copyright_truth_holders(_licence_member(tar)[1].decode("utf-8", errors="replace"))
        tp, fp, fn = copyright_holder_counts(truth, stmts)
        cp_tp, cp_fp, cp_fn, cp_items = cp_tp + tp, cp_fp + fp, cp_fn + fn, cp_items + 1
    if cp_items:
        metrics["K.copyright_holder_precision"], metrics["K.copyright_holder_recall"], _ = _prf(cp_tp, cp_fp, cp_fn)
    detail = {
        "items": len(rows), "f1_firmbom_all": f1_fb, "f1_scancode_all": f1_sc,
        "missing_components": sum(r["missing"] for r in rows),
        "debian_items_all_stanzas_mapped": sum(1 for r in rows if r.get("all") is not None),
        "debian_items": sum(1 for r in rows if r["kind"] == "debian_copyright"),
        "spdx_by_variant": {v: sum(r["exact"] for r in rows if r["kind"] == "spdx_text" and r["variant"] == v) /
                            max(1, sum(1 for r in rows if r["kind"] == "spdx_text" and r["variant"] == v))
                            for v in ("plain", "reformatted")},
        "misses": [r for r in rows if not r["exact"]][:400],
    }
    save_result(split, commit, "K", metrics, detail=detail)
    return metrics
