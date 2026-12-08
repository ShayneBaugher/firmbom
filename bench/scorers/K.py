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

from ..common import REPO, data_root, run_firmbom, runs_dir, split_of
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
