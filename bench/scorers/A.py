"""Scorer for corpus A: name and version recall of firmbom from binaries alone.

Independent of firmbom's code: the scan is read as JSON (scan.json, tree.jsonl) and the truth is the package
manager's own output recorded in each item's truth.json.

Counting: only truth packages that own at least one ELF file count.

Per counted package (firmbom):
- ok: some firmbom component owns one of the package's ELF files (tree.jsonl ``component``), its name matches the
  package or its source package, and its upstream version equals the truth upstream version.
- unversioned: matched by file and name, but the component has no version.
- wrong_version: matched by file and name, versions differ.
- misnamed: the owning components are found but none has a matching name.
- missing: no component owns any of the package's ELF files.
The best class over the owning components is taken (ok over unversioned over wrong_version).

Name matching (after lower-casing): ``-``, ``_`` and ``.`` are the same; a leading ``lib`` is ignored; trailing
digits (soname and major-version numbers such as ``lua5.4``, ``libxml2``, ``python3``) are ignored. Versions are
compared after removing the epoch, a distribution revision (``-1``, ``-r0``, ``.fc40``, ``+deb12u1``,
``+ubuntu...``) and any ``+`` suffix, on both sides.

Baselines (syft, trivy) do not report file ownership, so they are matched by name and version only (name matches
a package or its source; version equal after the same normalisation). This favours the baselines, so the margin is
a conservative comparison.

Metrics (firmbom): A.name_version_recall, A.wrong_rate (wrong_version + misnamed over counted),
A.licence_unknown_rate (share of ok packages whose component has no licence), A.recall_margin_vs_best_open.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

from bench import common, scorecard
from bench.corpora import A as corpus_a

CORPUS = "A"
BASELINES = ("syft", "trivy")


# ---- normalisation ------------------------------------------------------------------------------------

def name_key(name: str | None) -> str:
    if not name:
        return ""
    n = name.strip().lower().replace("_", "-").replace(".", "-")
    if n.startswith("lib") and len(n) > 4:
        n = n[3:]
    return re.sub(r"-?\d+(-\d+)*$", "", n)


def version_key(v: str | None) -> str | None:
    if not v:
        return None
    v = v.strip()
    if ":" in v:
        v = v.split(":", 1)[1]
    v = v.split("+", 1)[0]
    v = re.sub(r"\.fc\d+$", "", v)
    v = re.sub(r"-r\d+$", "", v)
    if "-" in v:
        v = v.rsplit("-", 1)[0]
    return v.lower() or None


def _purl_name_version(purl: str | None) -> tuple[str | None, str | None]:
    if not purl or not purl.startswith("pkg:"):
        return None, None
    body = purl.split("/", 1)[-1]
    name, _, ver = body.partition("@")
    return name.split("/")[-1], ver or None


def name_matches(pkg: dict[str, Any], comp_name: str | None) -> bool:
    k = name_key(comp_name)
    return bool(k) and k in {name_key(pkg.get("name")), name_key(pkg.get("source"))}


# ---- firmbom outputs ----------------------------------------------------------------------------------

def load_firmbom(run: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Components by bom_ref and the owner (bom_ref) of each regular file path (absolute, rootfs-relative)."""
    scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
    comps: dict[str, dict[str, Any]] = {}
    for c in scan.get("components", []):
        ref = c.get("bom_ref") or c.get("purl")
        if ref:
            comps[ref] = {"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"),
                          "licenses": [x for x in (c.get("licenses") or []) if x]}
    owner: dict[str, str] = {}
    with open(run / "tree.jsonl", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if rec.get("kind") != "file" or not rec.get("component"):
                continue
            rel = rec.get("rel")
            if rel is None:
                continue
            owner["/" + rel.lstrip("/")] = rec["component"]
    return comps, owner


def _component(ref: str, comps: dict[str, dict[str, Any]]) -> dict[str, Any]:
    if ref in comps:
        return comps[ref]
    name, ver = _purl_name_version(ref)
    return {"name": name, "version": ver, "purl": ref, "licenses": []}


def classify_firmbom(pkg: dict[str, Any], elf: list[str], comps: dict, owner: dict) -> tuple[str, dict | None]:
    owners = []
    for p in elf:
        ref = owner.get(p)
        if ref is not None:
            owners.append(_component(ref, comps))
    if not owners:
        return "missing", None
    named = [c for c in owners if name_matches(pkg, c["name"])]
    if not named:
        return "misnamed", owners[0]
    rank = {"ok": 0, "unversioned": 1, "wrong_version": 2}
    best: tuple[int, str, dict] | None = None
    for c in named:
        if not c["version"]:
            cls = "unversioned"
        elif version_key(c["version"]) == version_key(pkg["upstream"]):
            cls = "ok"
        else:
            cls = "wrong_version"
        if best is None or rank[cls] < best[0]:
            best = (rank[cls], cls, c)
    assert best is not None
    return best[1], best[2]


# ---- baselines ----------------------------------------------------------------------------------------

def baseline_components(tool: str, raw: Path) -> list[tuple[str | None, str | None]]:
    """(name, version) pairs reported by a baseline tool."""
    doc = json.loads(raw.read_text(encoding="utf-8"))
    out: list[tuple[str | None, str | None]] = []
    if tool == "syft":
        for a in doc.get("artifacts", []):
            out.append((a.get("name"), a.get("version")))
    elif tool == "trivy":
        for r in doc.get("Results", []) or []:
            for p in r.get("Packages", []) or []:
                out.append((p.get("Name"), p.get("Version")))
                if p.get("SrcName"):
                    out.append((p.get("SrcName"), p.get("SrcVersion") or p.get("Version")))
    return out


def classify_baseline(pkg: dict[str, Any], reported: list[tuple[str | None, str | None]]) -> str:
    seen = set()
    for name, ver in reported:
        if not name_matches(pkg, name):
            continue
        if not ver:
            seen.add("unversioned")
        elif version_key(ver) == version_key(pkg["upstream"]):
            return "ok"
        else:
            seen.add("wrong_version")
    for cls in ("wrong_version", "unversioned"):
        if cls in seen:
            return cls
    return "missing"


def extract_volume(item: str, image_dir: Path) -> str:
    """Extract the item's rootfs tar into a Docker named volume (a Linux filesystem; writing the tree through a
    Windows bind mount is too slow) and return the volume name. Idempotent: a marker file marks a finished
    extraction. The volume is named ``fbx-<item>``; ``docker volume rm`` removes it."""
    vol = f"fbx-{item}"
    check = subprocess.run(["docker", "run", "--rm", "-v", f"{vol}:/w", "alpine:3.20", "test", "-f", "/w/.extracted"],
                           capture_output=True, timeout=600)
    if check.returncode != 0:
        subprocess.run(["docker", "volume", "create", vol], check=True, capture_output=True, timeout=600)
        cmd = ["docker", "run", "--rm", "-v", f"{vol}:/w", "-v", f"{image_dir.as_posix()}:/in:ro",
               "alpine:3.20", "sh", "-c",
               # reading the tar through the Windows bind mount fails now and then under load ("read error: Out
               # of memory"): sequential 256 KiB reads through a pipe, and a few attempts
               "rm -rf /w/root && mkdir -p /w/root && dd if=/in/rootfs-nodb.tar bs=256k 2>/dev/null"
               " | tar -xf - -C /w/root && touch /w/.extracted"]
        for attempt in range(3):
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=7200)
            if p.returncode == 0:
                break
            time.sleep(30 * (attempt + 1))
        else:
            raise RuntimeError(f"extracting {item} into {vol} failed 3 times: {p.stderr[-1000:]}")
    return vol


def _trivy_cache() -> str:
    p = common.data_root() / "cache" / "trivy"
    p.mkdir(parents=True, exist_ok=True)
    return p.as_posix()


def _run_baseline(tool: str, item: str, image_dir: Path, commit: str) -> Path:
    """Run a baseline on the item's rootfs tar; the tar is extracted into a named volume (no package DB is
    present, so the tool sees only what it can recognise from the files)."""
    out_dir = common.runs_dir(CORPUS, tool, commit) / item
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = out_dir / f"{tool}.json"
    if raw.exists():
        return raw
    vol = extract_volume(item, image_dir)
    if tool == "syft":
        cmd = ["docker", "run", "--rm", "-v", f"{vol}:/w:ro", "anchore/syft:latest",
               "dir:/w/root", "-o", "json"]
    elif tool == "trivy":
        cmd = ["docker", "run", "--rm", "-v", f"{vol}:/w:ro", "-v", f"{_trivy_cache()}:/root/.cache/",
               "aquasec/trivy:latest", "rootfs", "--list-all-pkgs", "--scanners", "vuln", "--timeout", "120m",
               "--format", "json", "/w/root"]
    else:
        raise ValueError(tool)
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=7200)
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"{tool} failed on {item}: {p.stderr[-800:]}")
    raw.write_text(p.stdout, encoding="utf-8")
    return raw


# ---- scoring ------------------------------------------------------------------------------------------

def _items(split: str) -> list[tuple[str, Path, Path]]:
    return [(i, img, tr) for i, img, tr in corpus_a.items() if common.split_of(CORPUS, i) == split]


def score_item(item: str, img: Path, truth_path: Path, commit: str, baselines: bool = True,
               run_missing: bool = True) -> dict[str, Any]:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    run = common.runs_dir(CORPUS, "firmbom", commit) / item
    if not (run / "scan.json").exists():
        if not run_missing:
            raise FileNotFoundError(run)
        common.run_firmbom(img, run)
    comps, owner = load_firmbom(run)
    counted = [p for p in truth["packages"] if p.get("elf_files")]
    rows = []
    for p in counted:
        cls, comp = classify_firmbom(p, p["elf_files"], comps, owner)
        lic = bool(comp and comp.get("licenses")) if cls == "ok" else None
        rows.append({"package": p["name"], "source": p["source"], "truth_upstream": p["upstream"],
                     "class": cls, "firmbom_name": comp.get("name") if comp else None,
                     "firmbom_version": comp.get("version") if comp else None, "licensed": lic})
    detail: dict[str, Any] = {"item": item, "counted": len(counted), "rows": rows}
    tally: dict[str, int] = {}
    for r in rows:
        tally[r["class"]] = tally.get(r["class"], 0) + 1
    detail["tally"] = tally
    if baselines:
        for tool in BASELINES:
            raw = _run_baseline(tool, item, img.parent, commit)
            rep = baseline_components(tool, raw)
            ok = sum(1 for p in counted if classify_baseline(p, rep) == "ok")
            detail[f"baseline_{tool}"] = {"ok": ok, "counted": len(counted),
                                          "recall": ok / len(counted) if counted else None}
    return detail


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    """Metrics for the items of ``split``. Only ``tool == "firmbom"`` saves metrics; the baselines are reported
    inside the detail for the margin."""
    if tool != "firmbom":
        raise ValueError("A scorer computes firmbom metrics; baselines run inside it")
    details = [score_item(i, img, tr, commit) for i, img, tr in _items(split)]
    counted = sum(d["counted"] for d in details)
    tally: dict[str, int] = {}
    unknown_ok = ok_total = 0
    for d in details:
        for k, v in d["tally"].items():
            tally[k] = tally.get(k, 0) + v
        for r in d["rows"]:
            if r["class"] == "ok":
                ok_total += 1
                unknown_ok += 0 if r["licensed"] else 1
    ok = tally.get("ok", 0)
    wrong = tally.get("wrong_version", 0) + tally.get("misnamed", 0)
    recall = ok / counted if counted else 0.0
    best_base = 0.0
    for tool_name in BASELINES:
        tot = sum(d[f"baseline_{tool_name}"]["ok"] for d in details)
        best_base = max(best_base, tot / counted if counted else 0.0)
    metrics = {
        "A.name_version_recall": recall,
        "A.wrong_rate": wrong / counted if counted else 0.0,
        "A.licence_unknown_rate": unknown_ok / ok_total if ok_total else 0.0,
        "A.recall_margin_vs_best_open": recall - best_base,
    }
    scorecard.save_result(split, commit, "A", metrics, {
        "items": len(details), "counted": counted, "tally": tally, "best_baseline_recall": best_base,
        "per_item": {d["item"]: {k: v for k, v in d.items() if k != "rows"} for d in details}})
    return metrics
