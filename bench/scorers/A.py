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
A.licence_unknown_rate (share of ok packages whose component has no licence), A.recall_margin_vs_best_open (per
baseline, firmbom's recall minus the baseline's over the items where that baseline ran; the smallest margin),
A.checksec_agreement (per (ELF, feature) agreement of firmbom's hardening section with checksec 2.6.0, the readings
of each item's ``checksec.json`` written by ``corpora.A.add_checksec``; absent when no item has readings).

Baselines run once per baseline key (syft and trivy image ids, trivy's pinned database; ``_baseline_key``), not per
firmbom commit; trivy runs with --skip-db-update. A failed baseline run is recorded in the item's detail and left
out of the margin.

``A.userland_status_share`` (thresholds, applicability area) is not computed here: it needs vulnerability findings
with an applicability status (scans with --vulndb and the applicability work) and a definition of "userland" that
the bench documents do not give.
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
from bench.scorers import _measure as ms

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
        # the tar is streamed to the container's stdin: reading it through the Windows bind mount failed under
        # load ("read error: Out of memory", short reads of an intact file)
        cmd = ["docker", "run", "--rm", "-i", "-v", f"{vol}:/w", "alpine:3.20", "sh", "-c",
               "rm -rf /w/root && mkdir -p /w/root && tar -xf - -C /w/root && touch /w/.extracted"]
        for attempt in range(3):
            with open(image_dir / "rootfs-nodb.tar", "rb") as src:
                p = subprocess.run(cmd, stdin=src, capture_output=True, timeout=7200)
            p.stderr = p.stderr.decode("utf-8", "replace")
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


BASELINE_IMAGES = {"syft": "anchore/syft:latest", "trivy": "aquasec/trivy:latest"}


def _baseline_key() -> str:
    """The baselines' runs depend on their container images and trivy's database, not on the firmbom commit (as
    for corpora F and G): they are keyed by the image ids and the pinned database's UpdatedAt, so every scorecard
    reuses them until one of those changes. syft has no database."""
    parts = []
    for tool, image in BASELINE_IMAGES.items():
        try:
            p = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                               capture_output=True, text=True, timeout=120)
            iid = p.stdout.strip().split(":")[-1][:12] if p.returncode == 0 and p.stdout.strip() else "unknown"
        except (OSError, subprocess.SubprocessError):
            iid = "unknown"
        parts.append(f"{tool}-{iid}")
    tdb = Path(_trivy_cache()) / "trivy" / "db" / "metadata.json"
    try:
        parts.append("tdb-" + "".join(ch for ch in json.loads(tdb.read_text(encoding="utf-8"))["UpdatedAt"][:16]
                                      if ch.isdigit()))
    except (OSError, ValueError, KeyError):
        parts.append("tdb-none")
    return "-".join(parts)


def _run_baseline(tool: str, item: str, image_dir: Path, key: str) -> Path:
    """Run a baseline on the item's rootfs tar; the tar is extracted into a named volume (no package DB is
    present, so the tool sees only what it can recognise from the files). Runs live under
    ``runs/A/baseline/<key>/<item>/<tool>.json`` (``_baseline_key``)."""
    out_dir = common.runs_dir(CORPUS, "baseline", key) / item
    out_dir.mkdir(parents=True, exist_ok=True)
    raw = out_dir / f"{tool}.json"
    if raw.exists():
        return raw
    vol = extract_volume(item, image_dir)
    if tool == "syft":
        cmd = ["docker", "run", "--rm", "-v", f"{vol}:/w:ro", BASELINE_IMAGES["syft"],
               "dir:/w/root", "-o", "json"]
    elif tool == "trivy":
        # the cached database is used as it is (pinned, part of the key): an update inside a run changes the
        # baseline between items of one score and stalled runs that share the cache (see corpus F, 79053656)
        cmd = ["docker", "run", "--rm", "-v", f"{vol}:/w:ro", "-v", f"{_trivy_cache()}:/root/.cache/",
               BASELINE_IMAGES["trivy"], "rootfs", "--list-all-pkgs", "--scanners", "vuln", "--skip-db-update",
               "--timeout", "120m", "--format", "json", "/w/root"]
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


def _rel(firmbom_path: str) -> str:
    """Rootfs path of a firmbom hardening entry ('rootfs-nodb.tar/usr/bin/x' -> 'usr/bin/x')."""
    p = firmbom_path.replace("\\", "/").lstrip("./")
    head, _, rest = p.partition("/")
    return rest if head.endswith(".tar") else p


def checksec_agreement(readings: dict[str, dict], scan: dict[str, Any]) -> dict[str, Any]:
    """Per (binary, feature) agreement between firmbom's hardening section and checksec's readings
    (``{rootfs path: checksec JSON}``, corpus A ``checksec.json``). Only binaries that firmbom's hardening section
    lists are compared (``covered``), and only features both sides decide: checksec's definite answers
    (``_j_match.checksec_compared``) minus the ones firmbom reports as ``unknown``."""
    from bench.scorers._j_match import FIRMBOM_FEATURE, checksec_compared, checksec_missing
    fb: dict[str, tuple[set[str], set[str]]] = {}
    for b in ((scan.get("hardening") or {}).get("binaries") or []):
        miss = {FIRMBOM_FEATURE.get(str(x).strip()) for x in b.get("missing", []) or []} - {None}
        unk = {FIRMBOM_FEATURE.get(str(x).strip()) for x in b.get("unknown", []) or []} - {None}
        fb[_rel(str(b.get("path", "")))] = (miss, unk)  # type: ignore[assignment]
    compared = agree = covered = 0
    disagree: list[dict[str, Any]] = []
    for path, reading in sorted(readings.items()):
        rel = path.lstrip("/")
        if rel not in fb:
            continue
        covered += 1
        miss, unk = fb[rel]
        for f in sorted(checksec_compared(reading) - unk):
            compared += 1
            if (f in checksec_missing(reading)) == (f in miss):
                agree += 1
            else:
                disagree.append({"path": rel, "feature": f, "checksec_missing": f in checksec_missing(reading)})
    return {"binaries": len(readings), "covered": covered, "compared": compared, "agree": agree,
            "disagreements": disagree}


def _owners(pkg: dict[str, Any], paths: list[str], owner: dict[str, str], idx: dict, comps: dict) -> list[ms.Owner]:
    """The distinct components owning the package's files, with the name and version checks of this scorer."""
    out, seen = [], set()
    for p in paths:
        ref = owner.get(p)
        if ref is None or ref in seen:
            continue
        seen.add(ref)
        c = _component(ref, comps)
        out.append(ms.Owner(name=c["name"], version=c["version"],
                            borrowed=bool(idx.get(ref, {}).get("borrowed")),
                            name_ok=name_matches(pkg, c["name"]),
                            version_ok=bool(c["version"]) and version_key(c["version"]) == version_key(pkg["upstream"])))
    return out


def _file_pkgs(truth: dict[str, Any]) -> tuple[dict[str, set[str]], dict[str, dict[str, Any]]]:
    """rootfs path -> names of the installed packages owning it; package name -> package."""
    file_pkgs: dict[str, set[str]] = {}
    for p in truth["packages"]:
        for f in p.get("files") or []:
            file_pkgs.setdefault(f, set()).add(p["name"])
    return file_pkgs, {p["name"]: p for p in truth["packages"]}


def _phantoms(truth: dict[str, Any], idx: dict, owner: dict[str, str]) -> tuple[list[dict[str, Any]], int]:
    """M3: library/application components whose every file is owned by installed packages, none of them the
    component's own project. Returns (phantoms, count of the majority-foreign diagnostic variant)."""
    file_pkgs, by_name = _file_pkgs(truth)
    owned: dict[str, list[str]] = {}
    for path, ref in owner.items():
        owned.setdefault(ref, []).append(path)

    def name_match(pn: str, cn: str | None) -> bool:
        return name_matches(by_name[pn], cn)

    found: list[dict[str, Any]] = []
    majority = 0
    for ref, c in idx.items():
        if c["type"] not in ms.PHANTOM_TYPES:
            continue
        files = owned.get(ref, [])
        verdict, det = ms.phantom_verdict(c["name"], files, file_pkgs, name_match)
        if verdict == "phantom":
            found.append({"ref": ref, "name": c["name"], "version": c["version"], "file_count": len(files),
                          "files": sorted(files)[:5], "packages": det["packages"]})
        if ms.majority_foreign(c["name"], files, file_pkgs, name_match):
            majority += 1
    return found, majority


def _phantoms_scanfiles(truth: dict[str, Any], idx: dict) -> list[dict[str, Any]]:
    """M3 variant (scanfiles): the same verdict as ``_phantoms``, but over the file list scan.json reports for each
    component (its ``files``), not over tree.jsonl ownership. A component is a phantom when every file it lists is
    owned in the truth by installed packages, none of them the component's own project."""
    file_pkgs, by_name = _file_pkgs(truth)

    def name_match(pn: str, cn: str | None) -> bool:
        return name_matches(by_name[pn], cn)

    found: list[dict[str, Any]] = []
    for ref, c in idx.items():
        if c["type"] not in ms.PHANTOM_TYPES:
            continue
        files = ms.scan_files(c.get("files") or [])
        if not files:
            continue
        verdict, det = ms.phantom_verdict(c["name"], files, file_pkgs, name_match)
        if verdict == "phantom":
            found.append({"ref": ref, "name": c["name"], "version": c["version"], "file_count": len(files),
                          "files": sorted(files)[:5], "packages": det["packages"]})
    return found


def _labelled(item: str, truth: dict[str, Any], idx: dict, owner: dict[str, str]) -> list[dict[str, Any]]:
    """M4 labels: a reported library/application with a confidence, owning only truth-package files, is right when
    a package of its name owns those files at its upstream version; wrong when the name or version contradicts
    them. Unversioned claims and components with unexplained files are not labelled."""
    file_pkgs, by_name = _file_pkgs(truth)
    owned: dict[str, list[str]] = {}
    for path, ref in owner.items():
        owned.setdefault(ref, []).append(path)
    out = []
    for ref, c in idx.items():
        if c["type"] not in ms.PHANTOM_TYPES or c["confidence"] is None:
            continue
        files = owned.get(ref, [])
        if not files or any(f not in file_pkgs for f in files):
            continue
        pkgs = set().union(*(file_pkgs[f] for f in files))
        matched = [by_name[pn] for pn in sorted(pkgs) if name_matches(by_name[pn], c["name"])]
        if matched:
            if not c["version"]:
                continue
            label = "right" if any(version_key(c["version"]) == version_key(p["upstream"]) for p in matched) \
                else "wrong"
        else:
            label = "wrong"
        out.append(ms.label_record(item, c["name"], c["version"], c["confidence"], label))
    return out


def score_item(item: str, img: Path, truth_path: Path, commit: str, baselines: bool = True,
               run_missing: bool = True, baseline_key: str | None = None) -> dict[str, Any]:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    # packages listed under /bin or /sbin on a usr-merged image own ELF files the builder did not see (M5)
    truth, repaired = ms.repair_truth(truth, truth_path.parent / "rootfs-nodb.tar")
    run = common.runs_dir(CORPUS, "firmbom", commit) / item
    if not (run / "scan.json").exists():
        if not run_missing:
            raise FileNotFoundError(run)
        common.run_firmbom(img, run)
    comps, owner = load_firmbom(run)
    idx = ms.component_index(ms.load_scan(run))
    counted = [p for p in truth["packages"] if p.get("elf_files")]
    rows = []
    for p in counted:
        cls, comp = classify_firmbom(p, p["elf_files"], comps, owner)
        lic = bool(comp and comp.get("licenses")) if cls == "ok" else None
        cause = None
        if cls != "ok":
            owners = _owners(p, p["elf_files"], owner, idx, comps)
            named_exist = any(name_matches(p, c["name"]) for c in idx.values())
            cause = ms.package_cause(True, owners, named_exist)
        rows.append({"package": p["name"], "source": p["source"], "truth_upstream": p["upstream"],
                     "class": cls, "firmbom_name": comp.get("name") if comp else None,
                     "firmbom_version": comp.get("version") if comp else None, "licensed": lic, "cause": cause})
    phantoms, phantom_majority = _phantoms(truth, idx, owner)
    detail: dict[str, Any] = {"item": item, "counted": len(counted), "rows": rows,
                              "binaries": truth.get("elf_file_count", 0), "phantoms": phantoms,
                              "phantom_majority_variant": phantom_majority,
                              "phantoms_scanfiles": _phantoms_scanfiles(truth, idx),
                              "labelled": _labelled(item, truth, idx, owner), "truth_repairs": repaired}
    tally: dict[str, int] = {}
    for r in rows:
        tally[r["class"]] = tally.get(r["class"], 0) + 1
    detail["tally"] = tally
    ck = truth_path.parent / "checksec.json"
    if ck.exists():
        scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
        detail["checksec"] = checksec_agreement(json.loads(ck.read_text(encoding="utf-8")).get("readings", {}), scan)
    if baselines:
        key = baseline_key or _baseline_key()
        for tool in BASELINES:
            # one failed baseline run is recorded and left out of the margin; it does not lose the item or the score
            try:
                raw = _run_baseline(tool, item, img.parent, key)
                rep = baseline_components(tool, raw)
            except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as e:
                detail[f"baseline_{tool}"] = {"error": f"{type(e).__name__}: {str(e)[:300]}", "counted": len(counted)}
                continue
            ok = sum(1 for p in counted if classify_baseline(p, rep) == "ok")
            detail[f"baseline_{tool}"] = {"ok": ok, "counted": len(counted),
                                          "recall": ok / len(counted) if counted else None}
    return detail


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    """Metrics for the items of ``split``. Only ``tool == "firmbom"`` saves metrics; the baselines are reported
    inside the detail for the margin."""
    if tool != "firmbom":
        raise ValueError("A scorer computes firmbom metrics; baselines run inside it")
    key = _baseline_key()
    details = [score_item(i, img, tr, commit, baseline_key=key) for i, img, tr in _items(split)]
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
    # margin: per baseline, over the items where that baseline ran, firmbom's recall on the same items minus the
    # baseline's; the best (smallest) margin counts. An item whose baseline failed is listed, not counted.
    margins: dict[str, dict[str, Any]] = {}
    for tool_name in BASELINES:
        ran = [d for d in details if "ok" in d.get(f"baseline_{tool_name}", {})]
        n = sum(d["counted"] for d in ran)
        if not n:
            continue
        base_r = sum(d[f"baseline_{tool_name}"]["ok"] for d in ran) / n
        fb_r = sum(d["tally"].get("ok", 0) for d in ran) / n
        margins[tool_name] = {"items": len(ran), "counted": n, "baseline_recall": base_r,
                              "firmbom_recall_same_items": fb_r, "margin": fb_r - base_r,
                              "failed_items": [d["item"] for d in details if d not in ran]}
    metrics: dict[str, float] = {
        "A.name_version_recall": recall,
        "A.wrong_rate": wrong / counted if counted else 0.0,
        "A.licence_unknown_rate": unknown_ok / ok_total if ok_total else 0.0,
    }
    if margins:
        metrics["A.recall_margin_vs_best_open"] = min(v["margin"] for v in margins.values())
    ck = [d["checksec"] for d in details if "checksec" in d]
    ck_compared = sum(c["compared"] for c in ck)
    if ck_compared:
        metrics["A.checksec_agreement"] = sum(c["agree"] for c in ck) / ck_compared
    binaries = sum(d["binaries"] for d in details)
    phantom_n = sum(len(d["phantoms"]) for d in details)
    metrics["A.phantom_per_100_binaries"] = ms.phantom_metric(phantom_n, binaries)
    # variant: the file list each component reports in scan.json (see _phantoms_scanfiles)
    metrics["A.phantom_scanfiles_per_100_binaries"] = ms.phantom_metric(
        sum(len(d["phantoms_scanfiles"]) for d in details), binaries)
    causes = ms.cause_table(r["cause"] for d in details for r in d["rows"] if r["class"] != "ok")
    labelled = [x for d in details for x in d["labelled"]]
    phantom_examples = [dict(p, item=d["item"]) for d in details for p in d["phantoms"]]
    best_base = max((v["baseline_recall"] for v in margins.values()), default=None)
    scorecard.save_result(split, commit, "A", metrics, {
        "items": len(details), "counted": counted, "tally": tally, "best_baseline_recall": best_base,
        "baseline_runs": key, "baselines": margins,
        "checksec": {"items_with_readings": len(ck), "compared": ck_compared,
                     "binaries": sum(c["binaries"] for c in ck), "covered": sum(c["covered"] for c in ck),
                     "disagreement_examples": [x for c in ck for x in c["disagreements"]][:50],
                     "note": None if ck else "no checksec.json in the items: run corpora.A.add_checksec()"},
        "binaries": binaries, "phantoms": phantom_n, "phantom_examples": phantom_examples,
        "phantom_majority_variant_per_100": ms.phantom_metric(sum(d["phantom_majority_variant"] for d in details),
                                                              binaries),
        "miss_causes": causes, "labelled_components": labelled,
        "per_item": {d["item"]: {k: (v if k != "checksec" else {kk: vv for kk, vv in v.items()
                                                                  if kk != "disagreements"})
                                 for k, v in d.items() if k not in ("rows", "labelled")} for d in details}})
    return metrics
