"""Scorer for corpus B (OpenWrt and Buildroot build-system truth). Does not import firmbom.

Policy. Corpus B measures identification "when no distribution binary matches". firmbom is run with its
default options only: no --debuginfod, no knowledge-base (--known-files) flags, no --vex, and no vulnerability
database (--vulndb is not needed to identify components). The only arguments passed are ``-w`` (a work
directory on D:, because firmbom's default temporary directory is on C:) and the item image.

For each item of the split, every truth package that owns at least one ELF file is classified by the firmbom
components that own those files (``tree.jsonl``: a file row's ``component`` names a ``bom_ref`` of ``scan.json``).
Truth identity (``_b_match.truth_identity``): the binary name, the source directory basename from the OpenWrt
Makefile map (ipk ``Source`` as fallback), and the Makefile's PKG_NAME. An in-tree kernel module (kmod-* under
package/kernel/linux) is identified by the Linux kernel at the image's kernel version. Outcome rules:

  ok, unversioned, wrong_version, misnamed, missing   (see ``_b_match.py``)

Kernel modules stay in the denominator and are also reported separately in ``by_category``.

Metrics (per split, OpenWrt and Buildroot combined):
  B.name_version_recall  = ok / truth packages with an ELF file
  B.wrong_rate           = (wrong_version + misnamed) / (ok + unversioned + wrong_version + misnamed)

The detail keeps, besides the metrics:
  by_kind      the same counts for ``openwrt-rootfs`` and ``buildroot-rootfs``
  by_category  the same counts for kernel modules (``kmod-*``) and userland packages
  source       how each OpenWrt truth package's source identity was found (makefile / ipk / none) and the
               Makefile-vs-ipk disagreements
  per_item     counts, run status and the wrong examples of each item
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .. import common
from ..corpora import B as corpus_b
from ..scorecard import save_result
from . import _b_match as m
from . import _measure as ms
from .A import name_key, version_key

CORPUS = "B"
OUTCOMES = (m.OK, m.UNVERSIONED, m.WRONG_VERSION, m.MISNAMED, m.MISSING)


def _run_args(item: str, commit: str) -> list[str]:
    work = common.data_root() / "tmp" / f"work-{commit}-{item}"
    return ["-w", str(work)]


def _ensure_run(item: str, image: Path, commit: str, tool: str) -> Path:
    out = common.runs_dir(CORPUS, tool, commit) / item
    if not (out / "scan.json").exists():
        if tool != "firmbom":
            raise ValueError(f"unknown tool {tool}")
        common.run_firmbom(image, out, _run_args(item, commit))
    return out


def _load_components(scan: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """bom_ref -> (name, version)."""
    out: dict[str, tuple[str, str]] = {}
    for c in scan.get("components", []) or []:
        ref = c.get("bom_ref")
        if ref:
            out[ref] = (c.get("name") or "", c.get("version") or "")
    return out


def _file_owners(run: Path, comps: dict[str, tuple[str, str]], wanted: set[str]) -> dict[str, list[tuple[str, str]]]:
    """For each wanted rootfs path (e.g. /bin/busybox), the owning components (name, version) from tree.jsonl."""
    owners: dict[str, list[tuple[str, str]]] = {}
    tree = run / "tree.jsonl"
    if not tree.exists():
        return owners
    with open(tree, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            rel = row.get("rel")
            if row.get("kind") != "file" or rel not in wanted:
                continue
            ref = row.get("component")
            if not ref:
                continue
            owners.setdefault(rel, []).append(comps.get(ref, (ref, "")))
    return owners


def _category(name: str) -> str:
    return "kernel_module" if name.startswith("kmod-") else "userland"


def _file_owner_refs(run: Path, wanted: set[str]) -> dict[str, list[str]]:
    """For each wanted rootfs path, the bom_refs owning it (tree.jsonl)."""
    refs: dict[str, list[str]] = {}
    with open(run / "tree.jsonl", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            rel = row.get("rel")
            if row.get("kind") == "file" and rel in wanted and row.get("component"):
                refs.setdefault(rel, []).append(row["component"])
    return refs


def _same_name(name: str | None, names: list[str]) -> bool:
    k = name_key(name)
    return bool(k) and k in {name_key(n) for n in names}


def _classify_all(truth: dict[str, Any], packages: list[dict[str, Any]],
                  owners: dict[str, list[tuple[str, str]]], idx: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    kernel_version = truth.get("kernel_version", "")
    borrowed = {(c["name"], c["version"]) for c in idx.values() if c["borrowed"]}
    out = []
    for p in packages:
        names, version = m.truth_identity(
            p["name"], p.get("version", ""), p.get("source_basename", ""), p.get("src_pkg_name", ""),
            bool(p.get("in_tree_kernel")), kernel_version, p.get("elf_files") or [])
        pair: list[tuple[str, str]] = []
        for e in p["elf_files"]:
            pair.extend(owners.get(e, []))
        outcome = m.classify(names, version, pair)
        cause = None
        if outcome != m.OK:
            seen = dict.fromkeys(pair)  # distinct (name, version) owners, in order
            owner_list = [ms.Owner(name=n, version=v, borrowed=(n, v) in borrowed,
                                   name_ok=_same_name(n, names),
                                   version_ok=bool(v) and version_key(v) == version_key(version))
                          for n, v in seen]
            named_exist = any(_same_name(c["name"], names) for c in idx.values())
            cause = ms.package_cause(p.get("source_method", "none") != "none", owner_list, named_exist)
        out.append({"name": p["name"], "version": p.get("version", ""), "category": _category(p["name"]),
                    "source_method": p.get("source_method", "none"),
                    "identity_names": names, "identity_version": version,
                    "outcome": outcome, "cause": cause,
                    "elf_files": p["elf_files"][:5],
                    "owners": sorted({f"{n}@{v}" for n, v in pair})[:6]})
    return out


def _labelled(item: str, truth: dict[str, Any], elf_pkgs: list[dict[str, Any]], refs: dict[str, list[str]],
              idx: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """M4 labels, as in corpus A: a reported library/application with a confidence and a version is right when a
    truth package it owns files of has its name and version; wrong otherwise."""
    kernel_version = truth.get("kernel_version", "")
    by_ref: dict[str, list[tuple[list[str], str]]] = {}
    for p in elf_pkgs:
        names, version = m.truth_identity(
            p["name"], p.get("version", ""), p.get("source_basename", ""), p.get("src_pkg_name", ""),
            bool(p.get("in_tree_kernel")), kernel_version, p.get("elf_files") or [])
        for f in p["elf_files"]:
            for ref in refs.get(f, []):
                by_ref.setdefault(ref, []).append((names, version))
    out = []
    for ref, idents in by_ref.items():
        c = idx.get(ref)
        if not c or c["type"] not in ms.PHANTOM_TYPES or c["confidence"] is None or not c["version"]:
            continue
        right = any(_same_name(c["name"], names) and version_key(c["version"]) == version_key(v)
                    for names, v in idents)
        out.append(ms.label_record(item, c["name"], c["version"], c["confidence"], "right" if right else "wrong"))
    return out


def _score_item(truth: dict[str, Any], run: Path) -> dict[str, Any]:
    run_rec: dict[str, Any] = {}
    if (run / "run.json").exists():
        run_rec = json.loads((run / "run.json").read_text(encoding="utf-8"))
    res: dict[str, Any] = {"kind": truth.get("kind", ""), "run_exit": run_rec.get("exit"), "packages": []}
    elf_pkgs = [p for p in truth["packages"] if p.get("elf_files")]
    if not (run / "scan.json").exists():
        res["error"] = f"no scan.json (exit {run_rec.get('exit')})"
        res["packages"] = [{"name": p["name"], "version": p.get("version", ""), "category": _category(p["name"]),
                            "source_method": p.get("source_method", "none"), "outcome": m.MISSING,
                            "cause": "undetermined", "elf_files": p["elf_files"][:5], "owners": []}
                           for p in elf_pkgs]
        return res
    scan = json.loads((run / "scan.json").read_text(encoding="utf-8"))
    comps = _load_components(scan)
    idx = ms.component_index(scan)
    wanted = {e for p in elf_pkgs for e in p["elf_files"]}
    owners = _file_owners(run, comps, wanted)
    res["packages"] = _classify_all(truth, elf_pkgs, owners, idx)
    res["labelled"] = _labelled(run.name, truth, elf_pkgs, _file_owner_refs(run, wanted), idx)
    return res


def _counts(records: list[dict[str, Any]]) -> dict[str, int]:
    c = {k: 0 for k in OUTCOMES}
    for r in records:
        c[r["outcome"]] += 1
    return c


def _rates(counts: dict[str, int]) -> dict[str, Any]:
    total = sum(counts.values())
    ok = counts[m.OK]
    answered = ok + counts[m.UNVERSIONED] + counts[m.WRONG_VERSION] + counts[m.MISNAMED]
    wrong = counts[m.WRONG_VERSION] + counts[m.MISNAMED]
    return {"total": total, "counts": counts,
            "name_version_recall": round(ok / total, 4) if total else None,
            "wrong_rate": round(wrong / answered, 4) if answered else None}


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    items = [(i, img, tp) for i, img, tp in corpus_b.items() if common.split_of(CORPUS, i) == split]
    per_item: dict[str, Any] = {}
    all_main: list[dict[str, Any]] = []
    labelled: list[dict[str, Any]] = []
    by_kind: dict[str, list[dict[str, Any]]] = {}
    by_cat: dict[str, list[dict[str, Any]]] = {}
    methods: dict[str, int] = {}
    for item, img, tp in items:
        truth = json.loads(tp.read_text(encoding="utf-8"))
        run = _ensure_run(item, img, commit, tool)
        res = _score_item(truth, run)
        kind = res["kind"] or "unknown"
        all_main += res["packages"]
        labelled += res.get("labelled", [])
        by_kind.setdefault(kind, []).extend(res["packages"])
        for r in res["packages"]:
            by_cat.setdefault(r["category"], []).append(r)
            methods[r["source_method"]] = methods.get(r["source_method"], 0) + 1
        per_item[item] = {"kind": kind, "run_exit": res["run_exit"], "error": res.get("error", ""),
                          "kernel_version": truth.get("kernel_version", ""),
                          "counts": _counts(res["packages"]),
                          "wrong_examples": [r for r in res["packages"]
                                             if r["outcome"] in (m.WRONG_VERSION, m.MISNAMED)][:25]}
    overall = _rates(_counts(all_main))
    metrics: dict[str, float] = {}
    if overall["name_version_recall"] is not None:
        metrics["B.name_version_recall"] = overall["name_version_recall"]
    if overall["wrong_rate"] is not None:
        metrics["B.wrong_rate"] = overall["wrong_rate"]
    detail = {
        "split": split, "commit": commit, "tool": tool, "items": sorted(i for i, _, _ in items),
        "firmbom_args": "default options (-w work dir only)",
        "miss_causes": ms.cause_table(r["cause"] for r in all_main if r["outcome"] != m.OK),
        "labelled_components": labelled,
        "combined": overall,
        "by_kind": {k: _rates(_counts(v)) for k, v in by_kind.items()},
        "by_category": {k: _rates(_counts(v)) for k, v in by_cat.items()},
        "source_method_counts": methods,
        "per_item": per_item,
        "rules": {"ok": "identity name matches and same upstream version",
                  "unversioned": "identity name matches, firmbom gives no version",
                  "wrong_version": "identity name matches, different upstream version",
                  "misnamed": "owners exist, none name-matches",
                  "missing": "no owner for any ELF file",
                  "identity": "binary name; source dir basename (Makefile map, ipk Source fallback); PKG_NAME; "
                              "in-tree kmod -> linux/linux_kernel/kernel at the image kernel version"},
    }
    save_result(split, commit, "B", metrics, detail)
    return metrics
