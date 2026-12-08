"""Corpus G orchestrator (runs inside the builder container). Imports the tree generator from _g_container.py and
the packer registry from _g_packers.py; both are mounted from bench/corpora.

For each seed: generate the input tree, snapshot it (the truth source), then for each format build the image into
``items/<format>-s<seed>/image.<ext>`` and write ``truth.json`` with the rule the format applies. A builder that
fails is recorded in ``build_report.json`` and its item is removed; the run continues.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path

from _g_container import gen_tree, sha256_path, snapshot
from _g_packers import REGISTRY, Spec

RULE_ALL = "regular files, symlinks and directories of the input tree; hard links are regular files at both names"
RULE_NO_SYMLINKS = ("regular files and directories of the input tree; symlinks are not representable in this format "
                    "and are not in truth; hard links are regular files at both names")
RULE_FLAT = ("flat archive: only regular files of the input tree, each under its basename; directories and "
             "symlinks are not representable and are not in truth")
RULE_CONTAINER = ("the input tree is the content of the innermost filesystem or archive described by the format; "
                  "other partitions or containers in the image hold extra content that is not in truth")


CONTAINER_PREFIXES = ("disk-", "qcow2-", "vmdk-", "nest-", "uimage-", "fit-", "simg-")


def truth_for(base: dict, spec: Spec, container: bool) -> tuple[dict, str]:
    if spec.flat:
        files = []
        seen = set()
        for f in base["files"]:
            name = os.path.basename(f["path"])
            if name in seen:
                raise RuntimeError(f"flat truth: duplicate basename {name}")
            seen.add(name)
            files.append({**f, "path": name})
        truth = {"files": sorted(files, key=lambda x: x["path"]), "symlinks": [], "directories": []}
        rule = RULE_FLAT
    elif spec.drop_symlinks:
        truth = {"files": base["files"], "symlinks": [], "directories": base["directories"]}
        rule = RULE_NO_SYMLINKS
    else:
        truth = {"files": base["files"], "symlinks": base["symlinks"], "directories": base["directories"]}
        rule = RULE_ALL
    if container:
        rule = RULE_CONTAINER + "; " + rule
    return truth, rule


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", nargs="+", type=int, required=True)
    ap.add_argument("--formats", nargs="+", required=True)
    a = ap.parse_args()
    formats = sorted(REGISTRY) if a.formats == ["all"] else a.formats
    for f in formats:
        if f not in REGISTRY:
            raise SystemExit(f"unknown format {f}")
    out_root = Path(a.out)
    work = Path("/work")
    work.mkdir(exist_ok=True)
    report: dict = {"built": [], "failed": {}}
    for seed in a.seeds:
        tree = work / f"tree-s{seed}"
        if tree.exists():
            shutil.rmtree(tree)
        gen_tree(tree, seed)
        base = snapshot(tree)
        for key in formats:
            spec = REGISTRY[key]
            item = f"{key}-s{seed}"
            d = out_root / "items" / item
            if d.exists():
                shutil.rmtree(d)
            d.mkdir(parents=True)
            scratch = work / f"scratch-{item}"
            if scratch.exists():
                shutil.rmtree(scratch)
            scratch.mkdir(parents=True)
            # build in the container's own filesystem (fast), copy the finished image onto the volume once
            built = scratch / f"image.{spec.ext}"
            image = d / f"image.{spec.ext}"
            try:
                spec.fn(tree, built, scratch)
                shutil.copyfile(built, image)
                container = key.startswith(CONTAINER_PREFIXES)
                truth, rule = truth_for(base, spec, container)
                doc = {"item": item, "format": key, "format_description": spec.desc, "seed": seed,
                       "rule": rule + "; lost+found created by mke2fs is not in truth",
                       "image_sha256": sha256_path(built), **truth}
                (d / "truth.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                              encoding="utf-8")
                report["built"].append({"item": item, "bytes": built.stat().st_size, "files": len(truth["files"])})
                print(item, built.stat().st_size, len(truth["files"]), flush=True)
            except Exception as exc:  # noqa: BLE001 - every builder failure is recorded, not fatal
                shutil.rmtree(d, ignore_errors=True)
                report["failed"][item] = str(exc)[-600:]
                print("FAILED", item, str(exc)[-200:].replace("\n", " "), flush=True)
            finally:
                shutil.rmtree(scratch, ignore_errors=True)
    (out_root / "build_report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
