"""Corpus H: hostile inputs, one family of traps per firmbom handler.

Truth is construction: every input is generated here from a valid seed (Python or the tools image in
``bench/docker/H``) and mutated by a named family. The corpus measures no-crash / no-hang / resource ceilings,
not identification, so ``truth.json`` records the trap and the limits the scan must stay within.

Build:  python -m bench build H          (writes items, manifests/H.json and splits/H.json)
Verify: python -m bench verify H
"""

from __future__ import annotations

import json

from ..common import assign, corpus_dir, save_manifest, sha256_file
from . import _h_gen

CORPUS = "H"


def build(limit: int | None = None) -> list[dict]:
    root = corpus_dir(CORPUS)
    formats, missing = _h_gen.seeds(root / "seeds")
    plan = _h_gen.plan(formats)
    if limit:
        plan = plan[:limit]
    manifest = {"corpus": CORPUS, "generator": "bench/corpora/H.py, _h_gen.py, _h_seeds.py",
                "tools_image": "firmbom-bench-h-tools:1 (bench/docker/H/Dockerfile)", "items": {}}
    for it in plan:
        d = root / "items" / it["id"]
        d.mkdir(parents=True, exist_ok=True)
        inp = d / "input.bin"
        inp.write_bytes(it["data"])
        truth = {
            "item": it["id"],
            "handler": it["handler"],
            "trap": it["trap"],
            "description": it["description"],
            "source": "construction",
            "input_bytes": len(it["data"]),
            "limits": dict(_h_gen.LIMITS),
            "expected_decompressed_bytes": it.get("expected_decompressed"),
            "must_find": it.get("must_find", []),
            "expected_outcome": "handled without traceback, timeout or resource breach",
        }
        tp = d / "truth.json"
        tp.write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        rel_in = f"items/{it['id']}/input.bin"
        rel_t = f"items/{it['id']}/truth.json"
        manifest["items"][it["id"]] = {
            "files": {rel_in: sha256_file(inp), rel_t: sha256_file(tp)},
            "handler": it["handler"], "trap": it["trap"], "bytes": len(it["data"]),
        }
    save_manifest(CORPUS, manifest)
    assign(CORPUS, [it["id"] for it in plan])
    (root / "build.json").write_text(json.dumps({"items": len(plan), "missing_seeds": missing}, indent=1,
                                                sort_keys=True), encoding="utf-8")
    return plan


def items() -> list[tuple[str, object, object]]:
    root = corpus_dir(CORPUS)
    out = []
    for d in sorted((root / "items").iterdir()) if (root / "items").exists() else []:
        if (d / "input.bin").exists() and (d / "truth.json").exists():
            out.append((d.name, d / "input.bin", d / "truth.json"))
    return out
