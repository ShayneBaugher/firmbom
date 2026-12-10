"""Rewrite SBOM outputs from an existing scan.json, without scanning again.

scan.json holds every component in full (``asdict`` of the model), so the writers can be run on it: this is how the
newer formats (CycloneDX 1.7, SPDX 3.0.1) are produced for scans made before they existed, and how the writers are
compared with the outputs they replaced. Vulnerability findings are not in scan.json and are left out, so
``sbom.cdx.json`` regenerated here is compared with the original on components and dependencies only.

    python bench/regen_sboms.py <scan_dir> <out_dir> [--formats cdx16 cdx17 spdx23 spdx3]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from firmbom.model import Component, Evidence
from firmbom.output.cyclonedx import to_cyclonedx
from firmbom.output.spdx import to_spdx
from firmbom.output.spdx3 import to_spdx3


def _component(d: dict) -> Component:
    d = dict(d)
    d["evidence"] = [Evidence(**e) for e in d.get("evidence", [])]
    count = d.pop("file_count", None)
    c = Component(**{k: v for k, v in d.items() if k in Component.__dataclass_fields__})
    if count:
        c.properties.setdefault("firmbom:file_count", str(count))
    return c


def load(scan_dir: Path) -> tuple[list[Component], Component, dict[str, list[str]], dict]:
    scan = json.loads((scan_dir / "scan.json").read_text(encoding="utf-8"))
    comps = [_component(d) for d in scan["components"]]
    root = _component(scan["root"])
    info = {k: v for k, v in (scan.get("info") or {}).items() if not isinstance(v, dict)}
    info.update({f"coverage.{k}": v for k, v in (scan.get("coverage") or {}).items()
                 if not isinstance(v, (dict, list))})
    return comps, root, scan.get("dependencies") or {}, info


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("scan_dir", type=Path)
    ap.add_argument("out_dir", type=Path)
    ap.add_argument("--formats", nargs="+", default=["cdx16", "cdx17", "spdx23", "spdx3"],
                    choices=["cdx16", "cdx17", "spdx23", "spdx3"])
    args = ap.parse_args(argv)
    comps, root, deps, info = load(args.scan_dir)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    outputs = {
        "cdx16": ("sbom.cdx.json", lambda: to_cyclonedx(comps, root, deps, info, None, spec_version="1.6")),
        "cdx17": ("sbom.cdx17.json", lambda: to_cyclonedx(comps, root, deps, info, None, spec_version="1.7")),
        "spdx23": ("sbom.spdx.json", lambda: to_spdx(comps, root, deps, root.name, info)),
        "spdx3": ("sbom.spdx3.json", lambda: to_spdx3(comps, root, deps, root.name, info)),
    }
    for key in args.formats:
        name, make = outputs[key]
        (args.out_dir / name).write_text(json.dumps(make(), indent=1), encoding="utf-8")
        print(f"wrote {args.out_dir / name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
