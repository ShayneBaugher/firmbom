"""Round trip on real scan outputs: export (writers), import (sbom_ops.read_sbom), compare with the scan's components.

For every scan directory given (each holding scan.json), the components are rebuilt from scan.json, written as
CycloneDX 1.6, CycloneDX 1.7 and SPDX 2.3, read back, and compared with the rebuilt components. A round trip is
clean when the comparison has no added, removed or changed components and no dependency-edge differences.

    python bench/roundtrip_sboms.py <scan_dir> [<scan_dir> ...]
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from firmbom.sbomtools import sbom_ops
from firmbom.output.cyclonedx import to_cyclonedx
from firmbom.output.spdx import to_spdx

sys.path.insert(0, str(Path(__file__).resolve().parent))
import regen_sboms  # noqa: E402


def check(scan_dir: Path) -> dict:
    comps, root, deps, info = regen_sboms.load(scan_dir)
    expected = sbom_ops.from_components(comps, root, deps)
    out: dict = {"scan": str(scan_dir), "components": len(comps), "results": {}}
    writers = {
        "cdx16": lambda: to_cyclonedx(comps, root, deps, info, None, spec_version="1.6"),
        "cdx17": lambda: to_cyclonedx(comps, root, deps, info, None, spec_version="1.7"),
        "spdx23": lambda: to_spdx(comps, root, deps, root.name, info),
    }
    with tempfile.TemporaryDirectory(dir=os.environ.get("FIRMBOM_TMP") or None) as tmp:
        for name, make in writers.items():
            p = Path(tmp) / f"{name}.json"
            p.write_text(json.dumps(make(), indent=1), encoding="utf-8")
            r = sbom_ops.compare(expected, sbom_ops.read_sbom(p))
            out["results"][name] = {"differences": r["differences"],
                                    "relationships": r["relationships_added"] + r["relationships_removed"],
                                    "added": len(r["added"]), "removed": len(r["removed"]),
                                    "changed": len(r["changed"])}
    out["clean"] = all(v["differences"] == 0 and v["relationships"] == 0 for v in out["results"].values())
    return out


def main(argv: list[str]) -> int:
    rows = [check(Path(a)) for a in argv]
    for r in rows:
        print(f"{Path(r['scan']).name:28s} components={r['components']:4d} clean={r['clean']} " + " ".join(
            f"{k}={v['differences']}/{v['relationships']}" for k, v in r["results"].items()))
    print(f"clean round trips: {sum(r['clean'] for r in rows)}/{len(rows)}")
    return 0 if all(r["clean"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
