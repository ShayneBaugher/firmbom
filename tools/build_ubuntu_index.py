"""Build data/ubuntu_index.json.xz: per Ubuntu release, the binary packages that release has only ever shipped in
one version.

    python tools/build_ubuntu_index.py OUT.json.xz RELEASE=PACKAGES.xz[,PACKAGES.xz...] [RELEASE=...]

Each RELEASE (``22.04``) is given the Packages.xz files of all its suites (jammy, jammy-updates, jammy-security) for
one architecture. A package listed in exactly one version across them is kept with that version and its source
package; a package updated after release (several versions) is left out, because the list cannot say which one an
image holds. Source of the lists: http://archive.ubuntu.com/ubuntu/dists/<suite>/main/binary-amd64/Packages.xz
"""
from __future__ import annotations

import hashlib
import json
import lzma
import sys
from pathlib import Path

FORMAT = "firmbom-ubuntu-index/1"


def stanzas(path: Path):
    text = lzma.open(path).read().decode("utf-8", "replace")
    for block in text.split("\n\n"):
        fields = {}
        for line in block.splitlines():
            if line[:1] in (" ", "\t") or ": " not in line:
                continue
            k, v = line.split(": ", 1)
            fields[k] = v
        if fields.get("Package") and fields.get("Version"):
            yield fields


def build(spec: dict[str, list[Path]]) -> dict:
    releases = {}
    for release, files in spec.items():
        seen: dict[str, set[tuple[str, str]]] = {}
        for f in files:
            for s in stanzas(f):
                src = (s.get("Source") or s["Package"]).split(" ", 1)[0]
                seen.setdefault(s["Package"], set()).add((s["Version"], src))
        packages = {p: list(next(iter(v))) for p, v in sorted(seen.items()) if len({x[0] for x in v}) == 1}
        releases[release] = {
            "lists": [{"file": f.name, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()} for f in files],
            "packages": packages}
    return {"format": FORMAT, "releases": releases}


def main(argv: list[str]) -> int:
    out = Path(argv[0])
    spec = {}
    for arg in argv[1:]:
        release, _, files = arg.partition("=")
        spec[release] = [Path(f) for f in files.split(",")]
    data = build(spec)
    with lzma.open(out, "wt", encoding="utf-8") as f:
        json.dump(data, f, separators=(",", ":"), sort_keys=True)
    for r, e in data["releases"].items():
        print(r, len(e["packages"]), "single-version packages")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
