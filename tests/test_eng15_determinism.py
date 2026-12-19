"""Determinism over the fixtures: scanning a file twice gives the same node hashes.

As a test it scans a small, fixed sample (the fuzz seeds, where an object address in a library's exception text once made
two runs differ) twice. As a tool it does the whole job:

    python tests/test_eng15_determinism.py twice  OUT.json WORKDIR [ROOT]   # scan every fixture twice, list the files whose
                                                                            # two hashes differ
    python tests/test_eng15_determinism.py hash   OUT.json WORKDIR [ROOT]   # one hash per file, to compare two trees

ROOT defaults to ``tests/fixtures``. A file is scanned when it is 4 bytes to 3 MB and is not a document (pdf, office, images).
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
SKIP_SUFFIX = {".pdf", ".docx", ".xlsx", ".pptx", ".png", ".jpg", ".jpeg", ".gif"}
MIN_BYTES, MAX_BYTES = 4, 3_000_000


def fixture_files(root: Path = FIXTURES) -> list[Path]:
    """Every fixture the check scans, sorted."""
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.suffix.lower() not in SKIP_SUFFIX and MIN_BYTES <= p.stat().st_size <= MAX_BYTES:
            out.append(p)
    return out


def node_hash(path: Path, work: Path) -> str:
    """SHA-256 over every field of every node of one scan (a fresh work directory each time)."""
    from firmbom.extract.engine import Extractor

    shutil.rmtree(work, ignore_errors=True)
    try:
        tree = Extractor(work, isolate=False).scan(path)
    except Exception as ex:  # noqa: BLE001 - an exception is a result too: it must repeat
        return "EXC " + type(ex).__name__
    h = hashlib.sha256()
    for n in tree.nodes:
        d = dataclasses.asdict(n) if dataclasses.is_dataclass(n) else dict(vars(n))
        h.update(json.dumps(d, sort_keys=True, default=str).encode())
    return f"{len(tree.nodes)} {h.hexdigest()}"


def _main(argv: list[str]) -> int:
    mode, out, work = argv[0], Path(argv[1]), Path(argv[2])
    root = Path(argv[3]) if len(argv) > 3 else FIXTURES
    res: dict[str, object] = {}
    for p in fixture_files(root):
        a = node_hash(p, work)
        if mode == "twice":
            b = node_hash(p, work)
            if a != b:
                res[str(p)] = [a, b]
        else:
            res[str(p)] = a
        print(p, flush=True)
    out.write_text(json.dumps(res, indent=1, sort_keys=True), encoding="utf-8")
    print(f"{len(res)} {'differ' if mode == 'twice' else 'hashed'}")
    return 1 if mode == "twice" and res else 0


SAMPLE = [FIXTURES / "hard" / "seeds" / d for d in ("cso", "parallels", "qed", "vma")]


@pytest.mark.parametrize("name", [p.name for p in SAMPLE])
def test_seed_scans_repeat(name, tmp_path):
    root = FIXTURES / "hard" / "seeds" / name
    files = [p for p in fixture_files(root) if p.stat().st_size <= 1_000_000][:6]
    assert files, f"no seeds under {root}"
    for p in files:
        assert node_hash(p, tmp_path / "a") == node_hash(p, tmp_path / "b"), p.name


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
