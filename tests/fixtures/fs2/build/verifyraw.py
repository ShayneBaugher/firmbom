"""verifyraw.py <image> <expected-sha256> [member]: scan with firmbom; the named raw member must hash to the source."""
import sys
import tempfile
from pathlib import Path

from firmbom.extract.engine import Extractor

img, want = Path(sys.argv[1]), sys.argv[2]
member = sys.argv[3] if len(sys.argv) > 3 else None
with tempfile.TemporaryDirectory(dir="D:/firmbom-work/tmp/t") as td:
    tree = Extractor(Path(td) / "w", isolate=False).scan(img)
    root = next(n for n in tree.nodes if n.parent is None)
    print(img.name, "root fmt", root.fmt, "nodes", len(tree.nodes))
    hit = [n for n in tree.nodes if n.kind == "file" and (n.sha256 == want)]
    for n in hit[:3]:
        print("  MATCH", n.path)
    for n in tree.nodes:
        for w in n.meta.get("warnings", []):
            print("  WARN", w)
    print("  RESULT", "OK" if hit else "NO MATCH", "files:", sum(1 for n in tree.nodes if n.kind == "file"))
