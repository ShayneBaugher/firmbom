"""Run reference extractors over a list of samples and write content manifests (run inside WSL with python3).

    python3 ref_run.py LIST.txt OUT.json WORKROOT [tool ...]

LIST.txt holds one sample path per line. For each sample and tool (7z, unblob, binwalk) the tool extracts into a fresh
directory under WORKROOT (a timeout of 180 s each); the manifest records every regular non-empty file as
[relative path, size, sha256]. The extraction directory is removed afterwards. Results are merged into OUT.json,
keyed by sample path, so an interrupted run resumes."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

TIMEOUT = 180
CMD = {
    "7z": lambda s, o: ["7z", "x", "-y", "-bd", "-aou", f"-o{o}", s],
    "unblob": lambda s, o: ["unblob", "-e", o, "-f", s],
    "binwalk": lambda s, o: ["binwalk", "-e", "-q", "--run-as=root", "-C", o, s],
}


def manifest(root: str) -> list:
    out = []
    for dp, dn, fn in os.walk(root):
        dn.sort()
        for n in sorted(fn):
            p = os.path.join(dp, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                size = os.path.getsize(p)
                if size == 0:
                    continue
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
            except OSError:
                continue
            out.append([os.path.relpath(p, root), size, h.hexdigest()])
    return out


def wipe(path: str) -> None:
    """rm -rf; the tools leave directories without write permission, which rmtree cannot enter."""
    subprocess.run(["chmod", "-R", "u+rwx", path], capture_output=True)
    subprocess.run(["rm", "-rf", path], capture_output=True)


def main() -> int:
    lst, outp, work = sys.argv[1], sys.argv[2], sys.argv[3]
    tools = sys.argv[4:] or ["7z", "unblob", "binwalk"]
    res = json.load(open(outp)) if os.path.exists(outp) else {}
    samples = [ln.strip() for ln in open(lst) if ln.strip()]
    for s in samples:
        rec = res.setdefault(s, {})
        for tool in tools:
            if tool in rec:
                continue
            o = os.path.join(work, tool)
            wipe(o)
            os.makedirs(o, exist_ok=True)
            t0 = time.time()
            try:
                p = subprocess.run(CMD[tool](s, o), capture_output=True, timeout=TIMEOUT, cwd=work)
                rc = p.returncode
            except subprocess.TimeoutExpired:
                rc = "timeout"
            except FileNotFoundError:
                rc = "missing"
            rec[tool] = {"rc": rc, "secs": round(time.time() - t0, 1), "files": manifest(o)}
            wipe(o)
        json.dump(res, open(outp, "w"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
