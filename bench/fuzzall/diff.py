"""Differential testing against reference extractors.

    python -m bench.fuzzall.diff list   ROOT LIST.txt          sample files under ROOT (WSL paths) -> LIST.txt
    python -m bench.fuzzall.diff fb     LIST.txt FB.json WORK   scan every sample with firmbom (a child process each)
    python -m bench.fuzzall.diff report LIST.txt REF.json FB.json [--md OUT.md]

``REF.json`` comes from ``ref_run.py`` (WSL); ``FB.json`` from the ``fb`` command. A reference file counts as found
when its sha256 is the sha256 of any file node of firmbom's tree for that sample (names differ between tools). A
sample is a *gap* for a tool when that tool produced non-empty files firmbom has no node for. The report groups
samples by class (the two directories above ``__input__`` for the unblob corpus, else the file extension) and lists,
per class, how many samples are gaps, the reference file counts and the bytes missing. Nothing here decides what the
right output is: a gap is a lead for a human or the next round."""

from __future__ import annotations

import json
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
PY = sys.executable
FB_TIMEOUT = 600


def to_win(p: str) -> str:
    return p if p[1:2] == ":" else "D:\\" + p[7:].replace("/", "\\") if p.startswith("/mnt/d/") else p


def sample_class(p: str) -> str:
    parts = p.replace("\\", "/").split("/")
    if "__input__" in parts:
        i = parts.index("__input__")
        return "/".join(parts[max(0, i - 2):i])
    name = parts[-1].lower()
    return "ext:" + (name.rsplit(".", 1)[-1] if "." in name else "(none)")


def cmd_list(root: str, out: str) -> int:
    import os
    files = []
    for dp, dn, fn in os.walk(to_win(root)):
        dn[:] = sorted(d for d in dn if d not in ("__output__", ".git"))
        for n in sorted(fn):
            p = os.path.join(dp, n)
            try:
                if not n.startswith(".") and not os.path.islink(p) and os.path.isfile(p) and os.path.getsize(p) > 0:
                    files.append(p)
            except OSError:
                continue
    Path(out).write_text("\n".join(files) + "\n", encoding="utf-8")
    print(len(files), "samples")
    return 0


def cmd_fb(lst: str, out: str, work: str) -> int:
    res = json.loads(Path(out).read_text(encoding="utf-8")) if Path(out).exists() else {}
    samples = [s for s in Path(lst).read_text(encoding="utf-8").split("\n") if s.strip()]
    for i, s in enumerate(samples):
        if s in res:
            continue
        try:
            p = subprocess.run([PY, "-I", str(HERE / "fb_one.py"), to_win(s), str(Path(work) / "w")],
                               capture_output=True, text=True, timeout=FB_TIMEOUT)
            line = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
            res[s] = json.loads(line) if line.startswith("{") else {"error": f"rc={p.returncode} {p.stderr[-400:]}",
                                                                      "files": []}
        except subprocess.TimeoutExpired:
            res[s] = {"error": "timeout", "files": []}
        if i % 10 == 0:
            Path(out).write_text(json.dumps(res), encoding="utf-8")
    Path(out).write_text(json.dumps(res), encoding="utf-8")
    return 0


def cmd_report(lst: str, ref: str, fb: str, md: str | None) -> int:
    refs = json.loads(Path(ref).read_text(encoding="utf-8"))
    fbs = json.loads(Path(fb).read_text(encoding="utf-8"))
    classes: dict[str, dict] = defaultdict(lambda: {"samples": 0, "gaps": defaultdict(int), "missing_files":
                                                    defaultdict(int), "missing_bytes": defaultdict(int),
                                                    "ref_files": defaultdict(int), "fb_error": 0, "fb_fmt": set(),
                                                    "examples": defaultdict(list)})
    for s, r in sorted(refs.items()):
        f = fbs.get(s) or fbs.get(to_win(s))
        if f is None:
            continue
        c = classes[sample_class(s)]
        c["samples"] += 1
        if f.get("error"):
            c["fb_error"] += 1
        if f.get("root_fmt"):
            c["fb_fmt"].add(f["root_fmt"])
        have = {x[2] for x in f.get("files", [])}
        for tool, rec in r.items():
            files = rec.get("files", [])
            c["ref_files"][tool] += len(files)
            miss = [x for x in files if x[2] not in have]
            if miss:
                c["gaps"][tool] += 1
                c["missing_files"][tool] += len(miss)
                c["missing_bytes"][tool] += sum(x[1] for x in miss)
                if len(c["examples"][tool]) < 2:
                    c["examples"][tool].append(Path(s).name)
    tools = ["7z", "unblob", "binwalk", "bsdtar"]
    lines = ["| class | samples | firmbom fmt | " + " | ".join(f"{t} gaps (files, KiB)" for t in tools) + " | firmbom errors |",
             "|---|---|---|" + "---|" * len(tools) + "---|"]
    for name in sorted(classes):
        c = classes[name]
        cells = []
        for t in tools:
            g = c["gaps"][t]
            cells.append(f"{g}/{c['samples']} ({c['missing_files'][t]}, {c['missing_bytes'][t] // 1024})" if g else
                         (f"0/{c['samples']}" if c["ref_files"][t] else "-"))
        lines.append(f"| {name} | {c['samples']} | {','.join(sorted(c['fb_fmt']))[:30]} | " + " | ".join(cells) +
                     f" | {c['fb_error']} |")
    text = "\n".join(lines)
    if md:
        Path(md).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def main(argv: list[str]) -> int:
    if argv[0] == "list":
        return cmd_list(argv[1], argv[2])
    if argv[0] == "fb":
        return cmd_fb(argv[1], argv[2], argv[3])
    if argv[0] == "report":
        md = argv[argv.index("--md") + 1] if "--md" in argv else None
        return cmd_report(argv[1], argv[2], argv[3], md)
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
