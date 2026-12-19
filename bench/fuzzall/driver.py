"""Driver of ``python -m bench.fuzzall``: the structured schedule of ``schedule.py`` over every handler.

It reuses the single-handler fuzzer's machinery (bench/fuzz.py): seeds, the in-process run with a NullStore, the
oracles (hang, memory, budget, path, crash, untyped), the child process the parent kills on a hang or restarts after a
crash, and the findings directory. What it adds:

  * a deterministic schedule instead of random mutation (schedule.py), with a position that survives restarts
    (``progress.json``) so a crash or hang moves on to the next input;
  * the "partial" oracle: a truncation of a seed that extracted without any warning, "other" entry or exception, yet
    yielded fewer file bytes than the intact seed, is a silent partial result;
  * a per-input hang limit and memory limit (``--hang-seconds``, ``--mem-mib``) and a per-handler time budget
    (``--seconds``); the schedule is cut where the budget ends and the position is recorded.

Output: OUT/<handler>/ (as bench fuzz: findings/, seeds/, quarantine.txt, summary.json) and OUT/summary-fuzzall.json.
Nothing here is committed."""

from __future__ import annotations

import gzip
import itertools
import json
import multiprocessing as mp
import os
import random
import shutil
import time
from collections import Counter
from pathlib import Path
from typing import Any

from bench import fuzz as F

from .schedule import schedule


_READS_BACK: dict[str, bool] = {}


def _reads_store_back(h: Any) -> bool:
    """True for a handler whose module opens the members it just stored (``ctx.store.path(...)``): the NullStore keeps
    nothing, so such a handler raised ``TypeError`` on every input past the first stage (round 14: PDX, whose catalogue
    check runs after the zip step, was never exercised). They get a real store in the run directory."""
    mod = type(h).__module__
    if mod not in _READS_BACK:
        try:
            import sys
            _READS_BACK[mod] = "store.path(" in Path(sys.modules[mod].__file__).read_text(encoding="utf-8")
        except (KeyError, OSError, AttributeError, UnicodeDecodeError):
            _READS_BACK[mod] = False
    return _READS_BACK[mod]


def _fresh_dir(work: Path) -> None:
    """An empty ``work`` directory (and its parent) for one execution.

    On a busy Windows machine ``shutil.rmtree(..., ignore_errors=True)`` can leave the directory behind (a scanner
    holds a handle) and the next ``mkdir`` then raised FileExistsError, or lost a race with the removal and raised
    FileNotFoundError: round 8's cbfs-payload campaign reported a ``crash`` and a ``hang`` that were this, nothing in
    the handler. Retry briefly and fall back to a fresh sibling name."""
    run = work.parent
    for attempt in range(20):
        shutil.rmtree(run, ignore_errors=True)
        try:
            work.mkdir(parents=True)
            return
        except OSError:
            time.sleep(0.05 * (attempt + 1))
    work.mkdir(parents=True, exist_ok=True)
    for old in work.iterdir():
        shutil.rmtree(old, ignore_errors=True) if old.is_dir() else old.unlink(missing_ok=True)


class StructFuzzer(F.Fuzzer):
    """The single-handler fuzzer with a fixed schedule in place of random mutation."""

    def __init__(self, cfg: dict[str, Any], hb: Any):
        super().__init__(cfg, hb)
        self.progress_path = self.out / "progress.json"
        self.start_at = 0
        if self.progress_path.exists():
            try:
                self.start_at = int(json.loads(self.progress_path.read_text(encoding="utf-8"))["index"])
            except (OSError, ValueError, KeyError):
                self.start_at = 0
        self.baseline: tuple[int, int] | None = None
        self.last_summary: tuple[int, int, int, int] | None = None  # files, bytes, warnings, others
        self.index = 0
        self.done = False

    def _run(self, data: bytes):  # noqa: D102 - the parent's _run, plus the summary the partial oracle reads
        h = self.h
        found: list[dict[str, Any]] = []
        self.last_summary = None
        if h.magics and not any(data[mo:mo + len(mg)] == mg for mo, mg in h.magics):
            return found, False
        f = self.cur_fh
        f.seek(0)
        try:
            m = h.probe(f, 0, len(data))
        except F._base.LimitExceeded:
            return found, False
        except Exception as e:  # noqa: BLE001
            return self._exc_finding(e, "probe"), False
        # an appended-archive handler (rar-sfx) matches at the archive behind the stub: extract from there
        if m is None or not 0 <= m.offset < len(data) or (m.length is not None and m.length <= 0):
            return found, False
        if h.name in F.SET_INPUT:
            m.info["siblings"] = F.sibling_names(h.name)
        run = self.scratch / "run"
        _fresh_dir(run / "work")
        store = F._base.BlobStore(run / "store") if _reads_store_back(h) else F.NullStore()
        ctx =F._base.ExtractContext(store, self.limits, run / "work",
                                     deadline=time.monotonic() + self.limits.container_timeout_s,
                                     source_length=len(data))
        length = m.length if m.length is not None else m.info.get("region_len")
        raised = False
        try:
            h.extract(self.current, m.offset, length, ctx, m)
        except Exception as e:  # noqa: BLE001
            raised = True
            found += self._exc_finding(e, "extract")
        found += self._output_checks(ctx)
        if not raised:
            ents = list(ctx.entries.values())
            files = [e for e in ents if e.kind == "file"]
            self.last_summary = (len(files), sum(e.size or 0 for e in files), len(ctx.warnings),
                                 sum(1 for e in ents if e.kind == "other"))
        ctx.cleanup()
        shutil.rmtree(run, ignore_errors=True)
        return found, True

    def _partial_check(self, label: str, data: bytes) -> None:
        s = self.last_summary
        if s is None or self.baseline is None or not label.startswith("trunc@") or self.h.name in PARTIAL_OPT_OUT:
            return
        files, nbytes, warns, others = s
        if files == 0 and self.h.is_filesystem:
            return  # the engine reports an empty file system as an unread image
        bfiles, bbytes = self.baseline
        if (files < bfiles or nbytes < bbytes) and not warns and not others:
            f = {"kind": "partial", "exc": "silent", "frame": self.h.name,
                 "detail": f"{label}: {files} files / {nbytes} bytes of {bfiles} / {bbytes}, no warning, no other entry"}
            self.occ["partial"] += 1
            F.write_finding(self.out, f, data, self.h.name, self.seen)

    def run(self) -> None:  # noqa: D102
        rng = random.Random(f"{self.cfg['seed']}:{self.h.name}:sched")
        seeds = [p.read_bytes() for p in sorted((self.out / "seeds").glob("*.bin"))]
        idx = 0
        for si, seed in enumerate(seeds):
            self.baseline = None
            for label, data in itertools.chain([("seed", seed)], schedule(seed, rng)):
                idx += 1
                if idx <= self.start_at:
                    continue
                if time.time() >= self.deadline:
                    self._save(idx)
                    return
                if F._sha(data) in self.quarantine:
                    continue
                self._save(idx)  # before the input runs: a crash restarts after it
                _new, _found, matched = self.execute(data)
                self.stats["execs"] += 1
                if matched:
                    self.stats["matched"] += 1
                if label == "seed" and self.last_summary is not None:
                    self.baseline = (self.last_summary[0], self.last_summary[1])
                self._partial_check(label, data)
                if time.time() - self.last_flush >= F.FLUSH_EVERY:
                    self.flush()
        self.done = True
        self._save(idx + 1)
        self.progress_path.with_name("complete").write_text("", encoding="utf-8")

    def _save(self, idx: int) -> None:
        self.progress_path.write_text(json.dumps({"index": idx}), encoding="utf-8")


def _child_main(cfg: dict[str, Any], hb: Any) -> None:
    fz = StructFuzzer(cfg, hb)
    try:
        fz.run()
    finally:
        fz.close()


def extra_seeds(h: Any, scratch: Path, dirs: list[str], limit: int = F.SEEDS_PER_HANDLER) -> list[bytes]:
    """Seeds cut from the files under ``dirs`` (public sample sets) that the handler accepts at offset 0."""
    check = scratch / ".seedcheck2.bin"
    found: dict[bytes, int] = {}
    for d in dirs:
        for dp, dn, fn in os.walk(d):
            dn[:] = sorted(x for x in dn if x not in ("__output__", ".git"))
            for name in sorted(fn):
                p = Path(dp) / name
                try:
                    if p.is_symlink() or not 0 < p.stat().st_size <= F.SCAN_MAX:
                        continue
                    data = p.read_bytes()
                except OSError:
                    continue
                for start in F._starts(h, data)[:4]:
                    region = data[start:start + F.SEED_MAX]
                    if region and region not in found and F._probes_at_zero(h, region, check):
                        found[region] = len(region)
    return sorted(found, key=lambda r: (len(r), r))[:limit]


SEED_FIXTURES = F.FIXTURES / "hard" / "seeds"

# Handlers whose truncation oracle is noise, with the reason (read one by one in rounds 2-4; see docs/lanes/harden*.md).
# A cut at a record boundary of these is a complete stream, or the handler records the absent tail on purpose.
PARTIAL_OPT_OUT: dict[str, str] = {
    **dict.fromkeys(("zstd", "snappy", "lz4-block", "lz4-legacy", "compress"),
                    "no end marker: a cut at a frame/chunk boundary is a complete stream"),
    "ar": "the engine warns 'container yielded no members'; the oracle runs the handler alone",
    "nxp-imx-ivt": "a tail under 4 KiB is builder padding; recorded as nxp_unstored_tail",
    "fmp-auth-image": "the payload runs to the end of the file and nothing states its length: a cut is undetectable",
    "esp-partition-table": "absent partitions are recorded on purpose (merged flash images)",
    **dict.fromkeys(("dbc", "ldf", "a2l", "arxml", "tekhex", "ti-txt", "dcm", "intel-hex",
                     "shell-installer", "can-asc", "can-trc", "candump", "peak-sym"),
                    "text format: a cut at a line boundary is a complete file"),
    **dict.fromkeys(("cbfs", "littlefs1", "spiffs", "uf2", "intel_ifd", "sfx-overlay", "tplink-safeloader",
                     "cisco-ios-payload", "installshield-setup", "rockchip-idblock", "esp8266-image", "yaffs1"),
                    "record- or page-granular layout: a cut at a record boundary reads the earlier records"),
}


def committed_seeds(name: str) -> list[bytes]:
    """The seeds committed for a handler: ``tests/fixtures/hard/seeds/<name>/*.bin`` (see the README there)."""
    d = SEED_FIXTURES / name
    if not d.is_dir():
        return []
    out = [p.read_bytes() for p in sorted(d.glob("*.bin"))]
    out += [gzip.decompress(p.read_bytes()) for p in sorted(d.glob("*.bin.gz"))]
    return out


def campaign(spec: str, *, seconds: float, seed: int, out_root: Path, hang_seconds: float, mem_bytes: int,
             fresh: bool = False, seed_dirs: list[str] | None = None) -> dict[str, Any]:
    h = F.resolve_handler(spec)
    out = Path(out_root) / h.name
    if fresh:
        shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    seeds = F.select_seeds(h, out)
    for s in committed_seeds(h.name):
        if s not in seeds:
            seeds.append(s)
    if seed_dirs and len(seeds) < F.SEEDS_PER_HANDLER:
        for s in extra_seeds(h, out, seed_dirs, F.SEEDS_PER_HANDLER - len(seeds)):
            if s not in seeds:
                seeds.append(s)
    seeds_dir = out / "seeds"
    shutil.rmtree(seeds_dir, ignore_errors=True)
    seeds_dir.mkdir(parents=True)
    for i, s in enumerate(seeds):
        (seeds_dir / f"{i:03d}.bin").write_bytes(s)
    ctx = mp.get_context("spawn")
    hb = ctx.Value("d", 0.0)
    t0 = time.time()
    deadline = t0 + seconds
    gen = 0
    exits: list[dict[str, Any]] = []
    while seeds:
        cfg = {"handler": spec, "out": str(out), "seed": seed, "generation": gen, "deadline": deadline,
               "hang": hang_seconds, "mem": mem_bytes}
        hb.value = 0.0
        p = ctx.Process(target=_child_main, args=(cfg, hb), daemon=True)
        p.start()
        status = F._watch(p, hb, hang_seconds, out, ())
        if status == "hang" or p.exitcode != 0:
            if status == "exit" and not (out / f".started-{gen}").exists():
                raise RuntimeError(f"child for {h.name} failed before its first input: {F._read_trace(out)[:2000]}")
            cur = F.current_file(out, h.name)
            data = cur.read_bytes() if cur.exists() else b""
            kind = "hang" if status == "hang" else "crash"
            trace = F._read_trace(out)
            detail = (f"input ran longer than {hang_seconds:g}s" if kind == "hang"
                      else f"child exit code {p.exitcode}")
            fnd = {"kind": kind, "exc": "", "frame": F.trace_key(trace, F.frame_scope(h)), "detail": detail,
                   "tb": trace}
            F.write_finding(out, fnd, data, h.name, F._load_seen(out))
            with open(out / "quarantine.txt", "a", encoding="utf-8") as q:
                q.write(F._sha(data) + "\n")
            exits.append({"generation": gen, "status": kind, "exitcode": p.exitcode})
        if (out / "complete").exists() or time.time() >= deadline or gen >= F.MAX_RESTARTS:
            break
        if p.exitcode == 0:
            break  # the child ended by itself: its schedule is finished or its budget is spent
        gen += 1
    s = F._summarise(h, out, spec, seed, seconds, time.time() - t0, exits, gen)
    prog = out / "progress.json"
    s["schedule_complete"] = (out / "complete").exists()
    s["schedule_index"] = json.loads(prog.read_text(encoding="utf-8"))["index"] if prog.exists() else 0
    (out / "summary.json").write_text(json.dumps(s, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return s


def run_all(names: list[str], *, seconds: float, seed: int, out_root: Path, hang_seconds: float, mem_mib: int,
            fresh: bool, seed_dirs: list[str] | None = None) -> list[dict[str, Any]]:
    out_root.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    totals: Counter = Counter()
    for name in names:
        try:
            s = campaign(name, seconds=seconds, seed=seed, out_root=out_root, hang_seconds=hang_seconds,
                         mem_bytes=mem_mib << 20, fresh=fresh, seed_dirs=seed_dirs)
        except Exception as e:  # noqa: BLE001 - one handler's setup problem must not stop the cycle
            s = {"handler": name, "error": f"{type(e).__name__}: {e}"}
        results.append(s)
        totals.update(s.get("findings_by_kind", {}))
        print(f"{name:28} execs={s.get('executions', '-'):>6} matched={s.get('matched', '-'):>6} "
              f"seeds={s.get('seeds', '-')} findings={s.get('findings_by_kind', s.get('error', ''))}", flush=True)
    (out_root / "summary-fuzzall.json").write_text(json.dumps({"handlers": results, "findings": dict(totals)},
                                                              indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return results
