"""Android block-based OTA: ``<part>.new.dat`` + ``<part>.transfer.list`` -> ``<part>.img``.

Full OTA packages (Android 5-7, and many vendor/automotive update zips since) ship each partition as the
blocks to write (``.new.dat``, Brotli-compressed as ``.new.dat.br`` from Android 8) and a transfer list
saying where they go. The transfer list starts with its version, the total block count and (version >= 2)
stash sizes, followed by commands over range sets ("N,a,b,c,d": N numbers, half-open block ranges [a,b)):

    erase <ranges>   zero <ranges>   new <ranges>   (full images)
    move/bsdiff/imgdiff/stash/free ...               (incremental updates: patch an existing image)

Only full images can be rebuilt; an incremental list is reported, not guessed at.
"""

from __future__ import annotations

import posixpath
from pathlib import Path

from .base import ExtractContext, LimitExceeded

BLOCK = 4096
MAX_BLOCKS = 1 << 22  # 16 GiB of 4 KiB blocks
_PATCH_COMMANDS = {"move", "bsdiff", "imgdiff", "stash", "free", "diff"}


def parse_rangeset(s: str) -> list[tuple[int, int]]:
    nums = [int(x) for x in s.split(",")]
    if not nums or nums[0] != len(nums) - 1 or nums[0] % 2 or nums[0] > 2 * 65536:
        raise ValueError(f"bad range set {s[:40]!r}")
    out = []
    for a, b in zip(nums[1::2], nums[2::2]):
        if not 0 <= a < b <= MAX_BLOCKS:
            raise ValueError(f"bad range {a},{b}")
        out.append((a, b))
    return out


def parse_transfer_list(text: str) -> dict:
    """{"version", "total_blocks", "commands": [(cmd, ranges)], "incremental": bool}."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        raise ValueError("transfer list too short")
    version = int(lines[0])
    if not 1 <= version <= 4:
        raise ValueError(f"transfer list version {version}")
    total = int(lines[1])
    body = lines[4:] if version >= 2 else lines[2:]
    cmds: list[tuple[str, list[tuple[int, int]]]] = []
    incremental = False
    for ln in body[:1_000_000]:
        parts = ln.split()
        cmd = parts[0]
        if cmd in ("erase", "zero", "new") and len(parts) == 2:
            cmds.append((cmd, parse_rangeset(parts[1])))
        elif cmd in _PATCH_COMMANDS:
            incremental = True
        else:
            raise ValueError(f"unknown transfer command {cmd[:20]!r}")
    return {"version": version, "total_blocks": total, "commands": cmds, "incremental": incremental}


def _unbrotli(ctx: ExtractContext, path: Path) -> Path | None:
    """Decompress a .new.dat.br with the optional ``brotli``/``brotlicffi`` module, or None."""
    try:
        import brotli  # type: ignore[import-not-found]
    except ImportError:
        try:
            import brotlicffi as brotli  # type: ignore[import-not-found, no-redef]
        except ImportError:
            return None
    out_path = ctx.tempdir() / "new.dat"
    limit = min(ctx.limits.max_file_bytes, ctx.budget_bytes - ctx.bytes_written)
    written = 0
    try:
        dec = brotli.Decompressor()
        with open(path, "rb") as src, open(out_path, "wb") as out:
            while True:
                ctx.check()
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                data = dec.process(chunk)
                written += len(data)
                if written > limit:
                    ctx.warn("Brotli block image exceeds the output budget")
                    return None
                out.write(data)
        finished = getattr(dec, "is_finished", None)
        if finished is not None and not finished():
            return None  # a truncated stream decodes without error but never reaches its last block
    except Exception:  # noqa: BLE001 - brotli.error / brotlicffi.error: a damaged stream
        return None
    return out_path if dec.is_finished() else None


def synthesize(ctx: ExtractContext) -> None:
    """Add ``<part>.img`` for each full-image ``.new.dat``/``.transfer.list`` pair among the entries."""
    for rel in list(ctx.order):
        if not rel.endswith(".transfer.list"):
            continue
        tl = ctx.entries.get(rel)
        prefix = rel[: -len(".transfer.list")]
        if tl is None or tl.kind != "file" or not tl.sha256 or tl.size > (64 << 20):
            continue
        dat = ctx.entries.get(prefix + ".new.dat")
        dat_path = ctx.store.path(dat.sha256) if dat is not None and dat.kind == "file" and dat.sha256 else None
        br = ctx.entries.get(prefix + ".new.dat.br")
        if dat_path is None and br is not None and br.kind == "file" and br.sha256:
            dat_path = _unbrotli(ctx, ctx.store.path(br.sha256))
            if dat_path is None:
                ctx.warn(f"{posixpath.basename(prefix)}.new.dat.br: Brotli-compressed block image not rebuilt "
                         "(no Brotli decoder installed, or the stream is damaged)")
                ctx.meta.setdefault("block_images_unbuilt", []).append(posixpath.basename(prefix))
        if dat_path is None:
            continue
        try:
            plan = parse_transfer_list(ctx.store.path(tl.sha256).read_text("utf-8", "replace"))
        except (ValueError, OSError) as e:
            ctx.warn(f"{rel}: {e}")
            continue
        if plan["incremental"]:
            ctx.warn(f"{rel}: incremental update (patch commands): no full image to rebuild")
            ctx.meta.setdefault("block_images_incremental", []).append(posixpath.basename(prefix))
            continue
        end = max((b for _, rs in plan["commands"] for _, b in rs), default=0)
        if end == 0:
            continue
        size = end * BLOCK
        if size > min(ctx.limits.max_file_bytes, ctx.budget_bytes - ctx.bytes_written):
            ctx.warn(f"{rel}: rebuilt image of {size} bytes exceeds the output budget")
            continue
        out_path = ctx.tempdir() / "block.img"
        try:
            with open(dat_path, "rb") as src, open(out_path, "wb") as out:
                out.truncate(size)  # unwritten blocks read as zeros (erase/zero ranges included)
                for cmd, ranges in plan["commands"]:
                    ctx.check()
                    if cmd != "new":
                        continue
                    for a, b in ranges:
                        out.seek(a * BLOCK)
                        left = (b - a) * BLOCK
                        while left:
                            chunk = src.read(min(left, 1 << 20))
                            if not chunk:
                                raise ValueError("new.dat shorter than the transfer list needs")
                            out.write(chunk)
                            left -= len(chunk)
        except ValueError as e:
            ctx.warn(f"{prefix}.new.dat: {e}")
            continue
        except LimitExceeded:
            raise
        name = ctx.add_file(prefix + ".img", out_path)
        ctx.meta.setdefault("block_images", []).append({"image": name, "blocks": end,
                                                         "transfer_list_version": plan["version"]})
