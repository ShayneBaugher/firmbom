"""U-Boot FIT images (flattened image tree, ``/images`` + ``/configurations``), with their hashes checked and their
signatures named.

Layout: the devicetree specification (flattened tree, <https://www.devicetree.org/specifications/>) and U-Boot's FIT
documentation (``doc/uImage.FIT/source_file_format.txt``, ``howto.txt``, ``signature.txt``, read for the node and property
names only). ``boot.py`` (``fdt-fit``) already unpacks the images; this handler (priority above it, same probe) adds:

* every image's ``hash-*`` child nodes (``algo`` and ``value``) are **recomputed over the stored data** and compared:
  ``fit_hash`` on the member is ``verified`` / ``mismatch`` for each algorithm (``crc32``, ``md5``, ``sha1``, ``sha256``,
  ``sha384``, ``sha512``), ``not checked (algo X)`` for an unknown one. The data is the stored (possibly compressed)
  property, as U-Boot hashes it;
* ``/configurations``: the default, and for each configuration its description, ``compatible`` and the images it names
  (``kernel``, ``fdt``, ``ramdisk``, ``loadables``, ``firmware``, ``setup``, ``script``, ``fpga``, ``standalone``) written
  to ``configurations.txt``; a name that is not an image is reported (``fit_dangling_refs``);
* signatures: ``signature-*`` nodes under images and configurations are counted and named (``algo``, ``key-name-hint``,
  ``sign-images``, ``hashed-nodes``) in ``fit_signatures``. They are **not verified**: the public key lives in the
  bootloader's own device tree, not in the FIT. ``fit_signed`` says whether the default configuration is signed.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from typing import Any

from ..base import Handler, NotThisFormat, read_at
from .boot import FdtFit, _fdt_total, _prop_str, _prop_u32, parse_fdt
from .partitions import budget, file_end, safe_name

CHUNK = 1 << 20
MAX_IMAGES = 1024
MAX_CONFIGS = 1024
REF_KEYS = ("kernel", "fdt", "ramdisk", "loadables", "firmware", "setup", "script", "fpga", "standalone", "loadable")
HASHERS = {"md5": hashlib.md5, "sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha384": hashlib.sha384,
           "sha512": hashlib.sha512}


class _Digest:
    """Streaming digests for the algorithms named by an image's hash nodes."""

    def __init__(self, algos: set[str]):
        self.h: dict[str, Any] = {}
        for a in algos:
            if a in HASHERS:
                self.h[a] = HASHERS[a]()
            elif a == "crc32":
                self.h[a] = 0
        self.n = 0

    def update(self, data: bytes) -> None:
        self.n += len(data)
        for a, h in self.h.items():
            if a == "crc32":
                self.h[a] = zlib.crc32(data, h)
            else:
                h.update(data)

    def value(self, algo: str) -> bytes | None:
        h = self.h.get(algo)
        if h is None:
            return None
        return struct.pack(">I", h) if algo == "crc32" else h.digest()


def _strings(v: bytes | None) -> list[str]:
    if v is None:
        return []
    return [s.decode("utf-8", "replace") for s in v.split(b"\x00") if s]


def _hash_nodes(node) -> list[tuple[str, bytes]]:
    out = []
    for c in node.children:
        if c.name.startswith("hash"):
            out.append((_prop_str(c.props.get("algo")).lower(), c.props.get("value") or b""))
    return out


def _signatures(node, where: str) -> list[str]:
    out = []
    for c in node.children:
        if c.name.startswith("signature"):
            bits = [f"{where}/{c.name}", f"algo={_prop_str(c.props.get('algo')) or '?'}"]
            hint = _prop_str(c.props.get("key-name-hint"))
            if hint:
                bits.append(f"key-name-hint={hint}")
            if "sign-images" in c.props:
                bits.append("sign-images=" + ",".join(_strings(c.props["sign-images"])))
            if "hashed-nodes" in c.props:
                bits.append("hashed-nodes=" + ",".join(_strings(c.props["hashed-nodes"])))
            out.append(" ".join(bits))
    return out


def _verdict(hashes: list[tuple[str, bytes]], dg: _Digest, truncated: bool) -> str:
    if not hashes:
        return "no hash node"
    parts = []
    for algo, want in hashes:
        if truncated:
            parts.append(f"{algo} not checked (data truncated)")
            continue
        got = dg.value(algo)
        if got is None:
            parts.append(f"{algo or '?'} not checked (algorithm unknown here)")
        elif got == want:
            parts.append(f"{algo} verified")
        else:
            parts.append(f"{algo} mismatch")
    return "; ".join(parts)


class Auto3Fit(Handler):
    name = "auto3-fit"
    fmt = "fdt-fit"
    magics = FdtFit.magics
    priority = 60

    def probe(self, f, offset, size):
        m = FdtFit().probe(f, offset, size)
        if m is None:
            return None
        return self.match(offset, m.length, **m.info)

    def extract(self, src, offset, length, ctx, m):
        with open(src, "rb") as f:
            end = file_end(f, offset, length)
            total = _fdt_total(f, offset, end)
            if total is None:
                raise NotThisFormat("bad FDT header or size")
            root = parse_fdt(read_at(f, offset, total))
            images = root.child("images")
            if images is None:
                raise NotThisFormat("FDT has no /images node (plain DTB)")
            ctx.meta["description"] = _prop_str(root.props.get("description"))
            infos, data_end = self._images(ctx, f, offset, total, end, images)
            ctx.meta["images"] = infos
            ctx.consumed = max(total, data_end - offset)
            self._configurations(ctx, root, {i["name"] for i in infos} | {c.name for c in images.children})
            self._signed(ctx, root, images)

    def _images(self, ctx, f, offset, total, end, images) -> tuple[list[dict[str, Any]], int]:
        infos: list[dict[str, Any]] = []
        data_end = 0
        for node in images.children[:MAX_IMAGES]:
            ctx.check()
            fname = f"{safe_name(node.name, 'image')}.bin"
            info: dict[str, Any] = {
                "name": node.name, "description": _prop_str(node.props.get("description")),
                "type": _prop_str(node.props.get("type")), "arch": _prop_str(node.props.get("arch")),
                "os": _prop_str(node.props.get("os")),
                "compression": _prop_str(node.props.get("compression")) or "none"}
            hashes = _hash_nodes(node)
            dg = _Digest({a for a, _ in hashes})
            meta = {"fit_image": node.name, "fit_type": info["type"], "fit_compression": info["compression"]}
            for key in ("load", "entry"):
                v = _prop_u32(node.props.get(key))
                if v is not None:
                    meta[f"fit_{key}"] = f"{v:#x}"
            if info["arch"]:
                meta["fit_arch"] = info["arch"]
            if info["os"]:
                meta["fit_os"] = info["os"]
            truncated = False
            data = node.props.get("data")
            if data is not None:
                if len(data) > budget(ctx):
                    ctx.warn(f"FIT image {node.name!r} exceeds the output budget")
                    continue
                dg.update(data)
                info.update(size=len(data), external=False)
            else:
                size = _prop_u32(node.props.get("data-size"))
                pos_abs = _prop_u32(node.props.get("data-position"))
                rel = _prop_u32(node.props.get("data-offset"))
                if size is None:
                    ctx.warn(f"FIT image {node.name!r} has no data")
                    continue
                if pos_abs is not None:
                    start = offset + pos_abs
                elif rel is not None:
                    start = offset + total + rel
                else:
                    ctx.warn(f"FIT image {node.name!r} has no data location")
                    continue
                if size <= 0 or start < 0 or start >= end:
                    ctx.warn(f"FIT image {node.name!r}: data {start:#x}+{size:#x} lies outside the image; not extracted")
                    continue
                truncated = start + size > end
                data_end = max(data_end, min(start + size, end))
                n = min(size, end - start)
                if n > budget(ctx):
                    ctx.warn(f"FIT image {node.name!r}: {n} bytes exceed the output budget; not extracted")
                    continue
                f.seek(start)
                left = n
                while left:
                    ctx.check()
                    buf = f.read(min(CHUNK, left))
                    if not buf:
                        break
                    dg.update(buf)
                    left -= len(buf)
                if truncated:
                    ctx.warn(f"FIT image {node.name!r}: data runs past the end of the image; truncated")
                    meta["truncated"] = True
                data = None
                info.update(size=n, external=True)
            meta["fit_hash"] = _verdict(hashes, dg, truncated)
            if "mismatch" in meta["fit_hash"]:
                ctx.warn(f"FIT image {node.name!r}: stored hash does not match the data ({meta['fit_hash']})")
            if data is not None:
                ctx.add_file(fname, data, meta=meta)
            else:
                f.seek(start)
                ctx.add_file(fname, f, length=n, meta=meta)
            infos.append(info)
        return infos, data_end

    def _configurations(self, ctx, root, image_names: set[str]) -> None:
        confs = root.child("configurations")
        if confs is None:
            return
        default = _prop_str(confs.props.get("default"))
        if default:
            ctx.meta["fit_default_config"] = default
        lines, dangling = [], []
        for c in confs.children[:MAX_CONFIGS]:
            ctx.check()
            bits = [c.name + ("*" if c.name == default else ""), _prop_str(c.props.get("description"))]
            comp = _strings(c.props.get("compatible"))
            if comp:
                bits.append("compatible=" + ",".join(comp))
            for key in REF_KEYS:
                refs = _strings(c.props.get(key))
                if refs:
                    bits.append(f"{key}=" + ",".join(refs))
                    dangling += [f"{c.name}:{key}={r}" for r in refs if r not in image_names]
            lines.append("\t".join(bits))
        ctx.meta["fit_configurations"] = [ln.split("\t", 1)[0].rstrip("*") for ln in lines][:256]
        if len(confs.children) > MAX_CONFIGS:
            ctx.warn(f"FIT lists more than {MAX_CONFIGS} configurations; the rest are not listed")
        if dangling:
            ctx.meta["fit_dangling_refs"] = dangling[:64]
            ctx.warn(f"FIT configuration names images that are not in /images (first: {dangling[0]})")
        ctx.add_file("configurations.txt", ("\n".join(lines) + "\n").encode("utf-8", "replace"))

    def _signed(self, ctx, root, images) -> None:
        sigs: list[str] = []
        confs = root.child("configurations")
        for img in images.children[:MAX_IMAGES]:
            sigs += _signatures(img, f"images/{img.name}")
        default = ""
        if confs is not None:
            default = _prop_str(confs.props.get("default"))
            for c in confs.children[:MAX_CONFIGS]:
                sigs += _signatures(c, f"configurations/{c.name}")
        if sigs:
            ctx.meta["fit_signatures"] = sigs[:128]
            ctx.meta["fit_signature_check"] = "not verified: the public key is in the bootloader's device tree, not in the FIT"
            dc = confs.child(default) if confs is not None and default else None
            ctx.meta["fit_signed"] = bool(dc is not None and _signatures(dc, ""))
            ctx.warn(f"FIT carries {len(sigs)} signature node(s); named, not verified (no key in the file)")
        else:
            ctx.meta["fit_signed"] = False


HANDLERS = [Auto3Fit]
