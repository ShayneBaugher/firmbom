"""Docker and OCI image archives: the layers, and optionally the merged root file system they stack into.

A ``docker save`` archive and an OCI image layout are tar files. They open as tars (every layer is a member and is
opened in its own right); this handler recognises them (``manifest.json`` with a ``repositories`` file or layer members,
or ``oci-layout`` with ``index.json``) and, when ``Limits.oci_merged_view`` is set, also lists the file system a container
would see, under ``merged/<n>/``: the layers applied in order, a later layer's file replacing an earlier one's, a
``.wh.<name>`` whiteout deleting ``<name>`` from the layers below and a ``.wh..wh..opq`` marker emptying a directory of
what the layers below put there. Layers stay as they are; the merged view is additional (its file contents are stored once,
like any other duplicate).

Layouts: OCI Image Layout and Image Specification (https://github.com/opencontainers/image-spec: ``layout.md``,
``manifest.md``, and ``layer.md`` for the change set, whiteout and opaque-directory rules), Docker image specification v1.2
(https://github.com/moby/docker-image-spec, ``manifest.json`` lists each image's config and ordered ``Layers``). A layer is
a plain, gzip or zstd (when the ``zstandard`` module is present) compressed tar. An image with a layer that cannot be read
gets no merged view (a partial stack would show files the container does not have); the warning names the layer.
"""

from __future__ import annotations

import gzip
import io
import json
import posixpath
import tarfile
import zlib
from typing import Any, BinaryIO

from ..base import ExtractContext, LimitExceeded, Window, norm_rel, read_at
from .archives import Tar

WHITEOUT = ".wh."
OPAQUE = ".wh..wh..opq"
MAX_PROBE_MEMBERS = 50_000
MAX_IMAGES = 16
MAX_MANIFEST = 4 << 20
DECODE_ERRORS = (tarfile.TarError, OSError, EOFError, zlib.error)  # what a damaged or truncated layer raises


def _tar_name(hdr: bytes) -> str:
    name = hdr[:100].split(b"\x00")[0]
    if hdr[257:262] == b"ustar":
        prefix = hdr[345:500].split(b"\x00")[0]
        if prefix:
            name = prefix + b"/" + name
    return name.decode("utf-8", "replace")


def _image_kind(f: BinaryIO, offset: int, size: int) -> str | None:
    """"docker" or "oci" when the tar at ``offset`` holds an image's top-level files, else None. Walks the member headers
    (a seek per member, bounded)."""
    pos = offset
    names: set[str] = set()
    layers = 0
    for _ in range(MAX_PROBE_MEMBERS):
        if pos + 512 > size:
            break
        hdr = read_at(f, pos, 512)
        if len(hdr) < 512 or not any(hdr):
            break
        try:
            n = int(hdr[124:136].split(b"\x00")[0].strip() or b"0", 8)
        except ValueError:
            return None
        kind = hdr[156:157]
        name = norm_rel(_tar_name(hdr))
        if "/" not in name:
            names.add(name)
        if name.endswith("/layer.tar") or name.startswith("blobs/sha256/"):
            layers += 1
        pos += 512 + (0 if kind in (b"1", b"2", b"3", b"4", b"5", b"6") else (n + 511) // 512 * 512)
    if "manifest.json" in names and ("repositories" in names or layers):
        return "docker"
    if "oci-layout" in names and "index.json" in names:
        return "oci"
    return None


class _Counted(io.RawIOBase):
    """A decoded layer: counts what it yields so a decompression bomb stops at the container's output budget, and keeps the
    scan's work clock running."""

    def __init__(self, raw: Any, ctx: ExtractContext, cap: int):
        self.raw, self.ctx, self.cap, self.n = raw, ctx, cap, 0

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:  # type: ignore[override]
        self.ctx.check()
        data = self.raw.read(min(len(b), 1 << 20))
        self.n += len(data)
        if self.n > self.cap:
            raise LimitExceeded(f"a layer decodes to more than {self.cap} bytes (ratio or container budget)",
                                budget="ratio", limit=self.cap)
        b[:len(data)] = data
        return len(data)


class OciImage(Tar):
    name = "oci-image"
    fmt = "tar"  # the node stays a tar: only the merged view is added
    priority = 56
    carvable = False
    zero_probe = False

    def probe(self, f, offset, size):
        if super().probe(f, offset, size) is None:
            return None
        kind = _image_kind(f, offset, size)
        return self.match(offset, None, image_kind=kind) if kind else None

    def extract(self, src, offset, length, ctx, m):
        super().extract(src, offset, length, ctx, m)
        if not ctx.limits.oci_merged_view:
            return
        ctx.meta["archive_kind"] = f"{m.info.get('image_kind', 'oci')}-image"
        with open(src, "rb") as f:
            tf = tarfile.open(fileobj=io.BufferedReader(Window(f, offset, length), 1 << 16), mode="r:", errorlevel=0)
            try:
                images = _image_layers(tf, ctx, m.info.get("image_kind"))
                report = []
                for i, (tags, layers) in enumerate(images):
                    stats = _merge_image(tf, ctx, f"merged/{i}", layers)
                    if stats is not None:
                        report.append({"dir": f"merged/{i}", "tags": tags, **stats})
                if report:
                    ctx.meta["oci_merged"] = report
            except DECODE_ERRORS as e:
                ctx.warn(f"image layers not merged: {e}")


def _json_member(tf: tarfile.TarFile, name: str) -> Any:
    try:
        member = tf.getmember(name)
        fo = tf.extractfile(member)
        data = fo.read(MAX_MANIFEST + 1) if fo is not None else b""
        if len(data) > MAX_MANIFEST:
            return None
        return json.loads(data)
    except (KeyError, ValueError, *DECODE_ERRORS):
        return None


def _digest_path(digest: str) -> str | None:
    algo, _, hexa = str(digest).partition(":")
    if not algo.isalnum() or not hexa.isalnum():
        return None
    return f"blobs/{algo}/{hexa}"


def _image_layers(tf: tarfile.TarFile, ctx: ExtractContext, kind: str | None) -> list[tuple[list[str], list[str]]]:
    """(tags, ordered layer member names) of each image the archive describes."""
    out: list[tuple[list[str], list[str]]] = []
    manifest = _json_member(tf, "manifest.json") if kind == "docker" else None
    if isinstance(manifest, list):
        for entry in manifest[:MAX_IMAGES]:
            if isinstance(entry, dict) and isinstance(entry.get("Layers"), list):
                layers = [norm_rel(str(x)) for x in entry["Layers"] if isinstance(x, str)]
                tags = [str(t) for t in (entry.get("RepoTags") or []) if isinstance(t, str)][:8]
                out.append((tags, layers))
        return out
    index = _json_member(tf, "index.json")
    for desc in (index.get("manifests") or [])[:MAX_IMAGES] if isinstance(index, dict) else []:
        if not isinstance(desc, dict):
            continue
        blob = _digest_path(desc.get("digest", ""))
        man = _json_member(tf, blob) if blob else None
        if not isinstance(man, dict) or not isinstance(man.get("layers"), list):
            ctx.warn(f"manifest {desc.get('digest')} is not an image manifest (an index of indexes?): not merged")
            continue
        layers = [p for p in (_digest_path(layer.get("digest", "")) for layer in man["layers"]
                              if isinstance(layer, dict)) if p]
        ref = (desc.get("annotations") or {}).get("org.opencontainers.image.ref.name")
        out.append(([ref] if isinstance(ref, str) else [], layers))
    return out


def _open_layer(tf: tarfile.TarFile, name: str, ctx: ExtractContext) -> tarfile.TarFile | None:
    try:
        fo = tf.extractfile(tf.getmember(name))
    except (KeyError, *DECODE_ERRORS):
        return None
    if fo is None:
        return None
    head = fo.read(4)
    fo.seek(0)
    try:
        return _open_decoded(fo, head, ctx)
    except DECODE_ERRORS:  # a damaged first block of the layer
        return None


def _open_decoded(fo: Any, head: bytes, ctx: ExtractContext) -> tarfile.TarFile | None:
    if head[:2] == b"\x1f\x8b":
        raw: Any = gzip.GzipFile(fileobj=fo)
    elif head == b"\x28\xb5\x2f\xfd":
        try:
            import zstandard
        except ImportError:
            return None
        raw = zstandard.ZstdDecompressor(max_window_size=1 << 27).stream_reader(fo, read_across_frames=True)
    else:
        raw = fo
    cap = ctx.budget.output_limit()[0]
    return tarfile.open(fileobj=io.BufferedReader(_Counted(raw, ctx, cap), 1 << 16), mode="r|", errorlevel=0)


class _Stack:
    """The file system the layers read so far describe: path -> (layer, member number, is directory)."""

    def __init__(self) -> None:
        self.state: dict[str, tuple[int, int, bool]] = {}
        self.children: dict[str, set[str]] = {}

    def remove_tree(self, path: str) -> None:
        todo = [path]
        while todo:
            p = todo.pop()
            self.state.pop(p, None)
            todo.extend(self.children.pop(p, ()))
        parent = posixpath.dirname(path)
        if parent in self.children:
            self.children[parent].discard(path)

    def clear_below(self, path: str) -> None:
        for child in sorted(self.children.pop(path, ())):
            self.remove_tree(child)

    def put(self, path: str, value: tuple[int, int, bool]) -> None:
        old = self.state.get(path)
        if old is not None and old[2] and not value[2]:
            self.clear_below(path)  # a directory replaced by a file
        self.state[path] = value
        parent = posixpath.dirname(path)
        while path:
            self.children.setdefault(parent, set()).add(path)
            path, parent = parent, posixpath.dirname(parent)


def _scan_layer(tar: tarfile.TarFile, ctx: ExtractContext, layer: int, stack: _Stack) -> tuple[int, int]:
    """Apply one layer's whiteouts and opaque markers to ``stack``, then its own entries. (whiteouts, opaque dirs)."""
    own: list[tuple[str, int, bool]] = []
    whiteouts: list[str] = []
    opaque: list[str] = []
    for n, ti in enumerate(tar):
        ctx.check()
        path = norm_rel(ti.name)
        if not path:
            continue
        base = posixpath.basename(path)
        parent = posixpath.dirname(path)
        if base == OPAQUE:
            opaque.append(parent)
        elif base.startswith(WHITEOUT) and not base.startswith(".wh..wh."):
            whiteouts.append(posixpath.join(parent, base[len(WHITEOUT):]))
        elif not base.startswith(".wh..wh."):
            own.append((path, n, ti.isdir()))
        ctx.budget.check("entries", used=len(stack.state) + len(own))
    for d in opaque:
        stack.clear_below(d)
    for target in whiteouts:
        stack.remove_tree(target)
    for path, n, is_dir in own:
        stack.put(path, (layer, n, is_dir))
    return len(whiteouts), len(opaque)


def _merge_image(tf: tarfile.TarFile, ctx: ExtractContext, prefix: str, layers: list[str]) -> dict | None:
    stack = _Stack()
    whiteouts = opaque = 0
    for i, name in enumerate(layers):
        tar = _open_layer(tf, name, ctx)
        if tar is None:
            ctx.warn(f"{prefix}: layer {i} ({name}) cannot be read (missing, or a compression this build lacks): "
                     "no merged view")
            return None
        try:
            w, o = _scan_layer(tar, ctx, i, stack)
        except DECODE_ERRORS as e:
            ctx.warn(f"{prefix}: layer {i} ({name}) is damaged ({e}): no merged view")
            return None
        finally:
            tar.close()
        whiteouts += w
        opaque += o
    count = 0
    ctx.add_dir(prefix)
    for i, name in enumerate(layers):
        tar = _open_layer(tf, name, ctx)
        if tar is None:
            return None
        try:
            count += _emit_layer(tar, ctx, prefix, i, stack)
        except DECODE_ERRORS as e:
            ctx.warn(f"{prefix}: layer {i} ({name}) ended early while merging: {e}")
        finally:
            tar.close()
    return {"layers": len(layers), "entries": count, "whiteouts": whiteouts, "opaque_dirs": opaque}


def _emit_layer(tar: tarfile.TarFile, ctx: ExtractContext, prefix: str, layer: int, stack: _Stack) -> int:
    count = 0
    for n, ti in enumerate(tar):
        ctx.check()
        path = norm_rel(ti.name)
        if not path or stack.state.get(path, (-1, -1, False))[:2] != (layer, n):
            continue
        rel = f"{prefix}/{path}"
        mt = {"mtime": int(ti.mtime)} if isinstance(ti.mtime, (int, float)) and ti.mtime > 0 else {}
        if ti.isdir():
            ctx.add_dir(rel, mode=ti.mode)
        elif ti.issym():
            ctx.add_symlink(rel, ti.linkname, mode=ti.mode, meta=mt)
        elif ti.islnk():
            target = ctx.entries.get(f"{prefix}/{norm_rel(ti.linkname)}")
            if target is not None and target.kind == "file" and target.sha256:
                ctx.add_file(rel, ctx.store.path(target.sha256), mode=ti.mode, meta=mt)
            else:
                ctx.add_symlink(rel, "/" + ti.linkname.lstrip("/"), meta=mt)
        elif ti.isfile():
            ctx.add_file(rel, tar.extractfile(ti), mode=ti.mode, meta=mt)
        else:
            ctx.add_other(rel, "device" if (ti.ischr() or ti.isblk()) else "fifo", mode=ti.mode)
        count += 1
    return count


HANDLERS = [OciImage]
