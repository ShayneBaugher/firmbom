"""Distributing known-file packs: a manifest that lists them, and fetch/verify against it.

``manifest.json`` (``firmbom-kb-manifest/1``) lists each pack's file name, URL (relative to the manifest, or
absolute), SHA-256, size, row counts and what it covers. ``manifest.json.sig`` holds ``ed25519 <hex>`` over the
manifest's bytes when it is signed (the key format of ``firmbom bundle``: PEM, Ed25519).

``fetch`` downloads the listed packs into a directory: each to ``<name>.part``, checked for size and SHA-256 before
it replaces the old file, so an interrupted or tampered download never becomes a pack. A pack already present
with the right hash is not downloaded again. With a public key the manifest's signature must verify first;
without one the manifest is only as trustworthy as the place it came from, and the result says so.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from . import kbpack

FORMAT = "firmbom-kb-manifest/1"
MANIFEST = "manifest.json"
SIGNATURE = "manifest.json.sig"
_CHUNK = 1 << 20


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_name(name: str) -> bool:
    return bool(name) and name == Path(name).name and not name.startswith(".") and name.endswith(kbpack.SUFFIX)


def build_manifest(pack_dir: Path, base_url: str = "", sign_key: Path | None = None) -> dict[str, Any]:
    """Write ``manifest.json`` (and its signature) for every pack in ``pack_dir``."""
    pack_dir = Path(pack_dir)
    entries = []
    for p in sorted(pack_dir.glob(f"*{kbpack.SUFFIX}")):
        pk = kbpack.Pack(p)
        try:
            info = pk.info()
        finally:
            pk.close()
        entries.append({"name": p.name, "url": (base_url.rstrip("/") + "/" + p.name) if base_url else p.name,
                        "sha256": _sha256_file(p), "size": p.stat().st_size, "rows": info["rows"],
                        "packages": info["packages"], "created": info["created"], "notes": info["notes"]})
    doc = {"format": FORMAT, "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "packs": entries}
    data = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8")
    (pack_dir / MANIFEST).write_bytes(data)
    signed = False
    if sign_key is not None:
        from ..core.signing import load_private_key as _load_private_key
        key = _load_private_key(Path(sign_key))
        (pack_dir / SIGNATURE).write_text(f"ed25519 {key.sign(data).hex()}\n", encoding="utf-8")
        signed = True
    return {"path": pack_dir / MANIFEST, "packs": len(entries), "signed": signed}


def _read(src: str, timeout: float = 60) -> bytes:
    if "://" in src:
        req = urllib.request.Request(src, headers={"User-Agent": "firmbom-kb"})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - http(s) URL the user gave
            return r.read()
    return Path(src).read_bytes()


def _sig_src(src: str) -> str:
    return src[: -len(MANIFEST)] + SIGNATURE if src.endswith(MANIFEST) else src + ".sig"


def _check_signature(data: bytes, sig: bytes, pubkey: Path) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    text = sig.decode("utf-8", "replace").strip()
    if not text.startswith("ed25519 "):
        raise ValueError("manifest signature is not an ed25519 signature")
    key = serialization.load_pem_public_key(Path(pubkey).read_bytes())
    try:
        key.verify(bytes.fromhex(text.split(" ", 1)[1]), data)
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("manifest signature does not verify with the given public key") from exc


def load_manifest(src: str, pubkey: Path | None = None) -> tuple[dict[str, Any], str, bytes]:
    """The manifest document, how far it is trusted ("signature verified" or "unsigned: not verified") and its
    bytes as read (what the signature covers)."""
    data = _read(src)
    trust = "unsigned: not verified"
    if pubkey is not None:
        sig_src = _sig_src(src)
        try:
            sig = _read(sig_src)
        except (OSError, ValueError) as exc:
            raise ValueError(f"no manifest signature at {sig_src}: {exc}") from exc
        _check_signature(data, sig, pubkey)
        trust = "signature verified"
    doc = json.loads(data.decode("utf-8"))
    if not isinstance(doc, dict) or doc.get("format") != FORMAT or not isinstance(doc.get("packs"), list):
        raise ValueError(f"{src}: not a {FORMAT} document")
    for e in doc["packs"]:
        if not (isinstance(e, dict) and _safe_name(str(e.get("name", ""))) and isinstance(e.get("sha256"), str)
                and isinstance(e.get("size"), int) and isinstance(e.get("url"), str)):
            raise ValueError(f"{src}: malformed pack entry {str(e)[:120]}")
    return doc, trust, data


def _resolve(manifest_src: str, url: str) -> str:
    if "://" in url:
        return url
    if "://" in manifest_src:
        return urllib.parse.urljoin(manifest_src, url)
    return str(Path(manifest_src).parent / url)


def fetch(manifest_src: str, dest: Path, pubkey: Path | None = None, only: list[str] | None = None,
          timeout: float = 120) -> dict[str, Any]:
    """Download (or copy) the manifest's packs into ``dest``; returns per-pack status and the trust level."""
    doc, trust, raw = load_manifest(manifest_src, pubkey)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    results = []
    for e in doc["packs"]:
        if only and e["name"] not in only and e["name"].removesuffix(kbpack.SUFFIX) not in only:
            continue
        target = dest / e["name"]
        if target.exists() and target.stat().st_size == e["size"] and _sha256_file(target) == e["sha256"]:
            results.append({"name": e["name"], "status": "up to date"})
            continue
        part = dest / (e["name"] + ".part")
        src = _resolve(manifest_src, e["url"])
        h = hashlib.sha256()
        size = 0
        try:
            if "://" in src:
                req = urllib.request.Request(src, headers={"User-Agent": "firmbom-kb"})
                stream = urllib.request.urlopen(req, timeout=timeout)  # noqa: S310
            else:
                stream = open(src, "rb")
            with stream as r, open(part, "wb") as w:
                for chunk in iter(lambda: r.read(_CHUNK), b""):
                    size += len(chunk)
                    if size > e["size"]:
                        raise ValueError("larger than the manifest says")
                    h.update(chunk)
                    w.write(chunk)
            if size != e["size"] or h.hexdigest() != e["sha256"]:
                raise ValueError(f"size or SHA-256 differs from the manifest ({size} bytes)")
            os.replace(part, target)
            results.append({"name": e["name"], "status": "fetched", "bytes": size})
        except (OSError, ValueError) as exc:
            part.unlink(missing_ok=True)
            results.append({"name": e["name"], "status": "failed", "error": str(exc)})
    # the manifest goes with the packs, so ``verify`` can check the directory later
    mdest = dest / MANIFEST
    if "://" in manifest_src or Path(manifest_src).resolve() != mdest.resolve():
        mdest.write_bytes(raw)
        try:  # with its signature, when it has one
            (dest / SIGNATURE).write_bytes(_read(_sig_src(manifest_src)))
        except (OSError, ValueError):
            (dest / SIGNATURE).unlink(missing_ok=True)
        # where the manifest came from, for ``update``
        src = manifest_src if "://" in manifest_src else str(Path(manifest_src).resolve())
        (dest / SOURCE).write_text(json.dumps({"manifest": src}) + "\n", encoding="utf-8")
    return {"trust": trust, "packs": results}


SOURCE = "source.json"


def update(dest: Path, pubkey: Path | None = None, timeout: float = 120) -> dict[str, Any]:
    """Fetch again from the manifest the directory was filled from: new and changed packs are downloaded, packs
    whose hash still matches are left alone. Packs the new manifest no longer lists are reported as ``stale`` and
    kept (deleting is the user's decision)."""
    dest = Path(dest)
    try:
        src = json.loads((dest / SOURCE).read_text(encoding="utf-8"))["manifest"]
    except (OSError, ValueError, KeyError) as exc:
        raise ValueError(f"{dest}: no {SOURCE} (fill the directory with `firmbom kb fetch` first)") from exc
    res = fetch(src, dest, pubkey, timeout=timeout)
    listed = {r["name"] for r in res["packs"]}
    res["stale"] = sorted(p.name for p in dest.glob("*" + kbpack.SUFFIX) if p.name not in listed)
    return res


def verify(pack_dir: Path, pubkey: Path | None = None) -> dict[str, Any]:
    """Check every pack the directory's manifest lists (hash, size, opens as a pack)."""
    src = str(Path(pack_dir) / MANIFEST)
    doc, trust, _ = load_manifest(src, pubkey)
    problems = []
    for e in doc["packs"]:
        p = Path(pack_dir) / e["name"]
        if not p.exists():
            problems.append(f"missing: {e['name']}")
        elif p.stat().st_size != e["size"] or _sha256_file(p) != e["sha256"]:
            problems.append(f"differs from the manifest: {e['name']}")
        else:
            try:
                kbpack.Pack(p).close()
            except ValueError as exc:
                problems.append(str(exc))
    return {"ok": not problems, "trust": trust, "packs": len(doc["packs"]), "problems": problems}
