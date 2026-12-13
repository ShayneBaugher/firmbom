"""Release evidence bundle: the SBOMs, a VEX document, the compliance reports and a manifest of SHA-256 hashes,
in one zip archive that can be checked later.

Layout (all paths relative to the archive root):

- ``scan/scan.json``, ``sbom/sbom.cdx.json``, ``sbom/sbom.spdx.json`` (whichever the scan wrote);
- ``vex/vex.cdx.json``: the VEX document given with ``--vex``, else the vulnerabilities of the CycloneDX SBOM;
- ``reports/compliance-<framework>.{json,html,docx}``: one set per catalogue;
- ``BUNDLE.json``: what the bundle holds and where each part came from;
- ``MANIFEST.sha256``: ``<sha256>  <path>`` for every file above, in sorted order;
- ``MANIFEST.sha256.sig`` and ``MANIFEST.sha256.pub`` when signed (Ed25519, PEM public key).

The archive is byte-reproducible: entries are sorted, carry a fixed timestamp and fixed permissions, and every
time in them comes from the scan (see output.docid), never the wall clock. Signing needs the ``cryptography``
package, which firmbom already depends on; without a key the bundle carries the SHA-256 manifest only, and
``verify`` reports that the signature was not checked.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from . import __version__
from .regulatory import build_report, frameworks, load_context, to_docx, to_html, to_json
from .regulatory.report import document_timestamp

MANIFEST = "MANIFEST.sha256"
SIGNATURE = "MANIFEST.sha256.sig"
PUBLIC_KEY = "MANIFEST.sha256.pub"
_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
_HASH_LINE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def _sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _unsafe(name: str) -> bool:
    return name.startswith("/") or "\\" in name or ".." in name.split("/") or ":" in name


def _derived_vex(sbom: dict, vulns: list) -> dict:
    """The VEX document derived from the SBOM. It is a separate BOM with its own serial number, and it links to the
    SBOM it describes with a BOM-Link (``urn:cdx:<serial>/<version>``, CycloneDX external reference type ``bom``)
    on its subject component. The serial is derived from the SBOM's, so the same scan gives the same VEX."""
    import uuid

    from .output.docid import NAMESPACE

    serial = str(sbom.get("serialNumber") or "")
    version = sbom.get("version", 1)
    subject = {k: v for k, v in (sbom.get("metadata") or {}).get("component", {}).items() if k != "evidence"}
    subject.setdefault("type", "firmware")
    subject["externalReferences"] = [{"type": "bom", "url": f"urn:cdx:{serial.removeprefix('urn:uuid:')}/{version}",
                                      "comment": "the SBOM this document gives triage statements for"}]
    return {"bomFormat": "CycloneDX", "specVersion": sbom.get("specVersion"),
            "serialNumber": f"urn:uuid:{uuid.uuid5(NAMESPACE, f'{serial}|vex')}", "version": 1,
            "metadata": {"timestamp": (sbom.get("metadata") or {}).get("timestamp"), "component": subject},
            "vulnerabilities": vulns}


def collect(scan_dir: Path, vex_paths: list[Path] | None = None) -> dict[str, bytes]:
    """The bundle's files, by archive path. Raises if the directory has no scan.json."""
    scan_dir = Path(scan_dir)
    scan_path = scan_dir / "scan.json"
    if not scan_path.exists():
        raise ValueError(f"{scan_dir}: no scan.json (run firmbom scan with -f json)")
    files: dict[str, bytes] = {"scan/scan.json": scan_path.read_bytes()}
    parts: dict[str, Any] = {"scan": "scan.json"}
    cdx_path = scan_dir / "sbom.cdx.json"
    if cdx_path.exists():
        files["sbom/sbom.cdx.json"] = cdx_path.read_bytes()
        parts["cyclonedx"] = "sbom.cdx.json"
    spdx_path = scan_dir / "sbom.spdx.json"
    if spdx_path.exists():
        files["sbom/sbom.spdx.json"] = spdx_path.read_bytes()
        parts["spdx"] = "sbom.spdx.json"
    if vex_paths:
        names = []
        for p in vex_paths:
            name = f"vex/{Path(p).name}"
            if name in files:
                raise ValueError(f"two VEX documents are named {Path(p).name}")
            files[name] = Path(p).read_bytes()
            names.append(Path(p).name)
        parts["vex"] = {"source": "supplied", "files": names}
    elif cdx_path.exists():
        doc = json.loads(files["sbom/sbom.cdx.json"].decode("utf-8"))
        vulns = doc.get("vulnerabilities") or []
        if vulns:
            vex = _derived_vex(doc, vulns)
            files["vex/vex.cdx.json"] = (json.dumps(vex, indent=1) + "\n").encode("utf-8")
            parts["vex"] = {"source": "derived from sbom.cdx.json", "statements": len(vulns)}
    ctx = load_context(scan_path, cdx_path if cdx_path.exists() else None, list(vex_paths or []))
    for fw in frameworks():
        report = build_report(fw, ctx)
        base = f"reports/compliance-{fw['framework']}"
        files[f"{base}.json"] = to_json(report).encode("utf-8")
        files[f"{base}.html"] = to_html(report).encode("utf-8")
        files[f"{base}.docx"] = to_docx(report)
    scan = ctx.scan
    files["BUNDLE.json"] = (json.dumps({"firmbom": __version__, "generated": document_timestamp(scan),
                                        "scan_sha256": _sha256(files["scan/scan.json"]),
                                        "frameworks": [f["framework"] for f in frameworks()],
                                        "parts": parts}, indent=1, sort_keys=True) + "\n").encode("utf-8")
    return files


def _manifest_bytes(files: dict[str, bytes]) -> bytes:
    return "".join(f"{_sha256(files[n])}  {n}\n" for n in sorted(files)).encode("utf-8")


def _load_private_key(path: Path):
    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:  # pragma: no cover - cryptography is a declared dependency
        raise RuntimeError("signing needs the cryptography package") from exc
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def write_bundle(files: dict[str, bytes], out: Path, sign_key: Path | None = None) -> dict[str, Any]:
    """Write the archive. Returns {path, files, sha256, signed}."""
    for n in files:
        if _unsafe(n):
            raise ValueError(f"unsafe archive path {n!r}")
    all_files = dict(files)
    manifest = _manifest_bytes(files)
    all_files[MANIFEST] = manifest
    signed = False
    if sign_key is not None:
        key = _load_private_key(sign_key)
        from cryptography.hazmat.primitives import serialization
        pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        all_files[SIGNATURE] = f"ed25519 {key.sign(manifest).hex()}\n".encode("utf-8")
        all_files[PUBLIC_KEY] = pub
        signed = True
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name in sorted(all_files):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, all_files[name])
    data = buf.getvalue()
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    return {"path": out, "files": len(all_files), "sha256": _sha256(data), "signed": signed}


def verify(archive: Path, pubkey: Path | None = None) -> dict[str, Any]:
    """Check the manifest against the archive's files, and the signature when a public key is given."""
    problems: list[str] = []
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        data = {n: z.read(n) for n in names}
    # a repeated member name would let the checked copy hide another that a different unzip tool extracts
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        return {"ok": False, "problems": [f"duplicate archive member: {n}" for n in dupes], "files": 0,
                "signature": "absent"}
    if MANIFEST not in data:
        return {"ok": False, "problems": [f"no {MANIFEST} in the archive"], "files": 0, "signature": "absent"}
    listed: dict[str, str] = {}
    for line in data[MANIFEST].decode("utf-8").splitlines():
        m = _HASH_LINE.match(line)
        if not m:
            problems.append(f"malformed manifest line: {line[:80]!r}")
            continue
        listed[m.group(2)] = m.group(1)
    for name, digest in sorted(listed.items()):
        if _unsafe(name):
            problems.append(f"unsafe path in manifest: {name!r}")
        elif name not in data:
            problems.append(f"listed but missing: {name}")
        elif _sha256(data[name]) != digest:
            problems.append(f"hash mismatch: {name}")
    extra = sorted(set(names) - set(listed) - {MANIFEST, SIGNATURE, PUBLIC_KEY})
    problems += [f"not in the manifest: {n}" for n in extra]
    signature = "absent"
    if SIGNATURE in data:
        if pubkey is None:
            signature = "not checked (give --pubkey)"
        else:
            signature = "invalid"
            try:
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives import serialization
                key = serialization.load_pem_public_key(Path(pubkey).read_bytes())
                kind, _, hexsig = data[SIGNATURE].decode("utf-8").strip().partition(" ")
                if kind != "ed25519":
                    problems.append(f"unknown signature type {kind!r}")
                else:
                    key.verify(bytes.fromhex(hexsig), data[MANIFEST])
                    signature = "valid"
            except InvalidSignature:
                problems.append("signature does not match the manifest")
            except (ValueError, TypeError) as exc:
                problems.append(f"signature could not be checked: {exc}")
    elif pubkey is not None:
        problems.append("a public key was given but the archive is not signed")
    return {"ok": not problems, "problems": problems, "files": len(listed), "signature": signature}
