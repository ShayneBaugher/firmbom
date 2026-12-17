"""Software installers: the product an installer package installs.

The extract handlers for installer formats (MSI, NSIS, Inno Setup, VMware VIB, Burn bundles, makeself ...) record
the product identity they read from the package (``installer_name``, ``installer_version``,
``installer_vendor``, ``installer_format`` and format specifics) as container metadata. Each package becomes an
application component; ``firmbom:package_file`` names the installer, so the component reads as shipped inside
the image, not installed. The files the installer carries are scored by the ordinary detectors.
"""

from __future__ import annotations

import re

from ...model import ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import item

_ARCH_TAIL = re.compile(r"(?<!\s)\s*[\(\[]\s*(?:x64|x86|64-bit|32-bit|amd64|win64|win32)[^\)\]]*[\)\]]\s*$", re.I)
_SPECIFIC = ("msi_upgrade_code", "msi_product_code", "msi_summary_template", "msi_kind", "nsis_compression",
             "nsis_version", "inno_version", "inno_compression", "vib_type", "vib_vendor", "vib_release_date",
             "vib_summary", "makeself_label", "makeself_compression", "burn_version", "izpack_version", "izpack_compression",
             "wise_script", "install4j_main_class", "installshield_version_word", "installshield_major")


def _clean_name(name: str, version: str | None) -> str:
    out = name.strip()
    if version:
        for v in (version, ".".join(version.split(".")[:2]), ".".join(version.split(".")[:3])):
            # (the look-behind: a long run of blanks is tried once, not from each of its characters)
            out = re.sub(r"(?<![\s\-_])[\s\-_]*v?" + re.escape(v) + r"(?=\W|$)", "", out, count=1).strip() if v else out
    for _ in range(2):
        out = _ARCH_TAIL.sub("", out)
    return out.strip(" -_") or name.strip()


def _pe_group(view, facts, installer_path: str, name: str) -> str | None:
    """The group key the PE version-info detector gives the same product's files inside this installer, so the
    installer's own sighting and the product's executables are one component."""
    prefix = installer_path + "/"
    for node in view.leaf_files():
        with item(facts, node.path):
            if not node.path.startswith(prefix) or node.fmt not in ("pe", "mz"):
                continue
            vi = (facts.pe(node) or {}).get("version_info") or {}
            product = (vi.get("ProductName") or "").strip()
            if product and product.lower() == name.lower():
                return f"pe:{(vi.get('CompanyName') or '').strip().lower()}:{product.lower()}"
    return None


def detect_installers(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node in view.tree.nodes:
        info = (node.meta or {}).get("format_info") or {}
        if not isinstance(info, dict) or not info.get("installer_name") or node.kind != "file":
            continue
        with item(facts, node.path):
            out.append(_installer(view, facts, node, info))
    return out


def _installer(view, facts, node, info: dict) -> Candidate:
    """The application component of one installer package, from the identity its handler recorded."""
    raw = info["installer_name"]
    version = str(info["installer_version"]) if info.get("installer_version") else None
    name = _clean_name(str(raw), version) or str(raw)
    props = {"firmbom:package_file": node.path, "firmbom:installer_format": str(info.get("installer_format") or node.fmt)}
    if version and re.fullmatch(r"\d+(\.\d+){2,3}", version):
        parts = version.split(".")  # Windows Installer pads versions to 3-4 parts: 24.08.00.0 is release 24.08
        while len(parts) > 2 and not parts[-1].strip("0"):
            parts.pop()
        if ".".join(parts) != version:
            props["firmbom:installer_version_raw"] = version
            version = ".".join(parts)
    for k in _SPECIFIC:
        if info.get(k):
            props[f"firmbom:{k}"] = str(info[k])[:300]
    vendor = info.get("installer_vendor") or None
    group = _pe_group(view, facts, node.path, name)
    return Candidate(
        name=name, version=version, type="application", supplier=vendor, origin=ORIGIN_UNKNOWN,
        purl_type="generic", files=[], owns_files=False, group_key=group, properties=props,
        description=info.get("installer_description") or None,
        evidence=[Evidence(f"installer:{props['firmbom:installer_format']}",
                           f"product identity read from the {props['firmbom:installer_format']} installer",
                           node.path, f"{raw}\n{version or ''}"[:200], 0.9)])


def detect_vib(view, facts) -> list[Candidate]:
    """VMware VIB packages (``ar`` archives): name, version and vendor from ``descriptor.xml``."""
    out: list[Candidate] = []
    for node in view.leaf_files():
        if not node.path.endswith(".vib/descriptor.xml"):
            continue
        with item(facts, node.path):
            c = _vib(view, node)
            if c is not None:
                out.append(c)
    return out


def _vib(view, node) -> Candidate | None:
    text = view.read(node, 256 << 10).decode("utf-8", "replace")

    def tag(t: str) -> str | None:
        # ([^<]* then strip: "\s*([^<]+?)\s*<" is cubic on a long run of blanks)
        m = re.search(rf"<{t}>([^<]*)</{t}>", text)
        return (m.group(1).strip() or None) if m else None
    name, version = tag("name"), tag("version")
    if not name:
        return None
    pkg = node.path[:-len("/descriptor.xml")]
    props = {"firmbom:package_file": pkg, "firmbom:installer_format": "vib"}
    for k in ("type", "release-date", "summary"):
        if tag(k):
            props[f"firmbom:vib_{k.replace('-', '_')}"] = tag(k)[:200]
    return Candidate(
        name=name, version=version, type="application", supplier=tag("vendor"), origin=ORIGIN_UNKNOWN,
        purl_type="generic", files=[f for f in (n.path for n in view.leaf_files()) if f.startswith(pkg + "/")],
        owns_files=True, group_key=f"vib:{pkg}", properties=props, description=tag("summary"),
        evidence=[Evidence("installer:vib", "VIB descriptor", node.path, f"{name} {version or ''}"[:200], 0.95)])


DETECTORS = [detect_installers, detect_vib]
