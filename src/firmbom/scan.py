"""End-to-end scan: extract → analyze → compose → write outputs."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from . import __version__
from .analyze.symbol_floors import annotate as annotate_symbol_floors
from .analyze.detectors import run_all
from .analyze.facts import FactCache
from .analyze.raw_arch import identify_raw, msp430_vectors
from .analyze.detectors.crypto_material import certificate_verdicts
from .extract.entropy import window_summary
from .analyze.detectors.toolchain_meta import toolchain_overview
from .analyze.view import SYSTEM_METADATA, ScanView
from .compose.compose import build_components, cpe_unmapped
from .extract.base import Limits
from .extract.engine import Extractor, Tree
from .extract.identify import EXECUTABLE_FORMATS, HEAD as HEAD_BYTES, leaf_format
from .identification import SUMMARY_LIST
from .model import Candidate, ORIGIN_PROPRIETARY, Component, Evidence
from .output.docid import reference_epoch
from .tiers import is_lead

log = logging.getLogger("firmbom")


@dataclass
class ScanResult:
    root: Component
    components: list[Component]
    dependencies: dict[str, list[str]]
    file_owner: dict[str, str]
    tree: Tree
    info: dict[str, Any] = field(default_factory=dict)
    coverage: dict[str, Any] = field(default_factory=dict)
    errors: list[dict[str, Any]] = field(default_factory=list)
    timings: dict[str, Any] = field(default_factory=dict)
    images: list[dict[str, Any]] = field(default_factory=list)
    # K5: {"distribution": {...}, "shipped": {source package: [source versions]}} from the known-file packs
    distro_pack: dict[str, Any] = field(default_factory=dict)
    # {"summary": ..., "findings": [...], "database": ...} when matched against a vulnerability database
    vulnerabilities: dict[str, Any] | None = None
    # kernel configurations found in the image (enabled and not-set options), for kernel configuration VEX
    kernel_configs: list[dict[str, Any]] = field(default_factory=list)
    # what the applicability checks read (firmbom.applic.facts): kernel symbols, platform, imports, services
    applicability_facts: dict[str, Any] = field(default_factory=dict)
    # exploit mitigations over the image's ELF files (hardening_overview)
    hardening: dict[str, Any] = field(default_factory=dict)
    # preset accounts, password hash schemes and SSH keys (firmbom.credentials)
    credentials: dict[str, Any] = field(default_factory=dict)
    # secrets in file contents: fixed-format tokens, JWTs, signing secrets, passwords (firmbom.secrets)
    secrets: dict[str, Any] = field(default_factory=dict)
    # insecure configuration by rule: services, SSH, package managers, Wi-Fi, web command flows (firmbom.config_audit)
    configuration: dict[str, Any] = field(default_factory=dict)
    # CWE-classed weaknesses found by the audit (the web command-execution flows)
    weaknesses: dict[str, Any] = field(default_factory=dict)
    # toolchain facts stated by the binaries: compiler labels of .comment, ARM build attributes, rustc commits
    toolchain: dict[str, Any] = field(default_factory=dict)
    # identification coverage (identification.py): the summary of executable bytes a named component explains, every
    # unidentified executable ranked, and the firmbom:exposure:* properties by bom-ref
    coverage_identification: dict[str, Any] = field(default_factory=dict)
    unidentified: list[dict[str, Any]] = field(default_factory=list)
    exposure: dict[str, dict[str, str]] = field(default_factory=dict)
    # executables packed with a runtime packer (UPX): their contents were not inspected
    packed: list[dict[str, Any]] = field(default_factory=list)


def distro_shipped(pack: dict | None, osinfo: dict) -> dict[str, set[str]] | None:
    """K5: the source versions the known-file pack's release ships, only when that release is the image's
    (os-release names it: same ID and VERSION_ID). Shared by the live scan and ``firmbom vulns`` on a scan.json."""
    pack = pack or {}
    dist = pack.get("distribution") or {}
    if dist and osinfo.get("os_id") and str(osinfo["os_id"]).lower() == dist.get("namespace") and \
            osinfo.get("os_version") == dist.get("version") and isinstance(pack.get("shipped"), dict):
        return {k: set(v) for k, v in pack["shipped"].items()}
    return None


def match_vulnerabilities(res: ScanResult, vulndb: Path, vex: list[dict] | None = None,
                          applicability: str = "standard", trust_configured: bool = False) -> dict[str, Any]:
    """Match the scan's components against a local vulnerability database (firmbom vulndb build)."""
    from .applic.facts import from_doc
    from .vulns.db import meta, open_db
    from .vulns.match import NOT_ASSESSED_REASONS, FeedLookup, match_all, not_assessed_rows, subjects_from_components

    con = open_db(vulndb)
    try:
        # a lead (tiers.py) names a file or a grouping, not an identity: it gets no findings
        assessed = [c for c in res.components if not is_lead(c)]
        subs, osinfo = subjects_from_components(assessed)
        facts = from_doc({"kernel_configs": res.kernel_configs, "applicability_facts": res.applicability_facts,
                          "root": {"properties": dict(res.root.properties)}, "dependencies": res.dependencies,
                          "components": [{"bom_ref": c.bom_ref, "files": list(c.files),
                                          "properties": dict(c.properties)} for c in assessed]})
        shipped = distro_shipped(getattr(res, "distro_pack", None), osinfo)  # a result built elsewhere may lack one
        plans: dict[str, str] = {}
        out = match_all(con, subs, kernel_configs=res.kernel_configs, vex=vex, applicability=applicability,
                        facts=facts, trust_configured=trust_configured, distro_shipped=shipped, plans=plans,
                        **osinfo)
        out["database"] = {k: v for k, v in meta(con).items() if k != "schema"}
        # V3: every component is either assessed (its plan is in ``plans``) or listed here with one reason; the feed
        # lookup reads the database, so the rows are made before it is closed
        rows = not_assessed_rows(res.components, plans, FeedLookup(con))
    finally:
        con.close()
    out["not_assessed"] = rows
    counts = {r: sum(1 for x in rows if x["reason"] == r) for r in NOT_ASSESSED_REASONS}
    out["summary"]["not_assessed"] = {r: n for r, n in counts.items() if n}
    res.vulnerabilities = out
    return out


def hardening_overview(tree: Tree, facts: FactCache, file_owner: dict[str, str], names: dict[str, str]) -> dict[str, Any]:
    """Exploit mitigations over the image's ELF programs and libraries (checksec semantics), and the programs
    missing the basic ones, with the component that owns each."""
    rows = []
    for n in tree.nodes:
        if n.kind != "file" or n.fmt != "elf" or n.extracted:
            continue
        ef = facts.elf(n) or {}
        h = ef.get("hardening")
        if h:
            rows.append((n.path, ef.get("type") == "exec" or bool(ef.get("interp")), h, ef.get("arch")))
    # the image's own architectures: a co-processor's firmware ELF (a GPU or DSP image) is not a program
    arches = Counter(r[3] for r in rows)
    top = max(arches.values()) if arches else 0
    excluded = {str(a or "unknown"): n for a, n in sorted(arches.items(), key=lambda x: str(x[0])) if n * 10 < top}
    rows = [(p, prog, h) for p, prog, h, a in rows if arches[a] * 10 >= top]
    if not rows:
        return {}
    out: dict[str, Any] = {}
    if excluded:  # disclosed: these binaries are outside the summary and the policy
        out["excluded_architectures"] = excluded
    for label, pick in (("programs", True), ("libraries", False)):
        sel = [h for _p, prog, h in rows if prog == pick]
        if not sel:
            continue
        t = {"total": len(sel), "nx": sum(1 for h in sel if h.get("nx")),
             "relro_full": sum(1 for h in sel if h.get("relro") == "full"),
             "relro_partial": sum(1 for h in sel if h.get("relro") == "partial"),
             "canary": sum(1 for h in sel if h.get("canary")), "fortify": sum(1 for h in sel if h.get("fortify")),
             "textrel": sum(1 for h in sel if h.get("textrel")),
             "insecure_rpath": sum(1 for h in sel if h.get("insecure_rpath"))}
        # "unknown": the binary cannot tell (no PT_GNU_STACK, a stripped static program, the C library itself)
        unknown = {k: sum(1 for h in sel if k in h and h[k] is None) for k in ("nx", "canary", "fortify")}
        if any(unknown.values()):
            t["unknown"] = {k: v for k, v in unknown.items() if v}
        if pick:
            t["pie"] = sum(1 for h in sel if h.get("pie"))
            t["static"] = sum(1 for h in sel if h.get("static"))
        out[label] = t
    weak, binaries = [], []
    for path, prog, h in sorted(rows):
        ref = file_owner.get(path)
        comp = names.get(ref) if ref else None
        missing, unknown = mitigation_status(h, prog)
        if missing or unknown:
            binaries.append({"path": path, "kind": "program" if prog else "library", "component": comp,
                             "missing": missing, **({"unknown": unknown} if unknown else {})})
        if not prog:
            continue
        basic = [m for m in missing if m in ("NX", "PIE", "RELRO", "canary", "insecure RPATH")]
        if len(basic) >= 2 or "NX" in basic or "insecure RPATH" in basic:
            weak.append({"path": path, "component": comp, "missing": basic})
    out["weakest_programs"] = weak[:500]
    out["weak_programs"] = len(weak)
    # every binary lacking a mitigation (or unable to show one), for per-binary findings; the list is capped for
    # display, so the policy counts come from ``missing_combinations``, over every binary
    out["binaries"] = binaries[:MAX_HARDENING_ROWS]
    if len(binaries) > MAX_HARDENING_ROWS:
        out["binaries_truncated"] = len(binaries)
    combos = Counter((b["kind"], tuple(b["missing"])) for b in binaries if b["missing"])
    out["missing_combinations"] = [{"kind": k, "missing": list(m), "count": n}
                                   for (k, m), n in sorted(combos.items())]
    return out


MAX_HARDENING_ROWS = 20000

# --require-hardening names -> the label mitigation_status() reports when a binary lacks it
HARDENING_REQUIREMENTS = {"nx": "NX", "pie": "PIE", "relro": "RELRO", "full-relro": "full RELRO", "canary": "canary",
                          "fortify": "FORTIFY", "no-textrel": "TEXTREL", "no-rpath": "insecure RPATH"}


def mitigation_status(h: dict[str, Any], program: bool) -> tuple[list[str], list[str]]:
    """The mitigations one binary lacks, and those it cannot show (checksec semantics; PIE for programs only,
    a library is position independent by construction). FORTIFY "missing" can also mean no fortifiable call."""
    missing: list[str] = []
    unknown: list[str] = []

    def put(label: str, ok: bool | None) -> None:
        if ok is None:
            unknown.append(label)
        elif not ok:
            missing.append(label)
    put("NX", h.get("nx"))
    if program and h.get("pie") is not None:
        put("PIE", h["pie"])
    relro = h.get("relro")
    put("RELRO", relro != "none" if relro else None)
    if relro == "partial":
        missing.append("full RELRO")
    put("canary", h.get("canary"))
    put("FORTIFY", h.get("fortify"))
    if h.get("textrel"):
        missing.append("TEXTREL")
    if h.get("insecure_rpath"):
        missing.append("insecure RPATH")
    return missing, unknown


def hardening_violations(hardening: dict[str, Any], required: list[str]) -> list[dict[str, Any]]:
    """Binaries that break a --require-hardening policy: a required mitigation is missing (unknown never fails).
    "pie" applies to programs only; the rest to programs and libraries."""
    labels = {HARDENING_REQUIREMENTS[r] for r in required}
    if "full RELRO" in labels:  # no RELRO at all is not full RELRO either
        labels.add("RELRO")
    bad = []
    for b in hardening.get("binaries", []):
        hit = [m for m in b["missing"] if m in labels]
        if hit:
            bad.append({"path": b["path"], "component": b.get("component"), "missing": hit})
    return bad


def hardening_violation_count(hardening: dict[str, Any], required: list[str]) -> int:
    """How many binaries break the policy, over every binary (not only the listed ones). A result without the
    per-combination counts (an older scan.json) is counted from its list."""
    combos = hardening.get("missing_combinations")
    if combos is None:
        return len(hardening_violations(hardening, required))
    labels = {HARDENING_REQUIREMENTS[r] for r in required}
    if "full RELRO" in labels:
        labels.add("RELRO")
    return sum(c["count"] for c in combos if labels & set(c["missing"]))


def license_compliance(res: ScanResult) -> dict[str, Any]:
    """Licence categories, obligations and potential conflicts of the scan's components (firmbom.compliance)."""
    from .compliance import analyze
    comps = [{"bom_ref": c.bom_ref, "name": c.name, "version": c.version, "type": c.type, "origin": c.origin,
              "licenses": list(c.licenses or [])} for c in res.components]
    return analyze(comps, res.dependencies)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


_VER_IN_NAME = re.compile(r"(?i)(?:^|[-_.])v?(\d+(?:\.\d+){1,3}(?:[-_.]?(?:rc|beta|alpha|b|r)\d+)?)(?=$|[-_.])")


def _newest_mtime(root: Path, cap: int = 500_000, exclude: tuple[Path, ...] = ()) -> int | None:
    """The newest modification time of the files under a directory input (bounded walk, links not followed):
    the document's timestamp for a directory, like a file input's own modification time. Excluded
    directories (the scan's own output folder inside the input) are not part of the input."""
    skip = {os.path.normcase(os.path.abspath(e)) for e in exclude}
    newest, seen = 0, 0
    for dirpath, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if os.path.normcase(os.path.abspath(os.path.join(dirpath, d))) not in skip)
        for f in sorted(files):  # sorted: which files the cap leaves out does not depend on directory order
            seen += 1
            if seen > cap:
                return newest or None
            try:
                st = os.lstat(os.path.join(dirpath, f))
            except OSError:
                continue
            newest = max(newest, int(st.st_mtime))
    return newest or None


def _root_component(input_path: Path, tree: Tree, components: list[Component],
                    exclude: tuple[Path, ...] = ()) -> Component:
    name = input_path.name
    for ext in (".gz", ".xz", ".bz2", ".zst", ".zip", ".img", ".bin", ".wic", ".tar", ".ifs", ".hex", ".srec", ".s19",
                ".fw", ".trx", ".chk", ".ota", ".raw"):
        if name.lower().endswith(ext):
            name = name[: -len(ext)]
    m = None
    for m in _VER_IN_NAME.finditer(name):
        pass
    version = m.group(1) if m else None
    sha = tree.nodes[0].sha256 if tree.nodes and tree.nodes[0].sha256 else (_sha256(input_path) if input_path.is_file() else None)
    os_comps = [c for c in components if c.type == "operating-system"]
    supplier = next((c.supplier for c in components if c.type == "device" and c.supplier), None)
    props = {"firmbom:input_file": input_path.name}
    try:
        if input_path.is_file():
            props["firmbom:input_mtime"] = str(int(input_path.stat().st_mtime))
        elif input_path.is_dir():
            newest = _newest_mtime(input_path, exclude=exclude)
            if newest:
                props["firmbom:input_mtime"] = str(newest)
    except OSError:
        pass
    if os_comps:
        props["firmbom:operating_systems"] = ", ".join(sorted({f"{c.name} {c.version or ''}".strip() for c in os_comps}))
    # a package descriptor whose listed files are in the image with the hashes it states names the package the
    # image is: its product, release, part number and supplier
    descs = [c for c in components if any(e.method == "update:descriptor" for e in c.evidence)
             and c.properties.get("firmbom:listed_files_confirmed")]
    if descs:
        d = max(descs, key=lambda c: (len(c.properties["firmbom:listed_files_confirmed"].split(", ")),
                                      -min(f.count("/") for f in c.files)))
        name, version, supplier = d.name, d.version, d.supplier or supplier
        props["firmbom:identity_basis"] = "package descriptor " + min(d.files, key=lambda f: f.count("/"))
        for k in ("firmbom:part_number", "firmbom:release_label", "firmbom:package_type"):
            if d.properties.get(k):
                props[k] = d.properties[k]
    return Component(bom_ref="firmware-image", name=name or input_path.name, version=version, type="firmware",
                     origin=ORIGIN_PROPRIETARY, supplier=supplier, hashes={"SHA-256": sha} if sha else {},
                     properties=props, confidence=1.0,
                     evidence=[Evidence("input", "the scanned image", input_path.name, confidence=1.0)])


def platform_summary(tree: Tree, facts: FactCache, components: list[Component]) -> dict[str, Any]:
    arch = Counter()
    for n in tree.nodes:
        if n.kind == "file" and n.fmt == "elf" and not n.extracted:
            ef = facts.elf(n) or {}
            if ef.get("arch"):
                arch[ef["arch"]] += 1
    kinds = []
    names = {c.name.lower() for c in components}
    for c in components:
        if c.cpe:
            parts = c.cpe.split(":")
            if len(parts) > 4:
                names.add(parts[4])
        for alt in c.properties.get("firmbom:also_seen_as", "").split(", "):
            if alt:
                names.add(alt.lower())
    cats = {c.properties.get("firmbom:category", "") for c in components}
    if any(c.type == "operating-system" and "android" in c.name.lower() for c in components):
        kinds.append("android")
    if "linux_kernel" in names or any("linux" in c.name.lower() and c.type == "operating-system" for c in components):
        kinds.append("linux")
    if any("qnx" in n for n in names):
        kinds.append("qnx")
    if "windows-embedded-compact" in names or "windows_ce" in names:
        kinds.append("windows-ce")
    if "rtos" in cats or any(x in names for x in ("freertos", "zephyr", "threadx", "vxworks", "nuttx", "rt-thread", "ucos-ii", "ucos-iii", "embos")):
        kinds.append("rtos")
    if "autosar" in cats or any("autosar" in n or "microsar" in n for n in names):
        kinds.append("autosar")
    has_fs = bool([n for n in tree.nodes if n.meta.get("is_root")])
    if not has_fs and not kinds:
        kinds.append("bare-metal")
    return {"platforms": kinds or ["unknown"], "elf_architectures": dict(arch.most_common(8)),
            "raw_images": raw_images(tree, facts)}


_SEGMENT_ADDR = re.compile(r"(?:^|/)seg_([0-9a-fA-F]{8})\.bin$")
MAX_RAW_CHECKS = 256


def raw_images(tree: Tree, facts: FactCache) -> list[tuple[str, dict[str, str]]]:
    """(path, architecture facts) of loose headerless images whose reset structure identifies the CPU."""
    out = []
    checked = 0
    for n in tree.nodes:
        if n.kind != "file" or n.extracted or n.rel is not None or n.fmt not in (None, "data") or n.size < 64:
            continue
        checked += 1
        if checked > MAX_RAW_CHECKS:
            break
        try:
            info = identify_raw(facts.view.read(n, 2048))
        except Exception:  # noqa: BLE001 - an analysis fact must never stop the scan
            log.exception("raw architecture check failed for %s", n.path)
            continue
        m = _SEGMENT_ADDR.search(n.path)
        if not info and m and n.size <= 0x10000:
            try:
                info = msp430_vectors(facts.view.read(n, 0x10000), int(m.group(1), 16))
            except Exception:  # noqa: BLE001
                info = None
        if not info:
            continue
        # the container that emitted the image knows where it loads: Intel HEX / S-record segments are named
        # by their address, VBF blocks and ODX-F binary flash data carry it
        if "load_address" not in info and "entry_point" not in info:
            try:
                addr = int(str(n.meta["load_address"]), 16) if n.meta.get("load_address") else None
            except ValueError:
                addr = None
            if addr is not None:
                info["load_address"] = f"0x{addr:08x}"
            elif m:
                info["load_address"] = f"0x{int(m.group(1), 16):08x}"
        out.append((n.path, info))
    return out


def _opaque_bytes(tree: Tree, leafs: list, min_size: int = 1 << 20, samples: int = 24, win: int = 1 << 16) -> int:
    """Bytes of leaf files with no recognised format (and at least 1 MiB) estimated to be high-entropy: the share of
    evenly spread 64 KiB windows at or above the entropy threshold, times the file size."""
    from .extract.engine import HIGH_ENTROPY_BITS, shannon_entropy

    total = 0
    for n in leafs:
        if n.fmt not in (None, "data") or (n.size or 0) < min_size or not n.sha256:
            continue
        try:
            with open(tree.blob_path(n), "rb") as f:
                hi = 0
                step = max(win, n.size // samples)
                taken = 0
                for off in range(0, n.size - win + 1, step):
                    f.seek(off)
                    taken += 1
                    hi += shannon_entropy(f.read(win)) >= HIGH_ENTROPY_BITS
        except OSError:
            continue
        if taken:
            total += n.size * hi // taken
    return total


def coverage(tree: Tree, components: list[Component], file_owner: dict[str, str]) -> dict[str, Any]:
    leafs = [n for n in tree.nodes if n.kind == "file" and not n.extracted and not n.meta.get("false_carve")]
    execs = [n for n in leafs if n.fmt in EXECUTABLE_FORMATS]
    by_ref = {c.bom_ref: c for c in components}

    def identified(path: str) -> bool:
        ref = file_owner.get(path)
        c = by_ref.get(ref) if ref else None
        return c is not None and c.properties.get("firmbom:origin_basis") != "unattributed-binaries"

    # bytes of a carved container that no carve explains; when the container itself belongs to an identified
    # component (a kernel image with an embedded initramfs), the rest of it is that component's own content
    gap_bytes = sum(n.meta.get("gap_bytes", 0) for n in tree.nodes if not identified(n.path))
    # unrecognised data files that look compressed or encrypted, whoever claims them: a kernel's decompressed image
    # holding tens of megabytes of an unknown packed payload is not "the kernel's own content"
    opaque = _opaque_bytes(tree, leafs) + sum(n.meta.get("gap_high_entropy_bytes", 0) for n in tree.nodes)
    return {
        "opaque_high_entropy_bytes": opaque,
        "leaf_files": len(leafs),
        "leaf_files_attributed": sum(1 for n in leafs if n.path in file_owner),
        "executables": len(execs),
        "executables_identified": sum(1 for n in execs if identified(n.path)),
        "executables_unattributed_grouped": sum(1 for n in execs if n.path in file_owner and not identified(n.path)),
        "unexplained_bytes": gap_bytes,
        # of those, the bytes that look encrypted or compressed with a scheme no handler knows
        "unexplained_high_entropy_bytes": sum(n.meta.get("gap_high_entropy_bytes", 0) for n in tree.nodes
                                              if not identified(n.path)),
        "unextracted_containers": len(tree.stats.unextracted_containers),
        # files whose content could not be read back (an antivirus blocking a security tool): listed, not analysed
        "unreadable_files": sum(1 for n in leafs if n.fmt == "unreadable"),
    }


UNEXPLAINED_RATIO = 0.01  # an image with more unexplained (non-padding) bytes than this share is partial
UNEXPLAINED_MIN_BYTES = 4096  # ... and never for fewer bytes than this (headers, small trailers)


def _opaque_blob(view: ScanView, node) -> bool:
    """A container whose own format nothing names (a vendor firmware blob that was carved): the bytes between
    its carved parts are unexplained. A file of a known format whose streams were carved (a PDF's zlib
    objects, a zlib stream with its parent's tail) holds its own structure there instead."""
    if node.meta.get("carved_from") and node.parent is not None:
        # a carved stream's tail (past what its format consumed) is its parent's: unexplained when the parent
        # is an opaque blob, the parent format's own structure otherwise
        return _opaque_blob(view, view.tree.nodes[node.parent])
    if node.fmt not in (None, "data"):
        return False
    try:
        with open(view.tree.blob_path(node), "rb") as f:
            head = f.read(HEAD_BYTES)
    except (OSError, TypeError, AttributeError, AssertionError):
        return True
    return leaf_format(head) in (None, "text") if head else False


HIGH_ENTROPY_MIN = 7.5  # bits per byte: every 64 KiB window of an unexplained region at least this (uniform data)


def _unexplained_entropy(view: ScanView, node) -> dict | None:
    """Measured description of a blob's unexplained regions when every window of them is high-entropy (min window
    entropy at least HIGH_ENTROPY_MIN, no known magic in them: the callers only reach here for unexplained bytes).
    None when any window is lower, or nothing could be read. Reads are bounded by the entropy helper."""
    gaps = [(int(o), int(n)) for o, n in node.meta.get("gaps", []) if int(n) >= (64 << 10)]
    if not gaps or not node.sha256:
        return None
    total_bytes = 0
    lo, windows = None, 0
    budget = 16 << 20  # bytes examined across all the regions of one blob
    try:
        with open(view.tree.blob_path(node), "rb") as fh:
            for off, length in gaps:
                if budget <= 0:
                    break
                s = window_summary(fh, off, length, limit=min(length, budget))
                budget -= min(length, budget)
                if not s["windows"]:
                    continue
                windows += s["windows"]
                total_bytes += length
                lo = s["min"] if lo is None else min(lo, s["min"])
    except OSError:
        return None
    if lo is None or lo < HIGH_ENTROPY_MIN:
        return None
    return {"bytes": total_bytes, "min": lo, "windows": windows}


def _owned_by_identified(path: str, file_owner: dict[str, str], components: list[Component]) -> bool:
    ref = file_owner.get(path)
    if not ref:
        return False
    c = next((c for c in components if c.bom_ref == ref), None)
    return c is not None and c.properties.get("firmbom:origin_basis") != "unattributed-binaries"


def _image_labels(view: ScanView) -> tuple[bool, dict[int, str]]:
    """Whether the input holds several independent system images (each root with its own system metadata), and the
    image every node belongs to (its root's path; "" outside every root). Composition and every inference that votes
    over the files (known-file release resolution) use the same scopes."""
    nodes = view.tree.nodes
    roots = {r.label for r in view.fs_roots if any(r.lget(p) for p in SYSTEM_METADATA)}
    labels: dict[int, str] = {}
    for node in nodes:
        labels[node.id] = node.path if node.path in roots else labels.get(node.parent, "")
    return len(roots) > 1, labels


def _compose_images(view: ScanView, facts: FactCache, candidates: list[Candidate]):
    nodes = view.tree.nodes
    by_path = {n.path: n for n in nodes}
    prefix = nodes[0].path + "/"
    independent, labels = _image_labels(view)
    roots = {label for label in labels.values() if label}  # the system roots (each labels its own node)
    scoped_nodes = defaultdict(list)
    for node in nodes:
        scoped_nodes[labels[node.id]].append(node)

    def scope(path: str | None) -> str:
        if not path:
            return ""
        node = by_path.get(path) or by_path.get(path.rsplit("#", 1)[0])
        return labels[node.id] if node else ""

    if independent:
        scoped_candidates = defaultdict(list)
        for candidate in candidates:
            files = defaultdict(list)
            evidence = defaultdict(list)
            for path in candidate.files:
                files[scope(path)].append(path)
            for ev in candidate.evidence:
                evidence[scope(ev.location)].append(ev)
            for image in files.keys() | evidence.keys() or {""}:
                if not image and not files[image] and any(files):
                    continue
                scoped_candidates[image].append(replace(candidate, files=files[image],
                                                         evidence=evidence[image] or evidence[""],
                                                         properties=dict(candidate.properties)))

        components = []
        extra = {"file_owner": {}, "dependencies": {}}
        for image, members in sorted(scoped_nodes.items()):
            image_roots = [r for r in view.fs_roots if r.label in by_path
                           if labels.get(by_path[r.label].id) == image]
            key = image.removeprefix(prefix) if image else "."
            found, relations = build_components(view.for_image(members, image_roots), facts,
                                                 scoped_candidates[image], image=key)
            components.extend(found)
            for k, values in relations.items():
                extra[k].update(values)
    else:
        components, extra = build_components(view, facts, candidates)

    refs = defaultdict(set)
    executable_counts = Counter()
    attributed_counts = Counter()
    for node in nodes:
        if node.fmt in EXECUTABLE_FORMATS and not node.extracted and not node.meta.get("false_carve"):
            image = labels[node.id]
            executable_counts[image] += 1
            if node.path in extra["file_owner"]:
                attributed_counts[image] += 1

    for component in components:
        for path in component.files + [e.location for e in component.evidence if e.location]:
            node = by_path.get(path) or by_path.get(path.rsplit("#", 1)[0])
            if node is not None:
                refs[labels[node.id]].add(component.bom_ref)
                # A payload without a system manifest still has a visible container occurrence.
                current = node
                while not labels[node.id] and current.parent is not None and not current.extracted:
                    current = nodes[current.parent]
                if not labels[node.id]:
                    refs[current.path].add(component.bom_ref)

    images = []
    visible = {n.id for n in nodes if n.parent is None or n.extracted or n.meta.get("is_root") or n.path in roots
               or n.meta.get("unknown_blob")
               or any(k in n.meta for k in ("unextracted", "unprocessed", "partial", "appended_archive",
                                             "deep_extraction"))}
    visible_parent = {}
    for node in nodes:
        parent = visible_parent.get(node.parent)
        visible_parent[node.id] = node.id if node.id in visible else parent
        if node.id not in visible:
            continue
        reason = next((node.meta[k] for k in ("unextracted", "unprocessed", "partial") if k in node.meta), None)
        warnings = node.meta.get("warnings", [])
        attempts = node.meta.get("deep_extraction")
        tool = node.meta.get("deep_tool")
        has_gap = (attempts or tool) and node.meta.get("gap_bytes")
        # an extracted container whose unexplained (non-padding) bytes pass the threshold is not complete:
        # those bytes may hold anything (U6). The bytes of a container an identified component owns (a kernel
        # image around its carved initramfs) are that component's own content.
        gap = node.meta.get("gap_bytes", 0)
        if (node.extracted and not has_gap and gap > max(UNEXPLAINED_MIN_BYTES, UNEXPLAINED_RATIO * (node.size or 0))
                and not node.meta.get("unknown_blob")  # that node gets its own single unknown-format line below
                and _opaque_blob(view, node)
                and not _owned_by_identified(node.path, extra["file_owner"], components)):
            pct = 100.0 * gap / max(1, node.size or 0)
            # the unexplained bytes are data of a format nothing here decodes (the reason class "unknown format");
            # when every window of them is high-entropy, the measurement is stated (not claimed as compressed or
            # ciphered). The generic line stays after it, as it always was.
            unknown = _unexplained_entropy(view, node)
            text = f"unknown format: {gap} bytes ({pct:.1f}%) of data that no format explains"
            if unknown is not None:
                text += (f"; high-entropy with no known magic (window entropy min {unknown['min']} bits per byte "
                         f"over {unknown['windows']} windows of 64 KiB); not decoded")
            warnings = [*warnings, text, f"{gap} bytes ({pct:.1f}%) not explained by any format"]
            has_gap = True
        if (node.meta.get("unknown_blob") and not node.extracted and node.size
                and not _owned_by_identified(node.path, extra["file_owner"], components)):
            # no format and no carved magic: the whole blob is unknown data, and the measured entropy says what
            # kind of data it looks like (uniform high entropy: compressed or encrypted; not decoded here). One
            # "unknown format" line, then the generic unexplained line, and nothing else for this node.
            with open(view.tree.blob_path(node), "rb") as fh:
                ent = window_summary(fh, 0, node.size)
            warnings = [*warnings,
                        f"unknown format: {node.size} bytes of data that no format and no carved magic recognises "
                        f"(window entropy min {ent['min']} mean {ent['mean']} bits per byte over {ent['windows']} "
                        f"windows of 64 KiB)",
                        f"{node.size} bytes (100.0%) not explained by any format"]
            has_gap = True
        images.append({
            "id": node.id, "parent": parent, "path": node.path, "format": node.fmt,
            "sha256": node.sha256, "status": "partial" if warnings or node.meta.get("partial") or (has_gap and node.extracted)
            else "unprocessed" if node.meta.get("unprocessed") else "unextracted" if reason
            else "unresolved" if has_gap else "complete",
            "reason": reason, "warnings": warnings, "reused": bool(node.meta.get("reused_extraction")),
            "components": sorted(refs[node.path]),
            **({"deep_extraction": attempts} if attempts else {}),
            **({"extraction_tool": tool, "offset": node.meta["offset"], "source_length": node.meta["source_length"]}
               if tool else {}),
            # a whole unknown blob has no gap record: all of its bytes are the unexplained ones
            **({"unexplained_bytes": node.meta.get("gap_bytes", node.size or 0),
                "gaps": node.meta.get("gaps", [(0, node.size or 0)])} if has_gap else {}),
            **({"executables": executable_counts[node.path], "executables_attributed": attributed_counts[node.path]}
               if node.path in roots else {}),
        })
    return components, extra, images


def _record_pack_rows(cands, view, build_id_of: dict[str, str], hits: dict[str, set[str]]) -> None:
    """``firmbom:kb_pack`` on each known-file sighting: the packs whose rows named its files (by SHA-256 or build
    ID). With the file hashes the SBOM already carries, the rows can be found again: the result is reproducible."""
    sha_of = {n.path: n.sha256 for n in view.leaf_files() if n.sha256}
    for c in cands:
        labels: set[str] = set()
        # the packs of the key that matched each file (its evidence names it): a SHA-256 match does not also
        # credit the packs that only know the file's build ID
        key_of = {e.location: e.quote for e in c.evidence if e.method == "known-file"}
        for f in c.files:
            sha = sha_of.get(f)
            quote = key_of.get(f) or ""
            if quote.startswith("build-id:"):
                labels |= hits.get(build_id_of.get(sha, ""), set())
            elif quote.startswith("sha256:"):
                labels |= hits.get(sha, set())
            else:  # a file past the evidence sample: either key
                labels |= hits.get(sha, set()) | hits.get(build_id_of.get(sha, ""), set())
        labels.discard("")
        if labels:
            c.properties["firmbom:kb_pack"] = ", ".join(sorted(labels))


def scan(input_path: Path, workdir: Path, *args, yara_rules: list[Path] | None = None, **kw) -> ScanResult:
    """Scan an image (see ``_scan``). ``yara_rules``: YARA rule files or directories run beside the bundled rules
    and the store's ``yara`` packs (unless ``no_packs``); the rule files used are recorded in ``info.packs``."""
    from . import packs as pack_store
    from .analyze import yara_rules as yr
    store = kw.get("pack_dir") or pack_store.default_dir()
    used, skipped, paths = pack_store.yara_for_scan(store, no_packs=bool(kw.get("no_packs")),
                                                    explicit=yara_rules or [])
    old = os.environ.get(yr.ENV)
    if paths:
        os.environ[yr.ENV] = os.pathsep.join(str(p) for p in paths)
    else:
        os.environ.pop(yr.ENV, None)
    # the rules this scan runs, keyed by the digests just recorded for them (see yara_rules.set_scan_rules)
    digest_of = {r["name"]: r["sha256"] for r in used}
    token = yr.set_scan_rules(paths, [digest_of.get(p.name, "") for p in paths])
    try:
        res = _scan(input_path, workdir, *args, **kw)
        if paths:
            from .analyze.signatures import get_database
            db = get_database()
            compiled = {os.path.normcase(os.path.abspath(p)) for p in (db.yara.paths if db.yara else [])}
            # a rule file that did not compile ran no rule: reported as skipped, not as used
            bad = {p.name for p in paths if os.path.normcase(os.path.abspath(p)) not in compiled}
            if bad:
                skipped = skipped + [{"name": r["name"], "kind": "yara",
                                      "reason": "does not compile (see the signature problems)"}
                                     for r in used if r["name"] in bad]
                used = [r for r in used if r["name"] not in bad]
    finally:
        yr.reset_scan_rules(token)
        if old is None:
            os.environ.pop(yr.ENV, None)
        else:
            os.environ[yr.ENV] = old
    if used or skipped:
        info = res.info.setdefault("packs", {})
        info["used"] = sorted(info.get("used", []) + used, key=lambda r: (r["name"], r.get("sha256", "")))
        info["skipped"] = sorted(info.get("skipped", []) + skipped, key=lambda s: s["name"])
    return res


def _scan(input_path: Path, workdir: Path, limits: Limits | None = None, keep_work: bool = True,
          isolate: bool = True, known_files: dict[str, Any] | None = None,
          debuginfod: list[str] | None = None, debuginfod_cache: Path | None = None,
          exclude: tuple[Path, ...] = (), *, deep_extract: bool = False,
          openwrt_packs: list[Path] | None = None, sdk_packs: list[Path] | None = None,
          analyst_identities: dict[str, Any] | None = None, known_packs: list | None = None,
          code_packs: list[Path] | None = None, no_code_pack: bool = False, pack_dir: Path | None = None,
          no_packs: bool = False, known_paths: list[Path] | None = None) -> ScanResult:
    """``known_files``: a ``firmbom-known-files/1`` mapping; ``known_packs``: ``kbpack.Pack`` objects, asked
    only for this image's keys and merged after ``known_files`` in the order given. ``pack_dir``/``no_packs``: the
    installed pack store (packs.select_for_scan), merged after both."""
    t0 = time.monotonic()
    input_path = Path(input_path)
    ex = Extractor(workdir, limits=limits, isolate=isolate, deep_extract=deep_extract)
    tree = ex.scan_dir(input_path, exclude=exclude) if input_path.is_dir() else ex.scan(input_path)
    t_extract = time.monotonic() - t0
    view = ScanView(tree)
    facts = FactCache(view)
    facts.code_packs = list(code_packs or [])
    facts.no_code_pack = bool(no_code_pack)
    errors: list[dict[str, Any]] = list(tree.stats.errors)
    timings: dict[str, float] = {}
    cands = run_all(view, facts, errors, timings)
    link_nodes = [n for n in view.tree.nodes if n.kind == "symlink"]
    # K6: the installed known-file packs this scan uses, merged with the --known-files databases given
    # (known_paths names those files, for the record). The selection is recorded in info["packs"].
    from . import packs as pack_store
    pack_info, pack_paths = pack_store.select_for_scan(
        view, lambda n: (facts.elf(n) or {}).get("arch") or "", pack_dir or pack_store.default_dir(),
        no_packs=no_packs, explicit=known_paths or [])
    known_packs = list(known_packs or [])
    store_db: dict[str, str] = {}  # label of a store database pack -> its store name
    if any(pack_store.is_db(pp) for pp in pack_paths):
        from . import kbpack
        for pp in [pp for pp in pack_paths if pack_store.is_db(pp)]:
            try:
                pk = kbpack.Pack(pp)
            except ValueError as exc:
                errors.append({"where": "pack store", "error": str(exc)[:500]})
                continue
            store_db[pk.label] = pp.name
            known_packs.append(pk)
        pack_paths = [pp for pp in pack_paths if not pack_store.is_db(pp)]
    if known_packs:
        from . import kbpack
        from .known_files import empty as kb_empty, merge as kb_merge
        t_kb = time.monotonic()
        pack_bids = {n.sha256: b for n in view.leaf_files() if n.fmt == "elf" and n.sha256
                     for b in [(facts.elf(n) or {}).get("build_id")] if b}
        keys = kbpack.scan_keys(view.leaf_files(), link_nodes, pack_bids)
        # a copy: the caller's mapping is not changed by what the packs add
        combined = kb_merge(kb_empty(), known_files) if known_files else None
        pack_hits: dict[str, set[str]] = {}  # file SHA-256 or build ID -> labels of the packs that hold it
        hits_per_pack: dict[str, int] = {}
        prepared = kbpack.Keys(*keys)  # once: every pack is asked the same keys

        def ask(pack):
            return pack.subset(prepared) if isinstance(pack, kbpack.Pack) else pack.subset(*keys)

        # packs are asked in parallel (each has its own connection; SQLite releases the GIL while it searches) and
        # merged in their given order, so the result does not depend on which answers first
        if len(known_packs) > 1:
            import concurrent.futures as _cf
            # not named ``ex``: that is the Extractor, read again for the deep-extraction summary
            with _cf.ThreadPoolExecutor(max_workers=min(4, len(known_packs))) as pool:
                parts = list(pool.map(ask, known_packs))
        else:
            parts = [ask(p) for p in known_packs]
        for pack, part in zip(known_packs, parts):
            found = list(part["files"]) + list(part.get("build_ids") or {})
            hits_per_pack[getattr(pack, "label", "")] = len(found)
            for k in found:
                pack_hits.setdefault(k, set()).add(getattr(pack, "label", ""))
            combined = part if combined is None else kb_merge(combined, part)
        known_files = combined
        timings["known_packs"] = round(time.monotonic() - t_kb, 3)
        # how many of the image's file hashes and build IDs each store pack holds (a pack holding none is
        # still listed as used: it was asked)
        by_name = {store_db[lbl]: n for lbl, n in hits_per_pack.items() if lbl in store_db}
        if store_db:
            # what each pack's keys_found is out of: the image's file hashes and build IDs asked of every pack
            pack_info["keys_asked"] = len(set(keys[0])) + len(set(keys[1]))
        for u in pack_info.get("used", []):
            if u["name"] in by_name:
                u["keys_found"] = by_name[u["name"]]
    if pack_paths:
        from .known_files import load as kb_load, merge as kb_merge
        for pp in pack_paths:
            try:
                doc = kb_load(pp)
            except (OSError, ValueError) as exc:
                errors.append({"where": "pack store", "error": str(exc)[:500]})
                continue
            known_files = doc if known_files is None else kb_merge(known_files, doc)
    if known_files:
        from .known_files import candidates as known_candidates
        bids = None
        if known_files.get("build_ids"):
            bids = {n.sha256: b for n in view.leaf_files() if n.fmt == "elf" and n.sha256
                    for b in [(facts.elf(n) or {}).get("build_id")] if b}
        arch_of = lambda n: (facts.elf(n) or {}).get("arch") or ""  # noqa: E731
        independent, labels = _image_labels(view)
        if not independent:
            known_c = known_candidates(view.leaf_files(), known_files, link_nodes, bids, arch_of=arch_of)
        else:
            # independent images resolve their releases apart: one image's files never vote for another's
            leaves, links_by = defaultdict(list), defaultdict(list)
            for n in view.leaf_files():
                leaves[labels.get(n.id, "")].append(n)
            for n in link_nodes or ():
                links_by[labels.get(n.id, "")].append(n)
            known_c = []
            for image in sorted(leaves.keys() | links_by.keys()):
                known_c.extend(known_candidates(leaves[image], known_files, links_by[image], bids, arch_of=arch_of))
        if known_packs and pack_hits:
            _record_pack_rows(known_c, view, pack_bids, pack_hits)
        cands.extend(known_c)
    if debuginfod:
        from .debuginfod import candidates as debuginfod_candidates
        # files a known-file database already names are not asked about again (its records keep the epoch
        # that debuginfod's archive names leave out)
        named = {f for c in (known_c if known_files else []) if c.version for f in c.files}
        cands.extend(debuginfod_candidates(view, facts, debuginfod, debuginfod_cache, errors, skip=named))
    # OpenWrt images that state their release: the official feed's file list names the package of each ELF file
    # (after the owners above, which it leaves alone; it never replaces a stated version)
    from .analyze import openwrt_index as owi
    from .compose.compose import Composer
    # a fingerprint's release that is another project's literal (nftables' "1.0.8" in libnftables.so read as
    # libnftnl's) is no stated version, and that file is the other project's: settled before the file list
    # compares versions with it
    gone = {id(c) for c in Composer._drop_other_projects_literals([c for c in cands if not c.owns_files])}
    cands[:] = [c for c in cands if id(c) not in gone]
    try:
        cands.extend(owi.candidates(view, cands, owi.load(extra=openwrt_packs or ())))
    except Exception as e:  # noqa: BLE001 - recorded: the scan goes on without this evidence
        log.exception("OpenWrt file-list lookup failed")
        errors.append({"where": "openwrt index", "error": f"{type(e).__name__}: {e}"[:500]})
    # Alpine images that state their release: the branch's file list names the package of each ELF file whose
    # content is the listed build's (same rules as the OpenWrt list)
    from .analyze import alpine_index as api
    try:
        cands.extend(api.candidates(view, cands))
    except Exception as e:  # noqa: BLE001 - recorded: the scan goes on without this evidence
        log.exception("Alpine file-list lookup failed")
        errors.append({"where": "alpine index", "error": f"{type(e).__name__}: {e}"[:500]})
    # ESP-IDF and Zephyr images: the SDK's own components, by the features its release archives make unique
    # (after the framework and vendored signatures, whose versions it may fill in: S2 and S3)
    from .analyze import sdk_map as smap
    try:
        cands.extend(smap.candidates(view, cands, extra=sdk_packs or ()))
    except Exception as e:  # noqa: BLE001 - recorded: the scan goes on without this evidence
        log.exception("SDK map lookup failed")
        errors.append({"where": "sdk map", "error": f"{type(e).__name__}: {e}"[:500]})
    # ESP8266 NONOS / RTOS SDK images that state their release: the libraries that release bundles (lwIP, FreeRTOS,
    # mbedTLS, axTLS) at the versions its headers state
    try:
        cands.extend(smap.esp8266_bundled(cands))
    except Exception as e:  # noqa: BLE001 - recorded: the scan goes on without this evidence
        log.exception("ESP8266 SDK bundled libraries failed")
        errors.append({"where": "esp8266 sdk libraries", "error": f"{type(e).__name__}: {e}"[:500]})
    # analyst-confirmed identities last: they take their files from every candidate above (see analyst.py)
    analyst_info: dict[str, Any] = {}
    if analyst_identities is not None:
        from . import analyst
        cands, analyst_info = analyst.apply(cands, view.leaf_files(), analyst_identities)
    comps, extra, images = _compose_images(view, facts, cands)
    annotate_symbol_floors(comps, view, facts)
    root = _root_component(input_path, tree, comps, exclude)
    errors.extend(facts.errors)
    plat = platform_summary(tree, facts, comps)
    root.properties["firmbom:platforms"] = ", ".join(plat["platforms"])
    try:
        certificate_verdicts(comps, reference_epoch(root))  # expiry against the document time, never the wall clock
    except Exception as e:  # noqa: BLE001 - like the overviews: recorded, and the scan is partial
        log.exception("certificate verdicts failed")
        errors.append({"where": "certificate verdicts", "error": f"{type(e).__name__}: {e}"})
    if plat["raw_images"]:
        first = plat["raw_images"][0][1]
        root.properties["firmbom:cpu_architecture"] = ", ".join(sorted({i["architecture"] for _p, i in plat["raw_images"]}))
        for k in ("isa", "endianness", "load_address", "entry_point", "reset_handler", "initial_sp", "irq_vectors",
                  "boot_structure", "boot_checksum"):
            if first.get(k):
                root.properties[f"firmbom:{k}"] = first[k]
    cov = coverage(tree, comps, extra["file_owner"])
    cov["packed_executables"] = len(facts.packed)
    info = {
        "firmbom_version": __version__,
        "nodes": tree.stats.nodes,
        "files": tree.stats.files,
        "containers_extracted": tree.stats.extracted_containers,
        "platforms": ", ".join(plat["platforms"]),
        "elf_architectures": ", ".join(f"{k}:{v}" for k, v in plat["elf_architectures"].items()),
    }
    info["cpe_unmapped"] = cpe_unmapped(comps)  # open-source components with no CPE and no purl-keyed identity
    # leads (tiers.py) are listed, not counted, and get no vulnerability findings: the reader sees how many were left out
    info["leads"] = sum(1 for c in comps if is_lead(c))
    info["leads_not_assessed"] = info["leads"]
    info.update(analyst_info)
    info["packs"] = pack_info  # K6: the packs used and skipped, by name, kind, version and sha256 (never a path)
    # optional capabilities that were not available (e.g. Capstone for code-level matching) say so here
    if facts.optional_capabilities:
        info["optional_capabilities"] = dict(sorted(facts.optional_capabilities.items()))
    if deep_extract:
        recovered = set()
        payloads = 0
        for node in tree.nodes:
            if node.extracted and node.meta.get("deep_tool"):
                payloads += 1
                recovered.add(node.id)
            elif node.parent in recovered:
                recovered.add(node.id)
        roots = [r for r in view.fs_roots if r.container.id in recovered and any(r.lget(p) for p in SYSTEM_METADATA)]
        root_labels = {r.label for r in roots}
        recovered_refs = {ref for img in images if img["path"] in root_labels for ref in img["components"]}
        packages = {(c.purl or c.name, c.version) for c in comps if c.bom_ref in recovered_refs and c.version
                    and any(e.method.startswith("package-db:") for e in c.evidence)}
        info["deep_extraction"] = {
            "tools": {name: tool.version for name, tool in ex.external_tools.items()},
            "unavailable": ex.unavailable_tools,
            "payloads_recovered": payloads,
            "filesystems_recovered": len(root_labels),
            "package_versions_recovered": len(packages),
            "unverified_signatures": sum(hit["status"] != "recovered" for image in images
                                         for attempt in image.get("deep_extraction", [])
                                         for hit in attempt.get("observations", [])),
        }
    if plat["raw_images"]:
        info["raw_architectures"] = "; ".join(f"{p.rsplit('/', 1)[-1]}: {i['architecture']}"
                                              for p, i in plat["raw_images"][:16])
    res = ScanResult(root=root, components=comps, dependencies=extra["dependencies"], file_owner=extra["file_owner"],
                     tree=tree, info=info, coverage=cov, errors=errors, images=images,
                     kernel_configs=list(facts.kernel_configs), applicability_facts=dict(facts.applicability),
                     packed=list(facts.packed))
    # the owner of every file a check has facts for: a stored scan.json lists at most 500 files per component, and
    # re-assessing it must still tie each fact to its component (applic.facts.from_doc reads this back)
    fact_paths = set(((facts.applicability.get("patch_presence") or {}).get("files") or {})) | \
        set(facts.applicability.get("elf") or {})
    owners = {p: extra["file_owner"][p] for p in sorted(fact_paths) if p in extra["file_owner"]}
    if owners:
        res.applicability_facts["file_owner"] = owners
    from .identification import component_exposure, identification as identify
    services = res.applicability_facts.get("services") or []
    try:
        res.coverage_identification, res.unidentified = identify(tree, comps, extra["file_owner"], services,
                                                                 extra["dependencies"])
        res.exposure = component_exposure(comps, extra["dependencies"], services, tree)
    except Exception as e:  # noqa: BLE001 - recorded: the scan goes on, and it is partial
        log.exception("identification coverage failed")
        res.errors.append({"where": "identification coverage", "error": f"{type(e).__name__}: {e}"[:500]})
    # K5: the release the known-file packs describe and the source versions they ship (not written to the outputs)
    if known_files and known_files.get("distribution"):
        from .known_files import shipped_index
        res.distro_pack = {"distribution": dict(known_files["distribution"]),
                           "shipped": {k: sorted(v) for k, v in shipped_index(known_files).items()}}
    # Wall-clock figures vary run to run; they stay out of the documents unless asked for (--timings).
    from .credentials import overview as credentials_overview
    from .secrets import overview as secrets_overview
    from .config_audit import audit as config_audit
    audited: dict[str, dict[str, Any]] = {}  # one pass over the image serves both sections

    def _audit_once() -> dict[str, dict[str, Any]]:
        if not audited:
            audited.update(config_audit(view))
        return audited

    overviews = (("hardening", lambda: hardening_overview(tree, facts, extra["file_owner"],
                                                         {c.bom_ref: c.name for c in comps})),
                 ("credentials", lambda: credentials_overview(view)), ("secrets", lambda: secrets_overview(view)),
                 ("configuration", lambda: _audit_once()["configuration"]),
                 ("weaknesses", lambda: _audit_once()["weaknesses"]),
                 ("toolchain", lambda: toolchain_overview(view, facts)))
    for name, fn in overviews:
        try:
            setattr(res, name, fn())
        except Exception as e:  # noqa: BLE001 - an overview never stops the scan, but its loss makes it partial
            log.exception("%s overview failed", name)
            res.errors.append({"where": f"{name} overview", "error": f"{type(e).__name__}: {e}"[:500]})
    res.timings = {"seconds_extract": round(t_extract, 1), "seconds_total": round(time.monotonic() - t0, 1),
                   "detector_seconds": timings, **facts.timing}
    reasons = completeness(res)
    res.info["scan_status"] = "partial" if reasons else "complete"
    if reasons:
        res.info["scan_status_reasons"] = "; ".join(reasons)
    if not keep_work:
        shutil.rmtree(workdir / "blobs", ignore_errors=True)
    return res


def completeness_detail(res: "ScanResult") -> dict[str, Any]:
    """What the scan could not look at: components missing from an SBOM are only as trustworthy as this is empty."""
    st = res.tree.stats
    cov = res.coverage
    packed_data = max(cov.get("unexplained_high_entropy_bytes", 0), cov.get("opaque_high_entropy_bytes", 0))
    # an image that is mostly encrypted or packed data is not "complete" however cleanly its parts unpacked
    mostly_opaque = packed_data >= (1 << 20) or (st.input_bytes and packed_data * 20 >= st.input_bytes)
    reasons = completeness(res)
    return {
        # one record: the scan status, the CLI exit and every writer agree (completeness() states the reasons)
        "complete": not reasons,
        "reasons": reasons,
        "errors": len(res.errors),
        "mostly_opaque": bool(mostly_opaque),
        "packed_executables": len(res.packed),
        "unexplained_bytes": cov.get("unexplained_bytes", 0),
        "probably_encrypted_or_compressed_bytes": max(cov.get("unexplained_high_entropy_bytes", 0),
                                                      cov.get("opaque_high_entropy_bytes", 0)),
        "containers_not_extracted": len(st.unextracted_containers),
        "carved_containers_failed": len(st.carve_failures),
        "limits_hit": len(st.limits_hit),
    }


def completeness(res: ScanResult) -> list[str]:
    """Why a scan is not complete (empty when it is): detector or parser errors, limits that stopped
    extraction, and images that are partial, unresolved, unprocessed or not extracted. A scan is "complete"
    only when this is empty; the CLI exits 4 otherwise, and every output states it."""
    out = []
    st = res.tree.stats
    if res.errors:
        out.append(f"{len(res.errors)} errors (scan.json 'errors')")
    if st.limits_hit:
        shown = "; ".join(str(x)[:240] for x in st.limits_hit[:3])
        out.append(f"{len(st.limits_hit)} limits reached (scan.json 'limits_hit'): {shown}")
    if st.unextracted_containers:
        out.append(f"{len(st.unextracted_containers)} containers not extracted")
    if st.carve_failures:
        out.append(f"{len(st.carve_failures)} carved containers failed to unpack")
    if res.packed:
        out.append(f"{len(res.packed)} packed executables not analysed")
    cov = res.coverage or {}
    opaque = max(cov.get("unexplained_high_entropy_bytes", 0), cov.get("opaque_high_entropy_bytes", 0))
    if opaque >= (1 << 20) or (st.input_bytes and opaque * 20 >= st.input_bytes):
        out.append(f"{opaque} bytes look encrypted or compressed with an unknown scheme")
    by: dict[str, int] = {}
    for img in res.images:
        if img.get("status") not in ("complete", None):
            by[img["status"]] = by.get(img["status"], 0) + 1
    for status in sorted(by):
        out.append(f"{by[status]} {status} image(s) (scan.json 'images')")
    return out


def write_outputs(res: ScanResult, outdir: Path, formats: list[str], timings: bool = False,
                  cdx_version: str = "1.6") -> dict[str, Path]:
    from .output.cyclonedx import to_cyclonedx
    from .output.report import to_html
    from .output.spdx import to_spdx
    from .output.spdx3 import to_spdx3

    outdir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    # results built elsewhere (an imported SBOM, a test's stand-in) may not carry the identification coverage
    ident = getattr(res, "coverage_identification", None) or {}
    unidentified = getattr(res, "unidentified", None) or []
    exposure = getattr(res, "exposure", None) or {}
    scan_info = {**{k: v for k, v in res.info.items() if not isinstance(v, dict)}, **{f"coverage.{k}": v for k, v in res.coverage.items()},
                 **{f"coverage_identification.{k}": v for k, v in ident.items()
                    if v is not None and not isinstance(v, (dict, list))}}
    if res.vulnerabilities and res.vulnerabilities.get("database"):
        scan_info["vulnerability_database"] = json.dumps(res.vulnerabilities["database"], sort_keys=True)
    if "cyclonedx" in formats:
        p = outdir / "sbom.cdx.json"
        vulns = res.vulnerabilities["findings"] if res.vulnerabilities else None
        not_assessed = {r["component"]: r["reason"] for r in (res.vulnerabilities or {}).get("not_assessed", [])}
        p.write_text(json.dumps(to_cyclonedx(res.components, res.root, res.dependencies, scan_info, vulns,
                                             spec_version=cdx_version, exposure=exposure,
                                             not_assessed=not_assessed or None, packs=res.info.get("packs")),
                                   indent=1), encoding="utf-8", newline="\n")  # LF on every platform
        written["cyclonedx"] = p
    if "spdx" in formats:
        p = outdir / "sbom.spdx.json"
        p.write_text(json.dumps(to_spdx(res.components, res.root, res.dependencies, res.root.name, res.info), indent=1),
                     encoding="utf-8", newline="\n")
        written["spdx"] = p
    if "spdx3" in formats:
        p = outdir / "sbom.spdx3.json"
        p.write_text(json.dumps(to_spdx3(res.components, res.root, res.dependencies, res.root.name, res.info),
                                indent=1), encoding="utf-8", newline="\n")
        written["spdx3"] = p
    if "json" in formats:
        p = outdir / "scan.json"
        p.write_text(json.dumps({
            "root": _comp_dict(res.root), "components": [_comp_dict(c) for c in res.components],
            "dependencies": res.dependencies, "images": res.images, "info": res.info, "coverage": res.coverage, "errors": res.errors[:2000],
            # the summary ("unidentified" is the count), and the first SUMMARY_LIST unidentified executables
            # (--unidentified writes all of them)
            **({"coverage_identification": {**ident, "unidentified_files": unidentified[:SUMMARY_LIST]}}
               if ident else {}),
            # firmbom:exposure:* by bom-ref (the properties the CycloneDX components carry); the components above
            # stay as they are
            **({"exposure": dict(sorted(exposure.items()))} if exposure else {}),
            "unextracted": res.tree.stats.unextracted_containers[:2000], "limits_hit": res.tree.stats.limits_hit[:500],
            "carve_failures": res.tree.stats.carve_failures[:500],
            "packed_executables": res.packed[:500],
            "completeness": completeness_detail(res),
            "license_compliance": license_compliance(res),
            **({"hardening": res.hardening} if res.hardening else {}),
            **({"credentials": res.credentials} if res.credentials else {}),
            # present whenever the secrets scan ran: an empty findings list is evidence that it found nothing
            **({"secrets": res.secrets} if res.secrets else {}),
            **({"configuration": res.configuration} if res.configuration else {}),
            # always present once the analysis ran: its budget record must not vanish when there are no findings
            **({"weaknesses": res.weaknesses} if res.weaknesses.get("findings") or res.weaknesses.get("analysis")
               else {}),
            **({"kernel_configs": res.kernel_configs} if res.kernel_configs else {}),
            **({"applicability_facts": res.applicability_facts} if res.applicability_facts else {}),
            # K5's shipped-version index, so `firmbom vulns` on this file assesses as the live scan did
            **({"distro_pack": res.distro_pack} if getattr(res, "distro_pack", None) else {}),
            **({"toolchain": res.toolchain} if res.toolchain else {}),
            **({"vulnerabilities": res.vulnerabilities} if res.vulnerabilities else {}),
            **({"timings": res.timings} if timings else {}),
        }, indent=1, default=str), encoding="utf-8", newline="\n")
        written["json"] = p
    if res.vulnerabilities:
        from .output.vulns import findings_csv
        p = outdir / "vulnerabilities.csv"
        p.write_text(findings_csv(res.vulnerabilities["findings"]), encoding="utf-8", newline="")
        written["csv"] = p
    if res.vulnerabilities and ("openvex" in formats or "csaf" in formats):
        from .output.docid import _input_key, document_time
        from .vex_io import entries_from_findings, revise, write_document
        comps = {c.bom_ref: {"name": c.name, "version": c.version, "purl": c.purl, "cpe": c.cpe,
                             "hashes": c.hashes} for c in res.components}
        entries, vmeta = revise(entries_from_findings(res.vulnerabilities["findings"], comps), None, None,
                                document_time(res.root), _input_key(res.root))
        for fmt, name in (("openvex", "vex.openvex.json"), ("csaf", "vex.csaf.json")):
            if fmt in formats:
                p = outdir / name
                p.write_text(write_document(fmt, entries, vmeta), encoding="utf-8", newline="\n")
                written[fmt] = p
    if "tree" in formats:
        p = outdir / "tree.jsonl"
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            for d in res.tree.to_jsonable():
                d["component"] = res.file_owner.get(d["path"])
                f.write(json.dumps(d, default=str) + "\n")
        written["tree"] = p
    if "html" in formats:
        p = outdir / "report.html"
        p.write_text(to_html(res), encoding="utf-8", newline="\n")
        written["html"] = p
    return written


def _scan_signature():
    """scan's signature: _scan's parameters plus yara_rules (for callers that inspect what scan accepts)."""
    import inspect
    sig = inspect.signature(_scan)
    params = [p for p in sig.parameters.values() if p.kind is not p.VAR_KEYWORD]
    params.append(inspect.Parameter("yara_rules", inspect.Parameter.KEYWORD_ONLY, default=None,
                                    annotation="list[Path] | None"))
    return sig.replace(parameters=params)


scan.__signature__ = _scan_signature()


def _comp_dict(c: Component) -> dict[str, Any]:
    d = asdict(c)
    d["evidence"] = [e.to_dict() for e in c.evidence]
    if len(d["files"]) > 500:
        d["file_count"] = len(d["files"])
        d["files"] = d["files"][:500]
    return d
