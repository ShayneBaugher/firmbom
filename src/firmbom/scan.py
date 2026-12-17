"""End-to-end scan: extract → analyze → compose → write outputs."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field, replace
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
from .compose.images import fold_nested_images
from .extract.base import Limits
from .extract.engine import Extractor, Tree
from .extract.identify import EXECUTABLE_FORMATS, HEAD as HEAD_BYTES, leaf_format
from .model import Candidate, ORIGIN_PROPRIETARY, Component, Evidence
from .output.docid import reference_epoch
# moved to output/ and compliance.py; bound here for callers that import them from scan
from .output.serialize import component_dict as _comp_dict  # noqa: F401
from .audit.compliance import license_compliance  # noqa: F401
from .output.write import completeness, completeness_detail, write_outputs  # noqa: F401
from .tiers import is_lead
from .pipeline.config import ScanConfig
from .pipeline.lookups import run_lookups
from .pipeline.coverage import (HIGH_ENTROPY_MIN, UNEXPLAINED_MIN_BYTES, UNEXPLAINED_RATIO, _opaque_blob,
                                _opaque_bytes, _owned_by_identified, _unexplained_entropy, coverage)
from .pipeline.platform import (MAX_RAW_CHECKS, _SEGMENT_ADDR, _VER_IN_NAME, _newest_mtime, _root_component, _sha256,
                                platform_summary, raw_images)
from .audit.hardening import (HARDENING_REQUIREMENTS, MAX_HARDENING_ROWS, hardening_overview,
                              hardening_violation_count, hardening_violations, mitigation_status)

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
    # preset accounts, password hash schemes and SSH keys (firmbom.audit.credentials)
    credentials: dict[str, Any] = field(default_factory=dict)
    # secrets in file contents: fixed-format tokens, JWTs, signing secrets, passwords (firmbom.audit.secrets)
    secrets: dict[str, Any] = field(default_factory=dict)
    # insecure configuration by rule: services, SSH, package managers, Wi-Fi, web command flows (firmbom.audit.config_audit)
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
    from .applic import match_all
    from .vulns.match import NOT_ASSESSED_REASONS, FeedLookup, not_assessed_rows, subjects_from_components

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
        components = fold_nested_images(components, extra,
                                        lambda p: by_path[p].sha256 if p in by_path else None)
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


def _reconcile_known(claims, others, view, pack_info: dict[str, Any]) -> list:
    """The known-file claims that remain beside the image's own package databases and detectors (the four rules of
    ``known_files.reconcile_claims``); what was dropped or folded is counted in ``pack_info["claims"]``."""
    from .analyze.distribution import image_ecosystems
    from .knowledge.known_files import NATIVE_FORMATS, reconcile_claims
    if not claims:
        return claims
    others = [c for c in others if not c.properties.get("firmbom:identity_basis") == "known-file hash"]
    kept, log = reconcile_claims(
        claims, others, ecosystems=image_ecosystems(view, others),
        native={n.path for n in view.leaf_files() if n.fmt in NATIVE_FORMATS},
        symlinks={n.path for n in view.tree.nodes if n.kind == "symlink"})
    if log:
        pack_info["claims"] = {"kept": len(kept), **{rule: len(v) for rule, v in sorted(log.items())}}
    return kept


def scan(input_path: Path, workdir: Path, *args, yara_rules: list[Path] | None = None,
         config: ScanConfig | None = None, **kw) -> ScanResult:
    """Scan an image (see ``_scan``). ``yara_rules``: YARA rule files or directories run beside the bundled rules
    and the store's ``yara`` packs (unless ``no_packs``); the rule files used are recorded in ``info.packs``.
    ``config``: every option in one value (pipeline/config.py), instead of the keywords."""
    if config is not None:
        if args or kw or yara_rules is not None:
            raise TypeError("scan: pass the options either as config or as keywords, not both")
        kw = config.options()
        yara_rules = kw.pop("yara_rules")
    from .knowledge import packs as pack_store
    from .analyze.rules import yara as yr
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
            from .analyze.rules.index import get_database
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


def _ask_packs(view: ScanView, facts: FactCache, link_nodes: list, known_packs: list,
               known_files: dict[str, Any] | None, store_db: dict[str, str], pack_info: dict[str, Any],
               timings: dict[str, float]) -> tuple[dict[str, Any] | None, dict[str, set[str]], dict[str, str]]:
    """Ask every known-file pack for this image's keys and merge the answers into ``known_files`` (a copy),
    in the packs' order; also the pack labels holding each key and the image's build IDs."""
    from .knowledge import kbpack
    from .knowledge.known_files import empty as kb_empty, merge as kb_merge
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
    return known_files, pack_hits, pack_bids


def _known_sightings(view: ScanView, facts: FactCache, link_nodes: list, known_files: dict[str, Any],
                     cands: list, pack_info: dict[str, Any], known_packs: list, pack_hits: dict[str, set[str]],
                     pack_bids: dict[str, str]) -> list:
    """The sightings the known-file data gives (per image when the images are independent), reconciled with
    the detectors' and added to ``cands``."""
    from .knowledge.known_files import candidates as known_candidates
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
    known_c = _reconcile_known(known_c, cands, view, pack_info)
    cands.extend(known_c)
    return known_c


def _index_lookups(view: ScanView, cands: list, errors: list[dict[str, Any]], openwrt_packs: list[Path] | None,
                   sdk_packs: list[Path] | None) -> None:
    """The pre-pass that settles other projects' literals, then the release lookups (pipeline/lookups.py),
    each adding to ``cands``; a failing lookup is recorded in ``errors`` and the scan goes on."""
    from .compose.compose import Composer
    # a fingerprint's release that is another project's literal (nftables' "1.0.8" in libnftables.so read as
    # libnftnl's) is no stated version, and that file is the other project's: settled before the file list
    # compares versions with it
    gone = {id(c) for c in Composer._drop_other_projects_literals([c for c in cands if not c.owns_files])}
    cands[:] = [c for c in cands if id(c) not in gone]
    run_lookups(view, cands, errors, ScanConfig(openwrt_packs=openwrt_packs, sdk_packs=sdk_packs))


def _deep_extraction_info(tree: Any, view: ScanView, comps: list, images: list, ex: Extractor) -> dict[str, Any]:
    """info["deep_extraction"]: the external tools, and what they recovered."""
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
    return {
        "tools": {name: tool.version for name, tool in ex.external_tools.items()},
        "unavailable": ex.unavailable_tools,
        "payloads_recovered": payloads,
        "filesystems_recovered": len(root_labels),
        "package_versions_recovered": len(packages),
        "unverified_signatures": sum(hit["status"] != "recovered" for image in images
                                     for attempt in image.get("deep_extraction", [])
                                     for hit in attempt.get("observations", [])),
    }


def _identification(res: ScanResult, tree: Any, comps: list, extra: dict[str, Any], facts: FactCache) -> None:
    """The owners of the files checks have facts for, identification coverage and component exposure."""
    # the owner of every file a check has facts for: a stored scan.json lists at most 500 files per component, and
    # re-assessing it must still tie each fact to its component (applic.facts.from_doc reads this back)
    fact_paths = set(((facts.applicability.get("patch_presence") or {}).get("files") or {})) | \
        set(facts.applicability.get("elf") or {})
    owners = {p: extra["file_owner"][p] for p in sorted(fact_paths) if p in extra["file_owner"]}
    if owners:
        res.applicability_facts["file_owner"] = owners
    from .sbomtools.identification import component_exposure, identification as identify
    services = res.applicability_facts.get("services") or []
    try:
        res.coverage_identification, res.unidentified = identify(tree, comps, extra["file_owner"], services,
                                                                 extra["dependencies"])
        res.exposure = component_exposure(comps, extra["dependencies"], services, tree)
    except Exception as e:  # noqa: BLE001 - recorded: the scan goes on, and it is partial
        log.exception("identification coverage failed")
        res.errors.append({"where": "identification coverage", "error": f"{type(e).__name__}: {e}"[:500]})


def _overviews(res: ScanResult, view: ScanView, tree: Any, facts: FactCache, comps: list,
               extra: dict[str, Any]) -> None:
    """The hardening, credentials, secrets, configuration, weaknesses and toolchain overviews; one that fails is
    recorded and makes the scan partial."""
    from .audit.credentials import overview as credentials_overview
    from .audit.secrets import overview as secrets_overview
    from .audit.config_audit import audit as config_audit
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


def _knowledge_and_lookups(view: ScanView, facts: FactCache, cands: list, errors: list[dict[str, Any]],
                           timings: dict[str, float], *, known_files: dict[str, Any] | None,
                           known_packs: list | None, pack_dir: Path | None, no_packs: bool,
                           known_paths: list[Path] | None, debuginfod: list[str] | None,
                           debuginfod_cache: Path | None, openwrt_packs: list[Path] | None,
                           sdk_packs: list[Path] | None, analyst_identities: dict[str, Any] | None,
                           ) -> tuple[list, dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
    """After the detectors: the known-file packs and databases, debuginfod, the release lookups and the
    analyst's identities, each adding sightings. Returns the sightings, the pack selection (info["packs"]),
    the merged known-file data and the analyst summary."""
    link_nodes = [n for n in view.tree.nodes if n.kind == "symlink"]
    # K6: the installed known-file packs this scan uses, merged with the --known-files databases given
    # (known_paths names those files, for the record). The selection is recorded in info["packs"].
    from .knowledge import packs as pack_store
    from .analyze.distribution import image_distribution
    pack_info, pack_paths = pack_store.select_for_scan(
        view, lambda n: (facts.elf(n) or {}).get("arch") or "", pack_dir or pack_store.default_dir(),
        no_packs=no_packs, explicit=known_paths or [], image_distribution=image_distribution)
    known_packs = list(known_packs or [])
    store_db: dict[str, str] = {}  # label of a store database pack -> its store name
    if any(pack_store.is_db(pp) for pp in pack_paths):
        from .knowledge import kbpack
        for pp in [pp for pp in pack_paths if pack_store.is_db(pp)]:
            try:
                pk = kbpack.Pack(pp)
            except ValueError as exc:
                errors.append({"where": "pack store", "error": str(exc)[:500]})
                continue
            store_db[pk.label] = pp.name
            known_packs.append(pk)
        pack_paths = [pp for pp in pack_paths if not pack_store.is_db(pp)]
    pack_hits: dict[str, set[str]] = {}
    pack_bids: dict[str, str] = {}
    if known_packs:
        known_files, pack_hits, pack_bids = _ask_packs(view, facts, link_nodes, known_packs, known_files,
                                                       store_db, pack_info, timings)
    if pack_paths:
        from .knowledge.known_files import load as kb_load, merge as kb_merge
        for pp in pack_paths:
            try:
                doc = kb_load(pp)
            except (OSError, ValueError) as exc:
                errors.append({"where": "pack store", "error": str(exc)[:500]})
                continue
            known_files = doc if known_files is None else kb_merge(known_files, doc)
    known_c: list = []
    if known_files:
        known_c = _known_sightings(view, facts, link_nodes, known_files, cands, pack_info, known_packs,
                                   pack_hits, pack_bids)
    if debuginfod:
        from .knowledge.debuginfod import candidates as debuginfod_candidates
        # files a known-file database already names are not asked about again (its records keep the epoch
        # that debuginfod's archive names leave out)
        named = {f for c in (known_c if known_files else []) if c.version for f in c.files}
        cands.extend(debuginfod_candidates(view, facts, debuginfod, debuginfod_cache, errors, skip=named))
    _index_lookups(view, cands, errors, openwrt_packs, sdk_packs)
    # analyst-confirmed identities last: they take their files from every candidate above (see analyst.py)
    analyst_info: dict[str, Any] = {}
    if analyst_identities is not None:
        from .sbomtools import analyst
        cands, analyst_info = analyst.apply(cands, view.leaf_files(), analyst_identities)
    return cands, pack_info, known_files, analyst_info


def _scan(input_path: Path, workdir: Path, limits: Limits | None = None, keep_work: bool = True,
          isolate: bool = True, known_files: dict[str, Any] | None = None,
          debuginfod: list[str] | None = None, debuginfod_cache: Path | None = None,
          exclude: tuple[Path, ...] = (), *, deep_extract: bool = False,
          openwrt_packs: list[Path] | None = None, sdk_packs: list[Path] | None = None,
          analyst_identities: dict[str, Any] | None = None, known_packs: list | None = None,
          code_packs: list[Path] | None = None, no_code_pack: bool = False, pack_dir: Path | None = None,
          no_packs: bool = False, known_paths: list[Path] | None = None,
          dump_candidates: Path | None = None, replay_candidates: Path | None = None) -> ScanResult:
    """``known_files``: a ``firmbom-known-files/1`` mapping; ``known_packs``: ``kbpack.Pack`` objects, asked
    only for this image's keys and merged after ``known_files`` in the order given. ``pack_dir``/``no_packs``: the
    installed pack store (packs.select_for_scan), merged after both. ``dump_candidates``: write the sightings the
    labeler receives to this file (``firmbom-candidates/1``, output/candidates.py)."""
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
    if replay_candidates is not None:
        # firmbom dev compose: the labeler gets these saved sightings (firmbom-candidates/1); the detectors ran
        # for the facts they record, the knowledge and the lookups do not run
        from .output.candidates import read_candidates
        cands, pack_info, analyst_info = read_candidates(replay_candidates), {}, {}
    else:
        cands, pack_info, known_files, analyst_info = _knowledge_and_lookups(
            view, facts, cands, errors, timings, known_files=known_files, known_packs=known_packs,
            pack_dir=pack_dir, no_packs=no_packs, known_paths=known_paths, debuginfod=debuginfod,
            debuginfod_cache=debuginfod_cache, openwrt_packs=openwrt_packs, sdk_packs=sdk_packs,
            analyst_identities=analyst_identities)
    if dump_candidates is not None:
        from .output.candidates import write_candidates
        top = tree.nodes[0] if tree.nodes else None
        write_candidates(dump_candidates, cands, input_path.name, top.sha256 if top is not None else None)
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
        info["deep_extraction"] = _deep_extraction_info(tree, view, comps, images, ex)
    if plat["raw_images"]:
        info["raw_architectures"] = "; ".join(f"{p.rsplit('/', 1)[-1]}: {i['architecture']}"
                                              for p, i in plat["raw_images"][:16])
    res = ScanResult(root=root, components=comps, dependencies=extra["dependencies"], file_owner=extra["file_owner"],
                     tree=tree, info=info, coverage=cov, errors=errors, images=images,
                     kernel_configs=list(facts.kernel_configs), applicability_facts=dict(facts.applicability),
                     packed=list(facts.packed))
    _identification(res, tree, comps, extra, facts)
    # K5: the release the known-file packs describe and the source versions they ship (not written to the outputs)
    if known_files and known_files.get("distribution"):
        from .knowledge.known_files import shipped_index
        res.distro_pack = {"distribution": dict(known_files["distribution"]),
                           "shipped": {k: sorted(v) for k, v in shipped_index(known_files).items()}}
    # Wall-clock figures vary run to run; they stay out of the documents unless asked for (--timings).
    _overviews(res, view, tree, facts, comps, extra)
    res.timings = {"seconds_extract": round(t_extract, 1), "seconds_total": round(time.monotonic() - t0, 1),
                   "detector_seconds": timings, **facts.timing}
    reasons = completeness(res)
    res.info["scan_status"] = "partial" if reasons else "complete"
    if reasons:
        res.info["scan_status_reasons"] = "; ".join(reasons)
    if not keep_work:
        shutil.rmtree(workdir / "blobs", ignore_errors=True)
    return res


def _scan_signature():
    """scan's signature: _scan's parameters plus yara_rules and config (for callers that inspect what scan accepts)."""
    import inspect
    sig = inspect.signature(_scan)
    params = [p for p in sig.parameters.values() if p.kind is not p.VAR_KEYWORD]
    params.append(inspect.Parameter("yara_rules", inspect.Parameter.KEYWORD_ONLY, default=None,
                                    annotation="list[Path] | None"))
    params.append(inspect.Parameter("config", inspect.Parameter.KEYWORD_ONLY, default=None,
                                    annotation="ScanConfig | None"))
    return sig.replace(parameters=params)


scan.__signature__ = _scan_signature()


