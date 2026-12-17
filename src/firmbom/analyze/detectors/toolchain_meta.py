"""Toolchain and build-system identification beyond the signature database.

* clang and rustc: the compiler release each ELF's ``.comment`` states ("clang version 14.0.6", "rustc version
  1.75.0 (...)"). GCC's ``.comment`` lines are signatures in the database already. The compilers are sightings
  without files of their own: the composer attaches them to the components they built (firmbom:compiler), as it
  does for GCC.
* Buildroot: the release its layout states (``/etc/buildroot_version``, ``/etc/br-version``). os-release names the
  distribution; these name the build system's release. Other build systems already have markers in
  detectors/os_release.py (OpenWrt release files, Yocto /etc/buildinfo and /etc/build, os-release BUILD_ID).
* ``toolchain_overview``: the scan's toolchain section (scan.json "toolchain"): the compiler labels of .comment, the
  ARM build attributes (CPU architecture and name, profile, float ABI, Tag_compatibility vendor) and the rustc
  commits of the "/rustc/<hash>/" source paths binaries carry. Only what the files state is reported.

The C library (glibc, musl, uClibc, bionic) is identified by its signatures and release strings in the database.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from ...model import ORIGIN_OSS, Candidate, Evidence
from ._util import detection_roots, item, location, read_text

# (name, release pattern, supplier, licence, CPE) of the compilers whose release .comment states
COMPILERS = (
    ("clang", re.compile(r"clang version (\d+\.\d+(?:\.\d+)?)"), "LLVM Project",
     "Apache-2.0 WITH LLVM-exception", "llvm:clang"),
    ("rustc", re.compile(r"rustc version (\d+\.\d+\.\d+)"), "The Rust Project", "Apache-2.0 OR MIT", None),
)
COMPILER_TEXT = re.compile(r"GCC:|clang version|rustc version", re.I)
RUSTC_SOURCE = re.compile(r"/rustc/([0-9a-f]{40})/")
BUILDROOT_FILES = ("/etc/buildroot_version", "/etc/br-version")


def detect_comment_compilers(view, facts) -> list[Candidate]:
    """clang and rustc named by the release their .comment lines state, one sighting per (compiler, release)."""
    files: dict[tuple[str, str], list[str]] = {}
    evidence: dict[tuple[str, str], list[Evidence]] = {}
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            comments = (facts.elf(node) or {}).get("comment") or []
            for name, rx, _supplier, _lic, _cpe in COMPILERS:
                for text in comments:
                    m = rx.search(text)
                    if not m:
                        continue
                    key = (name, m.group(1))
                    files.setdefault(key, []).extend(n.path for n in nodes)
                    if len(evidence.setdefault(key, [])) < 10:
                        evidence[key].append(Evidence(method="elf:comment",
                                                      detail=f"{name} release in .comment", location=node.path,
                                                      quote=text.strip()[:200], confidence=0.9))
                    break
    out: list[Candidate] = []
    for (name, ver), paths in sorted(files.items()):
        _n, _rx, supplier, lic, cpe = next(c for c in COMPILERS if c[0] == name)
        out.append(Candidate(name=name, version=ver, type="application", supplier=supplier, origin=ORIGIN_OSS,
                             licenses=[lic], purl_type="generic", cpe=cpe, files=sorted(set(paths)),
                             owns_files=False, group_key=f"toolchain:{name}",
                             properties={"firmbom:category": "toolchain"}, evidence=evidence[(name, ver)]))
    return out


def detect_buildroot(view, facts) -> list[Candidate]:
    """The Buildroot release a root's layout states; the first marker file that holds text wins."""
    out: list[Candidate] = []
    for root in detection_roots(view):
        for path in BUILDROOT_FILES:
            text = read_text(root, path, 256)
            if not text or not text.strip():
                continue
            first = text.strip().splitlines()[0].strip()
            ver = first.split()[0] if first and first[0].isdigit() else None
            out.append(Candidate(
                name="buildroot", version=ver, type="operating-system", origin=ORIGIN_OSS, purl_type="generic",
                cpe="buildroot:buildroot", owns_files=False, group_key="os:buildroot",
                properties={"firmbom:build_system": "Buildroot"},
                evidence=[Evidence(method="fs:buildroot-version", detail=f"Buildroot release file {path}",
                                   location=location(root, path), quote=first[:200], confidence=0.8)]))
            break
    return out


def toolchain_overview(view, facts) -> dict[str, Any]:
    """The scan's toolchain section: compiler labels from .comment with their file counts, ARM build attributes
    (each value with its file count) and the rustc commits the binaries' source paths name."""
    labels: Counter = Counter()
    arm: dict[str, Counter] = {}
    commits: set[str] = set()
    for _sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            if node.fmt != "elf":
                continue
            ef = facts.elf(node) or {}
            comments = ef.get("comment") or []
            for text in comments:
                if COMPILER_TEXT.search(text):
                    labels[text.strip()[:160]] += 1
            attrs = ef.get("arm_attributes")
            if isinstance(attrs, dict):
                for key in ("cpu_arch", "cpu_name", "cpu_arch_profile", "abi_vfp_args", "compatibility"):
                    if attrs.get(key):
                        arm.setdefault(key, Counter())[str(attrs[key])] += 1
            if ef.get("rust_deps") or any("rustc" in c.lower() for c in comments):
                for _off, s in facts.strings(node):
                    if "/rustc/" in s:
                        commits.update(m.group(1) for m in RUSTC_SOURCE.finditer(s))
    out: dict[str, Any] = {}
    if labels:
        out["compiler_comments"] = {k: v for k, v in sorted(labels.items())}
    if arm:
        out["arm_build_attributes"] = {k: {v: n for v, n in sorted(c.items())} for k, c in sorted(arm.items())}
    if commits:
        out["rustc_commits"] = sorted(commits)[:20]
    return out


DETECTORS = [detect_comment_compilers, detect_buildroot]
