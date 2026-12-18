"""Rust crates compiled into binaries, from the source paths rustc embeds.

Panic locations, ``file!()`` and debug info keep the path of each crate's source in the Cargo cache::

    /home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.32.0/src/runtime/park.rs
    C:\\Users\\u\\.cargo\\registry\\src\\github.com-1ecc6299db9ec823\\serde-1.0.130\\src\\de\\mod.rs
    /root/.cargo/git/checkouts/embassy-9312dcb0ed774b29/3f2a1c9/embassy-executor/src/raw/mod.rs
    /rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/library/core/src/panicking.rs

The registry directory gives the crate name and exact version (crates.io registries are open source);
git checkouts give the repository and revision; ``/rustc/<commit>/library`` is the statically linked
standard library of that toolchain commit. Binaries that carry a cargo-auditable dependency list are
left to that (complete) list. Works for ELF, PE, Mach-O and bare-metal images alike.
"""

from __future__ import annotations

import mmap
import re

from ...model import ORIGIN_OSS, ORIGIN_UNKNOWN, Candidate, Evidence
from ._util import item

MAX_FILE = 512 << 20
MIN_FILE = 1024
EXEC_FORMATS = ("elf", "pe", "mz", "macho", "macho-fat", "coff")
_SEP = rb"[/\\]"
_REGISTRY = re.compile(
    rb"registry" + _SEP + rb"src" + _SEP + rb"([A-Za-z0-9_.-]{1,80})" + _SEP
    + rb"([A-Za-z0-9_][A-Za-z0-9_-]{0,63}?)-(\d{1,4}\.\d{1,5}\.\d{1,6}(?:-[0-9A-Za-z.-]{1,40})?(?:\+[0-9A-Za-z.-]{1,40})?)"
    + _SEP)
# Debian and Fedora build against crates.io crates vendored by the distribution, one directory per crate
_DISTRO_REGISTRY = re.compile(
    rb"/usr/share/cargo/registry/"
    + rb"([A-Za-z0-9_][A-Za-z0-9_-]{0,63}?)-(\d{1,4}\.\d{1,5}\.\d{1,6}(?:-[0-9A-Za-z.-]{1,40})?(?:\+[0-9A-Za-z.-]{1,40})?)"
    + _SEP)
DISTRO_REGISTRY = "crates.io-distribution"
_GIT = re.compile(rb"\.cargo" + _SEP + rb"git" + _SEP + rb"checkouts" + _SEP
                  + rb"([A-Za-z0-9_.-]{1,80}?)-[0-9a-f]{16}" + _SEP + rb"([0-9a-f]{7,40})" + _SEP)
_RUSTC = re.compile(rb"/rustc/([0-9a-f]{40})/library/")
CRATES_IO = ("index.crates.io-", "github.com-1ecc6299db9ec823", "crates.io-")


def crate_paths(buf) -> dict:
    """{'crates': {(registry, name, version)}, 'git': {(repo, rev)}, 'rustc': {commit}} found in ``buf``."""
    out: dict = {"crates": set(), "git": set(), "rustc": set()}
    if buf.find(b"registry") >= 0:
        for m in _REGISTRY.finditer(buf):
            out["crates"].add((m.group(1).decode(), m.group(2).decode(), m.group(3).decode()))
        if buf.find(b"/usr/share/cargo/registry/") >= 0:
            for m in _DISTRO_REGISTRY.finditer(buf):
                out["crates"].add((DISTRO_REGISTRY, m.group(1).decode(), m.group(2).decode()))
    if buf.find(b"checkouts") >= 0:
        for m in _GIT.finditer(buf):
            out["git"].add((m.group(1).decode(), m.group(2).decode()))
    if buf.find(b"/rustc/") >= 0:
        out["rustc"].update(m.group(1).decode() for m in _RUSTC.finditer(buf))
    return out


def _candidate_files(view, facts):
    for sha, nodes in sorted(view.unique_leaf_files().items()):
        with item(facts, nodes[0].path):
            node = nodes[0]
            size = node.size or 0
            if not MIN_FILE <= size <= MAX_FILE:
                continue
            if node.fmt in EXEC_FORMATS or (node.fmt in (None, "data") and node.root is None):
                if node.fmt == "elf" and ((facts.elf(node) or {}).get("rust_deps")):
                    continue  # cargo-auditable list is authoritative
                yield node, sorted(n.path for n in nodes)


def detect_rust_crates(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    for node, files in _candidate_files(view, facts):
        try:
            with open(view.blob_path(node), "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                if mm.find(b".cargo") < 0 and mm.find(b"/rustc/") < 0 and mm.find(b"registry") < 0:
                    continue
                found = crate_paths(mm)
        except (OSError, ValueError):
            continue
        for registry, name, version in sorted(found["crates"]):
            oss = registry.startswith(CRATES_IO)
            props = {"firmbom:embedded": "true"}
            if not oss:
                props["firmbom:cargo_registry"] = registry
            out.append(Candidate(
                name=name, version=version, type="library", origin=ORIGIN_OSS if oss else ORIGIN_UNKNOWN,
                purl_type="cargo", files=files, group_key=f"cargo:{name}", owns_files=False, properties=props,
                evidence=[Evidence("rust:crate-path", "Cargo registry source path compiled into the binary",
                                   node.path, f"/usr/share/cargo/registry/{name}-{version}/"
                                   if registry == DISTRO_REGISTRY else f"registry/src/{registry}/{name}-{version}/",
                                   0.9)]))
        for repo, rev in sorted(found["git"]):
            out.append(Candidate(
                name=repo, version=rev, type="library", origin=ORIGIN_UNKNOWN, purl_type="generic", files=files,
                group_key=f"cargo-git:{repo}", owns_files=False,
                properties={"firmbom:embedded": "true", "firmbom:cargo_git_revision": rev},
                evidence=[Evidence("rust:git-checkout-path", "Cargo git dependency source path", node.path,
                                   f".cargo/git/checkouts/{repo}-…/{rev}/", 0.8)]))
        for commit in sorted(found["rustc"]):
            out.append(Candidate(
                name="rust-std", version=None, type="library", supplier="The Rust Project", origin=ORIGIN_OSS,
                licenses=["MIT OR Apache-2.0"], purl_type="generic", files=files, group_key="rust:std",
                owns_files=False, properties={"firmbom:embedded": "true", "firmbom:rustc_commit": commit},
                evidence=[Evidence("rust:rustc-path", "Rust standard library source path of the toolchain",
                                   node.path, f"/rustc/{commit}/library/", 0.9)]))
    return out


DETECTORS = [detect_rust_crates]
