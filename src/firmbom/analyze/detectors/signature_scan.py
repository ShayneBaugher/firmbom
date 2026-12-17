"""Signature-based component detection over blob strings.

Two sources of sightings:

* the data pack in ``data/signatures/`` (see ``analyze/rules/index.py``), run on
  every unique leaf blob that can contain strings, and on the gap regions recorded
  on extracted containers (``node.meta["gaps"]``);
* a generic fallback for ELF shared libraries: a blob with a soname such as
  ``libfoo.so.1`` that no signature matched is searched for ``foo <version>``.
"""

from __future__ import annotations

import json
import re
import struct
from collections import defaultdict
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Iterable

from ...model import ORIGIN_UNKNOWN, Candidate, Evidence, Node
from ..rules.yara import MatchTimeout
from ..rules.index import RELEASE_FORMAT, YARA_DETAIL, YARA_TEXT, Hit, Signature, _reference, get_database, lone_release_bytes, shaped_release
from ._util import item

MAX_EVIDENCE = 5
MAX_QUOTE = 200
MIN_SIZE_OTHER = 4 << 10
MAX_RELEASE_READ = 64 << 20
MIN_STEM = 3
BINARY_FMTS = frozenset({"elf", "pe", "mz", "macho", "macho-fat", "coff", "data", "dex", "oat", "java-class"})
SKIP_PREFIXES = ("text", "image", "img", "media", "audio", "video", "font")
# Scripts mention other software ("tmux 1.6" in a version check, "util-linux 2.25.2" in a message); what they
# carry as code is found by the language/package detectors, and appended payloads are extracted separately.
# A translation catalog's "Project-Id-Version: cryptsetup 2.6.0" is the release it was translated from; libmagic's
# database describes formats ("gzip 0.5 compressed data"), not software it contains.
SKIP_FMTS = frozenset({"script", "gettext", "magic-db", "png", "jpeg", "jpg", "gif", "bmp", "webp", "svg", "ttf", "otf", "woff", "woff2",
                       "ogg", "mp3", "mp4", "wav", "ico"})

MEDIA_EXT = re.compile(
    r"\.(?:mp4|m4v|m4a|mov|mkv|webm|avi|wmv|asf|flv|mpg|mpeg|3gp|mp3|aac|ogg|oga|opus|flac|wav|wma|amr|"
    r"jpe?g|png|gif|bmp|tiff?|webp|ico|svg|psd|pdf|ttf|otf|ttc|woff2?|pcm|yuv)$", re.I)

Region = tuple[int, int]
_SONAME_STR = re.compile(r"lib[\w+.-]+\.so(?:\.\d+)*")
_COPYRIGHT = re.compile(r"(?i)copyright|\(c\)\s*\d{4}")
_REL_TUPLE = re.compile(r"\d+(?:\.\d+)*")


def _skipped_fmt(fmt: str) -> bool:
    f = fmt.lower()
    return f in SKIP_FMTS or f.startswith(SKIP_PREFIXES)


def _app_resources(path: str) -> bool:
    """An Android resource table or an Apple asset catalog, or a region carved out of one."""
    return path.endswith(("/resources.arsc", ".car")) or "/resources.arsc/" in path or ".car/" in path


def _wanted(node: Node) -> bool:
    """True for blobs whose whole content is worth scanning for strings."""
    if node.fmt not in ("elf", "pe", "mz", "macho", "macho-fat") and MEDIA_EXT.search(node.path):
        # Encoder tags in media ("Lavf57.73.100", "LAME3.100") say what produced the file, not what ships.
        return False
    if _app_resources(node.path):
        # An Android resource table holds the app's interface text (a help string "see the OpenVPN 2.3.1+
        # manpage" is documentation, not the OpenVPN that ships); an Apple asset catalog holds images whose
        # metadata names the tool that drew them ("cairo 1.12.16"). Neither contains the libraries it names.
        return False
    if node.path.endswith((".pyc", ".pyo")) and node.fmt not in ("elf", "pe", "mz", "macho", "macho-fat"):
        # Python bytecode holds its script's strings ("OpenSSL 1.1.1d" in a version check), like the script
        return False
    fmt = node.fmt
    if fmt is None or fmt in BINARY_FMTS:
        return True
    if _skipped_fmt(fmt):
        return False
    return node.size > MIN_SIZE_OTHER


def _gaps(node: Node) -> list[Region]:
    raw = node.meta.get("gaps") if node.meta else None
    if not isinstance(raw, (list, tuple)):
        return []
    out: list[Region] = []
    for g in raw[:4096]:
        off = length = None
        if isinstance(g, dict):
            off, length = g.get("offset"), g.get("length")
        elif isinstance(g, (list, tuple)) and len(g) == 2:
            off, length = g
        if isinstance(off, int) and isinstance(length, int) and off >= 0 and length > 0:
            out.append((off, length))
    return out


def soname_stem(soname: str) -> str | None:
    """``libfoo.so.1`` -> ``foo``; None when the stem is too short to be meaningful."""
    name = soname.strip().lower()
    if name.startswith("lib"):
        name = name[3:]
    idx = name.find(".so")
    if idx >= 0:
        name = name[:idx]
    name = name.strip("-_.")
    if len(name) < MIN_STEM or not re.fullmatch(r"[a-z0-9][a-z0-9+_.-]*", name):
        return None
    return name


def _signature_named(stem: str) -> bool:
    from ...core.names import norm as _norm
    from ..rules.index import oss_signature_names as _oss_signature_names
    return _norm(stem) in _oss_signature_names()


def _stem_regex(stem: str) -> re.Pattern:
    return re.compile(
        r"(?<![A-Za-z0-9])" + re.escape(stem) + r"(?: version)?[ /-]v?"
        r"(?P<version>\d+(?:\.\d+)+[A-Za-z]?)(?![A-Za-z0-9])",
        re.IGNORECASE,
    )


_MAGIC_NO = b"\x1c\x04\x1e\xf1"  # libmagic's MAGICNO (0xF11E041C), little-endian
# sizeof(struct magic) over the releases of file 5.x (232 bytes in 5.04, 344 in 5.29..5.32, 432 in 5.45), largest first
_MAGIC_ENTRIES = (432, 376, 344, 312, 296, 280, 264, 248, 232, 216, 200)


def magic_db_span(data: bytes) -> tuple[int, int] | None:
    """(start, end) of a compiled libmagic database embedded in ``data``: the header entry (magic number,
    format version, the two sets' entry counts, the rest of one entry zero) followed by that many fixed-size
    entries. The entry size is the largest one whose header padding is all zero and whose database fits. The magic
    number as an instruction operand in code has no plausible header."""
    i = data.find(_MAGIC_NO)
    while i >= 0:
        if i + 16 <= len(data):
            ver, n0, n1 = struct.unpack_from("<III", data, i + 4)
            if 2 <= ver <= 64 and 0 < n0 + n1 < 1_000_000:
                for size in _MAGIC_ENTRIES:
                    end = i + size * (1 + n0 + n1)
                    if end <= len(data) and not data[i + 16:i + size].strip(b"\x00"):
                        return i, end
        i = data.find(_MAGIC_NO, i + 1)
    return None


def _index_nodes(view) -> dict[str, list[Node]]:
    by_sha: dict[str, list[Node]] = defaultdict(list)
    for n in view.files():
        if n.sha256:
            by_sha[n.sha256].append(n)
    return by_sha


YARA_MAX_READ = 256 << 20  # bytes of one file (or region) the YARA rules are run over


def _yara_hits(facts, db, node: Node, regions: list[Region] | None) -> list[Hit]:
    """The YARA rules' hits in the file (or in each of its regions, offsets kept file-relative)."""
    if (node.size or 0) > YARA_MAX_READ and regions is None:
        return []
    try:
        path = facts.view.blob_path(node)
        if regions is None:
            return db.yara_hits(path.read_bytes())
        out: list[Hit] = []
        with open(path, "rb") as f:
            for off, length in regions:
                if length > YARA_MAX_READ:
                    continue
                f.seek(off)
                out += [Hit(h.sig, h.version, h.offset + off, h.text, h.own) for h in db.yara_hits(f.read(length))]
        return out
    except OSError:
        return []
    except MatchTimeout as exc:  # recorded: the file's rule coverage is incomplete, so the scan is partial
        errors = getattr(facts, "errors", None)
        if errors is not None:
            errors.append({"where": node.path, "fact": "yara", "error": str(exc)})
        return []


def _release_format_hits(facts, db, node: Node, regions: list[Region] | None, hits: list[Hit]) -> list[Hit]:
    """A program printing its release through its own format: the release it prints."""
    if any(h.text.startswith(RELEASE_FORMAT) for h in hits):
        # a program printing its release from a separate string: the release may be a 3-character string
        # ("9.4") below the usual minimum, and only NUL-terminated strings count
        # (per release form: a signature's release_form limits which lone string is its release; a shaped format,
        # iproute2's "iproute2-ss%s", takes the file's only string of its own shape)
        versions: dict = {}
        shaped: dict[str, str | None] = {}
        if regions is None and (node.size or 0) <= MAX_RELEASE_READ:
            try:
                near = min((h.offset for h in hits if h.text.startswith(RELEASE_FORMAT)), default=None)
                data = facts.view.blob_path(node).read_bytes()
                for h in hits:
                    if h.text.startswith(RELEASE_FORMAT):
                        sig = db.signatures[h.sig]
                        if sig.release_form not in versions:
                            versions[sig.release_form] = lone_release_bytes(data, near, sig.release_form)
                        shape = sig.release_shape(h.text[len(RELEASE_FORMAT):])
                        if shape is not None:
                            shaped[h.sig] = shaped_release(data, shape)
            except OSError:
                versions, shaped = {}, {}

        # a program that prints its own release through its own format is that program
        stated = []
        for h in hits:
            if h.text.startswith(RELEASE_FORMAT):
                v = shaped[h.sig] if h.sig in shaped else versions.get(db.signatures[h.sig].release_form)
                h = Hit(h.sig, v, h.offset, h.text + (f" | {v}" if v else ""), own=True)
            stated.append(h)
        hits = stated
        # a format that is only the program's name and the release ("hostname %s") is also a line other
        # programs print (frr's "hostname %s" configuration line): it is the program's own only in a file
        # named for it
        name = PurePosixPath(node.path).name.lower()
        hits = [h for h in hits if not (h.text.startswith(RELEASE_FORMAT)
                                        and _BARE_FORMAT.fullmatch(h.text[len(RELEASE_FORMAT):].split(" | ", 1)[0])
                                        and not _file_of(db.signatures[h.sig], node.path, name))]
    return hits


def _hinted_file_hits(facts, db, node: Node, regions: list[Region] | None, strings: list,
                      hits: list[Hit]) -> list[Hit]:
    """In the component's own file (by name), the releases its lone strings state."""
    found_versions = {(h.sig, h.version) for h in hits}
    base_name = PurePosixPath(node.path).name
    # a member of a static library (liblzo2.a/lzo_util.o) is a file of the library the archive is named for
    am = _ARCHIVE_MEMBER.search(node.path)
    if am and not db.has_hinted(base_name) and db.has_hinted(am.group(1)):
        base_name = am.group(1)
    if db.has_hinted(base_name):
        # the component's own file: its release may be a 3-character string (zlibVersion()'s "1.3")
        hinted_strings = list(facts.strings(node, min_len=3) if regions is None else strings)
        # (a release stated by a part of a project whose file this is, is the project's own release: OpenWrt's wpad
        # is hostapd and wpa_supplicant from one tree, and "2.11-devel" is hostapd's release as much as the part's)
        from ..rules.index import _hint_applies
        from ...core.names import hint_in_name
        hinted_here = {sid for sid, s in db.signatures.items()
                       if s.hint_patterns and _hint_applies(s, base_name.lower(), hint_in_name)}
        others = {v for s, v in found_versions if v and not hinted_here.intersection(db.signatures[s].superseded_by)}
        if node.fmt == "elf":
            # a library's header release that the program passes to it (zlib's ZLIB_VERSION to inflateInit_)
            imported = set((facts.elf(node) or {}).get("imported_sample") or ())
            for sig in db.signatures.values():
                if sig.header_release is not None and imported.intersection(sig.header_imports):
                    others |= {t for _, t in hinted_strings if sig.header_release.fullmatch(t)}
        # a lone string is the weakest statement: a signature whose banner or release format already gave this
        # file a release keeps it (iw's "iw version %s" 6.9 over a stray "3.2")
        stated: dict[str, set[str]] = {}
        for s, v in found_versions:
            if v:
                stated.setdefault(s, set()).add(v)
        # ... unless the lone string completes that release (ICU's "58.2" beside the "58" of its data name icudt58l)
        hits += [h for h in db.scan_hinted(hinted_strings, base_name, others)
                 if (h.sig, h.version) not in found_versions and (h.sig not in stated or (
                     h.version and all(h.version.startswith(v + ".") for v in stated[h.sig])))]
    return hits


def _linkage_hits(facts, db, node: Node, regions: list[Region] | None, strings: list,
                  hits: list[Hit]) -> list[Hit]:
    """A program's linkage: what it only links leaves, what it defines or exports is added."""
    if regions is None and node.fmt == "elf":
        ef = facts.elf(node) or {}
        needed = [n.lower() for n in ef.get("needed") or ()]
        # libraries loaded with dlopen() are named by soname strings ("libtss2-esys.so.0" in udevadm)
        dlopened = sorted({t.lower() for _, t in strings if len(t) < 64 and _SONAME_STR.fullmatch(t)})
        if needed or dlopened:
            base = PurePosixPath(node.path).name.lower()
            if _LANGUAGE_MODULE.search(node.path):
                base = ""  # a binding named after its library (php's krb5.so, pycurl) is none of its files
            kept = []
            for h in hits:
                sig = db.signatures[h.sig]
                if any(rx.fullmatch(base) for rx in sig.hint_files):
                    kept.append(h)  # one of the component's own files by name (pkcon links libpackagekit)
                    continue
                if h.version and _named_member(sig, node.path):
                    kept.append(h)  # one of the project's own programs linking its library (knot's keymgr)
                    continue
                if _linked_not_embedded(sig, h, needed, base):
                    if sig.own_banner and h.version:
                        kept.append(Hit(h.sig, h.version, h.offset, h.text, own=True))
                    continue
                if h.version or not _linked_not_embedded(sig, h, dlopened, base):
                    kept.append(h)
            hits = kept
        defined = ef.get("defined_symbols") or ()
        imported = ef.get("imported_sample") or ()
        if imported:
            own = [*defined, *(ef.get("exported_sample") or ())]
            hits = [h for h in hits if not _names_imports(db.signatures[h.sig], h, imported, own)]
        found = {h.sig for h in hits}
        hits.extend(h for h in db.match_exports(defined) if h.sig not in found)
        found = {h.sig for h in hits}
        hits.extend(h for h in db.match_namespaces(ef.get("cxx_namespaces") or {}) if h.sig not in found)
    return hits


def _settle_hits(facts, db, node: Node, regions: list[Region] | None, hits: list[Hit]) -> list[Hit]:
    """Forks over parents, parts under wholes, the kernel's own copies, cut releases, a runtime's newest compiler."""
    hits += _realname_releases(db, node, hits)
    # a fork that keeps its parent's API and banners (BoringSSL: OPENSSL_*, "OpenSSL 1.1.1") is that fork
    found = {h.sig for h in hits}
    base_rel: dict[str, set[str]] = {}
    for h in hits:
        for v in found.intersection(db.variants.get(h.sig, ())):
            if h.version and db.signatures[v].parent_release:
                base_rel.setdefault(v, set()).add(h.version)
    hits = [h for h in hits if not found.intersection(db.variants.get(h.sig, ()))]
    # a part's own numbering beside the whole project's release (libavformat's Lavf next to FFmpeg's)
    hits = [h for h in hits if not found.intersection(db.signatures[h.sig].superseded_by)]
    # the kernel image's own copies of compression libraries (lib/zlib_inflate ...) are the kernel's code, and a
    # boot loader's (U-Boot's lib_generic/zlib.c, lib/lzo) the boot loader's
    if any(h.sig in ("linux_kernel", "u_boot") and h.version for h in hits):
        hits = [h for h in hits if h.version or not db.signatures[h.sig].in_kernel_tree]
    # a module the kernel tree itself builds (wireguard.ko on 5.6+, where WireGuard is mainline) is the kernel's:
    # the signature of the out-of-tree build of that driver ("WireGuard 1.0.0 loaded") names no other project
    if regions is None and node.fmt == "elf" and hits and _kernel_tree_module(facts, node):
        hits = [h for h in hits if not _module_signature(db.signatures[h.sig])]
    # ... and so is that driver compiled into a kernel image whose banner states a release the tree builds it in
    # (RUTOS's 5.15 kernel says "WireGuard 1.0.0 loaded": mainline WireGuard, not wireguard-linux-compat)
    kernel_rel = next((h.version for h in hits if h.sig == "linux_kernel" and h.version), None)
    if kernel_rel:
        hits = [h for h in hits if not _built_in_tree_driver(db.signatures[h.sig], kernel_rel)]
    # ... and the release its parent's banner states there is the fork's (Redict keeps Redis's server strings)
    if base_rel:
        import dataclasses
        hits = [dataclasses.replace(h, version=next(iter(base_rel[h.sig])))
                if h.version is None and len(base_rel.get(h.sig, ())) == 1 else h for h in hits]
    # a compiler copies a short constant string into code as an 8-byte immediate plus a separate store for the
    # rest ("movabs 'LMB3.1.1'" then '0' for libmodbus's "LMB3.1.10"): a release that is the digit-cut start of
    # another release of the same signature in the file is that one, cut
    vers: dict[str, set[str]] = {}
    for h in hits:
        if h.version:
            vers.setdefault(h.sig, set()).add(h.version)
    hits = [h for h in hits if not (h.version and any(
        w != h.version and w.startswith(h.version) and w[len(h.version)].isdigit() for w in vers[h.sig]))]
    # a toolchain's own runtime library (libgphobos.so) records every compiler of the objects linked into it:
    # the newest built it ("GCC: (GNU) 14.2.1"), older ones came with prebuilt objects ("GCC: (GNU) 13.2.0")
    for sid, vs in vers.items():
        sig = db.signatures[sid]
        if len(vs) > 1 and sig.category == "toolchain" and _named_member(sig, node.path) \
                and all(_REL_TUPLE.fullmatch(v) for v in vs):
            top = max(vs, key=lambda v: tuple(int(x) for x in v.split(".")))
            hits = [h for h in hits if h.sig != sid or not h.version or h.version == top]
    hits = [h for h in hits if h.version or not _sibling_code(db, node, h.sig)]
    hits = _without_release_tables(db, node, hits)
    # a project stating a tag for its release (iproute2's snapshot date "200602") names the release the tag stands for
    hits = [Hit(h.sig, db.signatures[h.sig].version_keys[h.version], h.offset, h.text, own=h.own)
            if h.version in db.signatures[h.sig].version_keys else h for h in hits]
    # an entry that sets own_identity states the file's own identity in its release or, versionless, in its markers
    # (a program's own usage and error texts: "usage: wifitool athX cmd args"), not in a consumer's mention of it
    return [Hit(h.sig, h.version, h.offset, h.text, own=True)
            if db.signatures[h.sig].own_identity and (h.version or h.text.startswith("markers: ")) else h
            for h in hits]


_ARCHIVE_MEMBER = re.compile(r"(?:^|/)([^/]+\.a)/[^/]+\.o$")

@lru_cache(maxsize=1)
def _shared_code() -> dict[str, list[str]]:
    """data/shared_code.json: component name -> the projects whose own files carry its code too."""
    path = Path(__file__).resolve().parents[2] / "data" / "shared_code.json"
    return {k: v for k, v in json.loads(path.read_text(encoding="utf-8")).items() if not k.startswith("_")}


def _sibling_code(db, node: Node, sid: str) -> bool:
    """The file is by name another project's own, and that project shares this one's source (wpa_supplicant and
    hostapd are one tree; PHP carries its own fastcgi.c with libfcgi's constants): a sighting there without a
    release is the file's own project."""
    others = _shared_code().get(db.signatures[sid].name, ())
    base = PurePosixPath(node.path).name.lower()
    return any(o in db.signatures and _file_of(db.signatures[o], node.path, base) for o in others)


TABLE_RELEASES = 3  # releases of one project this close together are rows of a table
TABLE_GAP = 2048    # bytes from one row's release to the next


def _distinct_releases(versions: Iterable[str]) -> int:
    """How many releases are stated, a release and its own longer form ("5.1", "5.1.5") counting once."""
    vs = set(versions)
    return sum(1 for v in vs if not any(w != v and w.startswith(v + ".") for w in vs))


def _without_release_tables(db, node: Node, hits: list[Hit]) -> list[Hit]:
    """Three or more releases of one project stored next to each other are a lookup table or database about that
    project (an encoder table mapping library builds to releases, file-type descriptions), not builds of it: a
    file holds at most one or two copies of a library's code. The rows are dropped; a file that is the project's own
    by name still names it, without a release. Toolchain records (one compiler string per object linked in) and
    the program's own banners are not rows."""
    rows: dict[str, list[Hit]] = defaultdict(list)
    for h in hits:
        if h.version and h.offset and not h.own and db.signatures[h.sig].category != "toolchain":
            rows[h.sig].append(h)
    drop: dict[int, Hit] = {}
    named: dict[str, Hit] = {}
    base = PurePosixPath(node.path).name.lower()
    for sid, found in rows.items():
        found.sort(key=lambda h: h.offset)
        run = [found[0]]
        for h in [*found[1:], None]:
            if h is not None and h.offset - run[-1].offset <= TABLE_GAP:
                run.append(h)
                continue
            if _distinct_releases(r.version for r in run) >= TABLE_RELEASES:
                drop.update((id(r), r) for r in run)
                if _file_of(db.signatures[sid], node.path, base):
                    named.setdefault(sid, Hit(sid, None, run[0].offset, run[0].text))
            run = [h]
    if not drop:
        return hits
    kept = [h for h in hits if id(h) not in drop]
    return kept + [h for sid, h in sorted(named.items()) if not any(k.sig == sid for k in kept)]


def _hits_for(facts, db, node: Node, regions: list[Region] | None) -> list[Hit]:
    if regions is None:
        strings = facts.strings(node)
        if node.fmt == "elf":
            # Imported/exported symbol names (.dynstr) show linkage, not an embedded copy.
            rng = (facts.elf(node) or {}).get("dynstr_range")
            if rng:
                lo, hi = rng[0], rng[0] + rng[1]
                strings = [s for s in strings if not lo <= s[0] < hi]
    else:
        seen: set[int] = set()
        strings = []
        for off, length in regions:
            for item in facts.strings(node, off, length):
                if item[0] not in seen:
                    seen.add(item[0])
                    strings.append(item)
    hits = db.scan(strings)
    if db.yara is not None:
        # a release a rule read out of one of its matches never stands against one the signatures read from a real
        # version string of the file (an unnoticed quote of another release: "OpenVPN 2.1 requires ...")
        stated: dict[str, set[str]] = {}
        for h in hits:
            if h.version:
                stated.setdefault(h.sig, set()).add(h.version)
        hits = hits + [h for h in _yara_hits(facts, db, node, regions)
                       if not (h.version and h.sig in stated and h.version not in stated[h.sig])]
    if hits and regions is None and node.fmt == "elf" and (node.size or 0) <= MAX_RELEASE_READ:
        # a compiled libmagic database inside a program (PHP's fileinfo): its file-type descriptions ("GRUB
        # version 0.94", "gzip 0.5") describe other files, as in a standalone magic.mgc
        try:
            span = magic_db_span(facts.view.blob_path(node).read_bytes())
        except OSError:
            span = None
        if span:
            hits = [h for h in hits if not span[0] <= h.offset < span[1]]
    hits = _release_format_hits(facts, db, node, regions, hits)
    hits = _hinted_file_hits(facts, db, node, regions, strings, hits)
    hits = _linkage_hits(facts, db, node, regions, strings, hits)
    return _settle_hits(facts, db, node, regions, hits)


def _kernel_tree_module(facts, node) -> bool:
    """A loadable module the kernel tree builds (see binary_meta.built_by_kernel_tree). One only presumed the
    kernel's on an old kernel for naming no author or version (Ralink's raeth.ko on 2.6.36) keeps the project
    its banner names."""
    ef = facts.elf(node) or {}
    if not ef.get("is_kernel_module"):
        return False
    from .binary_meta import _first, _module_name, built_by_kernel_tree
    if not built_by_kernel_tree(ef, node.path):
        return False
    # ... unless only a later kernel series builds it: a backport keeps the project its banner names (a vendor's
    # wireguard.ko on 4.9, marked in-tree, says "WireGuard 1.0.20211208 loaded": wireguard-linux-compat)
    from ...core.kernel import backported
    release = (_first(ef.get("modinfo") or {}, "vermagic") or "").split(" ")[0] or None
    return not backported(_module_name(ef, node.path), release)


def _built_in_tree_driver(sig: Signature, kernel_release: str) -> bool:
    """A module-project signature (wireguard_linux) whose module the kernel tree builds in this release's series
    or an earlier one in the table: inside that kernel image it is the kernel's code. A release the table cannot
    place (between a series without the driver and one with it) keeps the hit."""
    if not _module_signature(sig):
        return False
    from ...core.kernel import built_by_tree
    return any(built_by_tree(h[:-3], kernel_release) for h in sig.file_hints if h.endswith(".ko"))


def _module_signature(sig: Signature) -> bool:
    """A signature that names a kernel module's project (its own files are modules: wireguard.ko, tfat.ko)."""
    return any(h.endswith(".ko") for h in sig.file_hints) or any(r"\.ko" in rx.pattern for rx in sig.members)


def _realname_releases(db, node: Node, hits: list[Hit]) -> list[Hit]:
    """A signature known only without a release, in a shared library that is one of its own files by name and
    whose real name carries the project's release (data/so_release.json: libmbedcrypto.so.3.6.6 is Mbed TLS
    3.6.6, unlike the ABI numbers most projects put there): that release."""
    from ...core.versions import (SO_RELEASE as _SO_RELEASE, major_in_name_release as _major_in_name_release,
                                  release_named as _release_named, soname_is_release as _soname_is_release)
    base = PurePosixPath(node.path).name
    m = _SO_RELEASE.search(base)
    if node.fmt != "elf":
        return []
    if m is None:
        # a project numbering its library by its own release (Wireless Tools' libiw.so.29 is release 29)
        release = _soname_is_release(base)
        if release is None:
            return []
    else:
        release = _major_in_name_release(base)
        if release is None and not _release_named(base.split(".so", 1)[0], m.group(1)):
            return []
        release = release or m.group(1)
    versioned = {h.sig for h in hits if h.version}
    # another project's own string states that very release (vectorscan's "5.4.11 2025-02-08" in libhs.so.5.4.11,
    # whose exports are hyperscan's): the real name is that project's
    if any(h.version == release for h in hits):
        return []
    out = []
    low = base.lower()
    for sid in sorted({h.sig for h in hits if not h.version} - versioned):
        n = _hint_length(db.signatures[sid], low)
        if not n:
            continue
        # a longer file hint of another project names this file more exactly (libminizip-ng.so.4.2.2 holds
        # minizip's API, and "minizip" is in its name, but it is minizip-ng's): that project's release
        best = max(db.signatures.values(), key=lambda s: (_hint_length(s, low), s.id == sid))
        out.append(Hit(best.id if _hint_length(best, low) > n else sid, release, 0,
                       f"release in the shared library real name: {base}"))
    return out


def _hint_length(sig: Signature, base: str) -> int:
    from ...core.names import hint_in_name
    return max((len(h) for h in sig.file_hints if hint_in_name(h, base)), default=0)


# an extension module of a language runtime: Python's site-packages and C-API suffixes, PHP's extension directory,
# Lua's C modules, Perl's auto/ tree, Ruby's extension directories
_LANGUAGE_MODULE = re.compile(r"(?:/(?:site|dist)-packages/|/lib(?:64)?/php\d*/(?:\d{8}/|modules/|extensions/)?[^/]+\.so$"
                              r"|/lib(?:64)?/lua/|/auto/[^/]+/[^/]+\.so$|/lib(?:64)?/ruby/|\.cpython-\d+[^/]*\.so$"
                              r"|\.abi3\.so$)")


def _named_member(sig: Signature, path: str) -> bool:
    """The file's name (or its last directories, for a member pattern naming them) is one of the signature's
    member programs or libraries."""
    if _LANGUAGE_MODULE.search(path):
        return False
    parts = path.split("/")
    return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in sig.members)


def _linked_not_embedded(sig: Signature, h: Hit, needed: list[str], base: str) -> bool:
    """A program that loads the component's shared library (DT_NEEDED names it) mentions the component in its
    own messages and calls ("SSL_CTX_new failed", "OpenSSL") and carries the version macro of the headers it
    was compiled against ("OpenSSL 3.0.13" in libssh, "libidn2/2.3.7" in libpsl): such a hit is the linkage,
    not a copy inside the program (a static copy next to a dynamic one would clash on every symbol). A file
    that is itself one of the component's libraries (libssl needs libcrypto) keeps the hit. For libraries
    loaded with dlopen() the caller passes only unversioned hits: a soname string is weaker than DT_NEEDED.
    A copyright banner ("deflate 1.3.0.1 Copyright 1995-2024 Jean-loup Gailly") is compiled from the
    component's own sources, never from its headers: that hit is always a copy."""
    if not sig.file_hints or h.text.startswith("exports") or _COPYRIGHT.search(h.text) \
            or any(rx.search(h.text) for rx in sig.copy_patterns):
        return False
    from ...core.names import hint_in_name
    own = [hint for hint in sig.file_hints if hint_in_name(hint, base)]
    if own:
        # a shared library named after the component that links the component's own library under another
        # name is its consumer: libdbi's libdbdsqlite3.so driver needs libsqlite3.so.0
        stem = base.split(".so", 1)[0]
        if ".so" in base and any(stem.lower() in (h.strip().lower(), "lib" + h.strip().lower()) for h in own):
            return False  # the component's own main library (libairplay.so needs the project's libairplaysupport.so)
        if ".so" not in base:
            # a program whose name grows another word out of the component's (sqlitebrowser) and links the
            # component's library is its consumer; sqlite3, tclsh8.6 or gpgme-tool stay the project's own
            return any(re.search(re.escape(hint.strip().lower()) + r"[a-z]{4,}", base) for hint in own) and \
                any(hint_in_name(hint, lib) for hint in sig.file_hints for lib in needed)
        return any(hint_in_name(hint, lib) and lib.split(".so", 1)[0] != stem
                                     for hint in own for lib in needed)
    return any(hint_in_name(hint, lib) for hint in sig.file_hints for lib in needed)


def _names_imports(sig: Signature, h: Hit, imported: Iterable[str], own: Iterable[str]) -> bool:
    """A sighting by identifiers alone in a program that imports the component's functions and defines none: its
    messages name what it calls ("mbedtls_ssl_handshake returned %d"), whether or not the file records the library
    as needed (a plugin taking it from its host program)."""
    if h.version or not h.text.startswith("markers: ") or not sig.markers:
        return False
    prefixes = tuple(sig.markers)
    return any(s.startswith(prefixes) for s in imported) and not any(s.startswith(prefixes) for s in own)


_BARE_FORMAT = re.compile(r"[\w.+-]+ %s")


def _file_of(sig: Signature, path: str, base: str) -> bool:
    """The file is one of the signature's own by name: a hint file, a file hint in its name, or a member."""
    return (any(rx.fullmatch(base) for rx in sig.hint_files) or _basename_hinted(sig, [base])
            or _named_member(sig, path))


def _basename_hinted(sig: Signature, basenames: Iterable[str]) -> bool:
    from ...core.names import hint_in_name
    return any(hint_in_name(hint, base) for hint in sig.file_hints for base in basenames)


def _signature_candidates(db, sha: str, nodes: list[Node], hits: list[Hit]) -> list[Candidate]:
    paths = sorted({n.path for n in nodes})
    basenames = [PurePosixPath(p).name.lower() for p in paths]
    rep = nodes[0].path
    by_sig: dict[str, dict[str | None, list[Hit]]] = defaultdict(lambda: defaultdict(list))
    for h in hits:
        by_sig[h.sig][h.version].append(h)

    out: list[Candidate] = []
    for sid in sorted(by_sig):
        sig = db.signatures[sid]
        versions = by_sig[sid]
        ambiguous = len({v for v in versions if v}) > 1
        hinted = _basename_hinted(sig, basenames)
        for version in sorted(versions, key=lambda v: (v is None, v or "")):
            kind = versions[version][0].text.split(":", 1)[0]
            if kind == "file name":
                conf, detail = (0.6 if version else 0.5), "the vendor's naming scheme for the file (opaque content)"
            elif kind == "yara":
                conf, detail = (0.8, "version string (YARA rule)") if version else (0.5, YARA_DETAIL)
            elif version and kind == "exports":
                conf, detail = 0.8, "version in the names of the component's exported symbols"
            elif version:
                conf, detail = 0.8, "version string"
            elif kind == "exports":
                conf, detail = 0.7, "defines the component's exported API symbols"
            elif kind == "markers":
                conf, detail = 0.5, "distinctive identifiers of the component"
            else:
                conf, detail = 0.5, "name string without version"
            conf = min(conf + (0.1 if hinted else 0.0), 1.0)
            if hinted:
                detail += "; file name matches a signature hint"
            own = any(h.own for h in versions[version])
            if own and versions[version][0].text.startswith(RELEASE_FORMAT):
                conf, detail = (0.8 if version else 0.6), "the program's own version format"
            elif own and sig.own_identity:
                conf, detail = 0.8, "the file's own identity string (it names the project's package)"
            elif own:
                conf, detail = 0.8, "the project's package banner in a program linked to the project's library"
            evidence = [
                Evidence(
                    method=f"signature:{sid}",
                    detail=detail,
                    location=f"{rep}#0x{h.offset:x}",
                    quote=h.text.removeprefix(YARA_TEXT)[:MAX_QUOTE],
                    confidence=conf,
                )
                for h in versions[version][:MAX_EVIDENCE]
            ]
            props = {"firmbom:signature": sid}
            if sig.file_hints:
                props["firmbom:file_hints"] = ",".join(sig.file_hints)
            if sig.category:
                props["firmbom:category"] = sig.category
            if ambiguous:
                props["firmbom:version_ambiguous"] = "true"
            if own:
                props["firmbom:identity_basis"] = "own-banner"
            elif sig.copy_patterns and all(any(rx.search(h.text) for rx in sig.copy_patterns)
                                           for h in versions[version]):
                # strings only the project's own sources compile in: a copy of that source code (not its API)
                props["firmbom:identity_basis"] = "source-copy"
            elif not version and sig.instantiation_patterns and all(
                    any(rx.search(h.text) for rx in sig.instantiation_patterns) for h in versions[version]):
                # the project's headers compiled into this program: which release's headers is unknown
                props["firmbom:identity_basis"] = "header-instantiation"
            out.append(Candidate(
                name=sig.name,
                version=version,
                type=sig.type,
                supplier=sig.supplier,
                origin=sig.origin,
                licenses=[sig.license] if sig.license else [],
                purl_type=sig.purl_type,
                cpe=sig.cpe,
                files=list(paths),
                evidence=evidence,
                properties=props,
                group_key=f"sig:{sid}",
                description=sig.title,
                owns_files=False,
            ))
    return out


def _soname_candidates(view, facts, leaves: dict[str, list[Node]], matched: set[str],
                       by_sha: dict[str, list[Node]]) -> list[Candidate]:
    out: list[Candidate] = []
    for sha, nodes in leaves.items():
        with item(facts, nodes[0].path if nodes else sha):
            if not sha or sha in matched or not nodes:
                continue
            node = nodes[0]
            if node.fmt != "elf":
                continue
            info = facts.elf(node)
            soname = info.get("soname") if isinstance(info, dict) else None
            if not isinstance(soname, str):
                continue
            stem = soname_stem(soname)
            if stem is None or (_signature_named(stem) and not soname.startswith("lib")):
                # a plugin module named after a project the signatures know (PHP's openssl.so extension): its
                # banner here is the linked library's, which the signature scan has already judged. The project's
                # own library (libcups.so.2 with "CUPS/2.4.10", libisl.so.23 with "isl-0.27") states its release.
                continue
            rx = _stem_regex(stem)
            found: dict[str, list[tuple[int, str]]] = defaultdict(list)
            stated: set[str] = set()  # every number after the name, series included
            for off, text in facts.strings(node):
                for m in rx.finditer(text):
                    before = text[m.start() - 1:m.start()]
                    after = text[m.end():m.end() + 1]
                    if before in ("/", ".", "@", "\\") or after == "/":
                        continue  # a path segment or namespace ("interfaces/foo/1.2/IFoo.hal"), not a release
                    if _reference(text, m.start(), m.end()):
                        continue  # compatibility prose ("relative to the startup directory since apk 2.12.0_rc2")
                    v = m.group("version")
                    stated.add(v)
                    if re.fullmatch(r"\d+\.0", v) or ("." not in v[v.index(".") + 1:] and "-" in m.group(0)):
                        continue  # an API, protocol or spec series ("ODBC 3.0", "UPnP/1.0", "EXIF-2.1")
                    found[m.group("version")].append((off, m.group(0)[:MAX_QUOTE]))
            if len(found) > 1 or (found and len(stated) > 1 and all(len(v.split(".")) == 2 for v in stated)):
                # a library states its own release once: two different numbers after its name ("Vulkan 1.0",
                # "Vulkan 1.1") are the interface/API versions it speaks, even when one is a ".0" series
                continue
            paths = sorted({n.path for n in by_sha.get(sha, nodes)})
            ambiguous = len(found) > 1
            for version in sorted(found):
                occurrences = found[version]
                evidence = [
                    Evidence(
                        method="elf:soname-version",
                        detail=f"'{stem}' followed by a version, soname {soname}",
                        location=f"{node.path}#0x{off:x}",
                        quote=quote,
                        confidence=0.4,
                    )
                    for off, quote in occurrences[:MAX_EVIDENCE]
                ]
                props = {"firmbom:soname": soname}
                if ambiguous:
                    props["firmbom:version_ambiguous"] = "true"
                out.append(Candidate(
                    name=stem,
                    version=version,
                    type="library",
                    origin=ORIGIN_UNKNOWN,
                    purl_type="generic",
                    files=list(paths),
                    evidence=evidence,
                    properties=props,
                    group_key=f"soname:{stem}",
                    owns_files=False,
                ))
    return out


def detect_signatures(view, facts) -> list[Candidate]:
    db = get_database()
    by_sha = _index_nodes(view)
    leaves = view.unique_leaf_files()

    targets: dict[str, tuple[Node, list[Region] | None]] = {}
    for sha, nodes in leaves.items():
        if sha and nodes and _wanted(nodes[0]):
            targets[sha] = (nodes[0], None)
    gap_regions: dict[str, list[Region]] = defaultdict(list)
    gap_node: dict[str, Node] = {}
    for sha, nodes in by_sha.items():
        with item(facts, nodes[0].path):
            if sha in targets:
                continue
            for n in nodes:
                if MEDIA_EXT.search(n.path):  # media containers (mp4 boxes): encoder tags, not software
                    continue
                if _app_resources(n.path):
                    continue
                regions = _gaps(n)
                if regions:
                    gap_node.setdefault(sha, n)
                    gap_regions[sha].extend(regions)
    for sha, regions in gap_regions.items():
        targets.setdefault(sha, (gap_node[sha], regions))

    # blobs known only by their vendor's file naming (encrypted controller firmware, chip patches)
    named: dict[str, list[Hit]] = {}
    for sha, nodes in leaves.items():
        if not sha or not nodes:
            continue
        hs: list[Hit] = []
        for base in sorted({n.path.rsplit("/", 1)[-1] for n in by_sha.get(sha) or nodes}):
            hs += [h for h in db.match_name(base) if all((x.sig, x.version) != (h.sig, h.version) for x in hs)]
        if hs:
            named[sha] = hs

    out: list[Candidate] = []
    matched: set[str] = set()
    for sha, (node, regions) in targets.items():
        with item(facts, node.path):
            hits = _hits_for(facts, db, node, regions) + (named.pop(sha, []) if regions is None else [])
            if not hits:
                continue
            if regions is None:
                # the same bytes under other names: the development link libfoo.so may be the one scanned while
                # libfoo.so.1.3.6 carries the release
                for other in by_sha.get(sha) or ():
                    if other is not node and other.path.rsplit("/", 1)[-1] != node.path.rsplit("/", 1)[-1]:
                        hits += _realname_releases(db, other, hits)
            matched.add(sha)
            out.extend(_signature_candidates(db, sha, by_sha.get(sha) or [node], hits))
    for sha, hs in sorted(named.items()):
        matched.add(sha)
        out.extend(_signature_candidates(db, sha, by_sha.get(sha) or leaves[sha], hs))

    out.extend(_soname_candidates(view, facts, leaves, matched, by_sha))
    return out


def detect_version_files(view, facts) -> list[Candidate]:
    """Release files a project installs beside its programs (Bitdefender's va/bin/version.txt "1.0.0.15"): a
    sighting of the project at that release, which its unversioned sightings then take (one release only).
    Only in an image that holds a file the project ships (its member list), so a stray file of that name is
    nobody's release."""
    db = get_database()
    sigs = [s for _, s in sorted(db.signatures.items()) if s.version_files]
    if not sigs:
        return []
    nodes = [n for ns in view.unique_leaf_files().values() for n in ns]
    out: list[Candidate] = []
    for sig in sigs:
        if sig.members and not any(_member_path(sig, n.path) for n in nodes):
            continue
        for path_rx, content_rx in sig.version_files:
            depth = path_rx.pattern.count("/") + 1
            for n in nodes:
                if not path_rx.fullmatch("/".join(n.path.split("/")[-depth:])) or (n.size or 0) > 4096:
                    continue
                text = None
                with item(facts, n.path):
                    text = view.read(n, 4096).decode("utf-8", "replace")
                m = content_rx.search(text) if text is not None else None
                if not m or not m.group("version"):
                    continue
                out.append(Candidate(
                    name=sig.name, version=m.group("version"), type=sig.type, supplier=sig.supplier,
                    origin=sig.origin, licenses=[sig.license] if sig.license else [], purl_type=sig.purl_type,
                    cpe=sig.cpe, files=[n.path],
                    evidence=[Evidence(method=f"signature:{sig.id}", detail="release file the project installs",
                                       location=n.path, quote=m.group(0)[:MAX_QUOTE], confidence=0.8)],
                    properties={"firmbom:signature": sig.id, "firmbom:version_basis": "release file"},
                    group_key=f"sig:{sig.id}", description=sig.title, owns_files=False))
    return out


def _member_path(sig: Signature, path: str) -> bool:
    parts = path.split("/")
    return any(rx.fullmatch("/".join(parts[-(rx.pattern.count("/") + 1):])) for rx in sig.members)


DETECTORS = [detect_signatures, detect_version_files]
