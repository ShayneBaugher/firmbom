"""Linux kernel build configuration.

Sources, in any image:

* the in-kernel copy (``CONFIG_IKCONFIG``): ``IKCFG_ST`` followed by a gzip stream of the ``.config``,
  inside a decompressed kernel image or ``configs.ko``;
* plain text configs (``/boot/config-*``, ``/proc/config.gz`` unpacked, a ``.config`` left in the image).

The finding is attached to the kernel component (a versionless ``linux_kernel`` sighting merges into the
versioned one): config kernel version, option counts, a hash of the config text, and the state of a fixed
list of security-relevant options, so vulnerability triage can tell which kernel features are built.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import mmap
import re
import zlib

from ...model import ORIGIN_OSS, Candidate, Evidence

IKCFG = b"IKCFG_ST\x1f\x8b"
MAX_CONFIG = 4 << 20
MIN_KERNEL = 16 << 10  # configs.ko is small
MAX_KERNEL = 512 << 20
MAX_TEXT = 2 << 20
HEADER = re.compile(r"^# Linux/(?P<arch>\S+) (?P<version>\d+\.\d+(?:\.\d+)?\S*) Kernel Configuration", re.M)
OPTION = re.compile(r"^(CONFIG_[A-Za-z0-9_]+)=(.*)$", re.M)
UNSET = re.compile(r"^# (CONFIG_[A-Za-z0-9_]+) is not set$", re.M)
TEXT_NAMES = re.compile(r"(?:^|/)(?:\.config|config-[^/]*|kernel[-_]?config[^/]*|defconfig[^/]*)$", re.I)

# Options whose state matters for exposure and hardening (reported as name=value, "n" when unset).
SECURITY_OPTIONS = (
    "CONFIG_MODULES", "CONFIG_MODULE_SIG", "CONFIG_MODULE_SIG_FORCE", "CONFIG_STRICT_KERNEL_RWX",
    "CONFIG_STRICT_MODULE_RWX", "CONFIG_RANDOMIZE_BASE", "CONFIG_STACKPROTECTOR",
    "CONFIG_STACKPROTECTOR_STRONG", "CONFIG_CC_STACKPROTECTOR_STRONG", "CONFIG_FORTIFY_SOURCE",
    "CONFIG_HARDENED_USERCOPY", "CONFIG_SLAB_FREELIST_HARDENED", "CONFIG_SLAB_FREELIST_RANDOM",
    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON", "CONFIG_DEVMEM", "CONFIG_STRICT_DEVMEM", "CONFIG_DEVKMEM",
    "CONFIG_KEXEC", "CONFIG_HIBERNATION", "CONFIG_KALLSYMS", "CONFIG_DEBUG_FS", "CONFIG_PROC_KCORE",
    "CONFIG_BPF_SYSCALL", "CONFIG_BPF_JIT", "CONFIG_USER_NS", "CONFIG_SECURITY", "CONFIG_SECURITY_SELINUX",
    "CONFIG_SECURITY_SMACK", "CONFIG_SECURITY_APPARMOR", "CONFIG_SECCOMP", "CONFIG_SECCOMP_FILTER",
    "CONFIG_IKCONFIG_PROC", "CONFIG_BLK_DEV_INITRD", "CONFIG_USB", "CONFIG_BT", "CONFIG_WLAN", "CONFIG_CAN",
    "CONFIG_NETFILTER", "CONFIG_IPV6", "CONFIG_NFS_FS", "CONFIG_CIFS", "CONFIG_SMB_SERVER",
)


def parse_config(text: str) -> dict:
    opts = {m.group(1): m.group(2).strip().strip('"') for m in OPTION.finditer(text)}
    unset = {m.group(1) for m in UNSET.finditer(text)}
    head = HEADER.search(text[:4096])
    return {
        "version": head.group("version") if head else None,
        "arch": head.group("arch") if head else None,
        "options": opts,
        "unset": unset,
    }


def _gunzip(data: bytes) -> bytes | None:
    try:
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(data, MAX_CONFIG)
        return out if out else None
    except zlib.error:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                return g.read(MAX_CONFIG) or None
        except (OSError, EOFError):
            return None


def find_ikconfig(path) -> list[tuple[int, bytes]]:
    """(offset, config text) for every IKCFG_ST block in the file."""
    out: list[tuple[int, bytes]] = []
    try:
        with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            pos = mm.find(IKCFG)
            while pos >= 0 and len(out) < 4:
                start = pos + 8
                end = mm.find(b"IKCFG_ED", start, start + MAX_CONFIG)
                blob = mm[start:end if end > 0 else min(len(mm), start + MAX_CONFIG)]
                text = _gunzip(blob)
                if text and b"CONFIG_" in text:
                    out.append((pos, text))
                pos = mm.find(IKCFG, start)
    except (OSError, ValueError):
        pass
    return out


def config_record(text: bytes, location: str) -> dict | None:
    """What vulnerability matching needs of a configuration: the options it builds (y/m) and the ones it says
    are not set (kernel configuration VEX: firmbom.vulns.kbuild)."""
    cfg = parse_config(text.decode("utf-8", "replace"))
    if len(cfg["options"]) < 20:
        return None
    return {"location": location, "sha256": hashlib.sha256(text).hexdigest(), "version": cfg["version"],
            "arch": cfg["arch"],
            # a generated configuration lists every option it builds (an absent one is off); a defconfig only
            # the ones that differ from the defaults
            "complete": cfg["version"] is not None,
            "enabled": sorted(k[7:] for k, v in cfg["options"].items() if v not in ("n", "")),
            "disabled": sorted(k[7:] for k in cfg["unset"])}


def _candidate(text: bytes, location: str, files: list[str], how: str) -> Candidate | None:
    s = text.decode("utf-8", "replace")
    cfg = parse_config(s)
    opts = cfg["options"]
    if len(opts) < 20:
        return None
    enabled_y = sum(1 for v in opts.values() if v == "y")
    enabled_m = sum(1 for v in opts.values() if v == "m")
    sec = [f"{k}={opts.get(k, 'n')}" for k in SECURITY_OPTIONS if k in opts or k in cfg["unset"]]
    props = {
        "firmbom:kernel_config": location,
        "firmbom:kernel_config_sha256": hashlib.sha256(text).hexdigest(),
        "firmbom:kernel_config_options": f"{enabled_y} built-in, {enabled_m} modules, {len(opts)} set",
    }
    if cfg["version"]:
        props["firmbom:kernel_config_version"] = cfg["version"]
    if cfg["arch"]:
        props["firmbom:kernel_config_arch"] = cfg["arch"]
    if sec:
        props["firmbom:kernel_security_options"] = ", ".join(sec)
    quote = (HEADER.search(s[:4096]).group(0) if HEADER.search(s[:4096]) else f"{len(opts)} CONFIG_ options")
    return Candidate(
        name="linux_kernel", version=None, type="operating-system", supplier="Linux kernel community",
        origin=ORIGIN_OSS, licenses=["GPL-2.0-only"], purl_type="generic", cpe="linux:linux_kernel",
        files=files, group_key="sig:linux_kernel", owns_files=False, properties=props,
        evidence=[Evidence("kernel:config", how, location, quote[:200], 0.8)],
    )


def detect_kernel_config(view, facts) -> list[Candidate]:
    out: list[Candidate] = []
    seen: set[str] = set()
    by_sha: dict[str, list] = {}
    for n in view.files():  # containers too: carving may already have unpacked the IKCONFIG gzip
        if n.sha256:
            by_sha.setdefault(n.sha256, []).append(n)
    for sha in sorted(by_sha):
        nodes = by_sha[sha]
        node = nodes[0]
        size = node.size or 0
        paths = sorted(n.path for n in nodes)
        if 0 < size <= MAX_TEXT and node.fmt not in ("elf", "pe", "mz"):
            try:
                with open(view.blob_path(node), "rb") as f:
                    head = f.read(4096)
            except OSError:
                continue
            # a config file by name, or config text by content (e.g. the unpacked IKCONFIG stream)
            if (TEXT_NAMES.search(node.path) and b"CONFIG_" in head) or (
                    b"# Linux/" in head and b"Kernel Configuration" in head):
                try:
                    data = view.blob_path(node).read_bytes()
                except OSError:
                    continue
                key = hashlib.sha256(data).hexdigest()
                if key not in seen:
                    c = _candidate(data, node.path, paths, "kernel configuration file")
                    if c is not None:
                        seen.add(key)
                        out.append(c)
                        _keep(facts, data, node.path)
                continue
        if node.fmt not in (None, "data", "elf") or not MIN_KERNEL <= size <= MAX_KERNEL:
            continue
        for off, text in find_ikconfig(view.blob_path(node)):
            key = hashlib.sha256(text).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            c = _candidate(text, f"{node.path}#0x{off:x}", paths, "configuration embedded in the kernel (IKCONFIG)")
            if c is not None:
                out.append(c)
                _keep(facts, text, f"{node.path}#0x{off:x}")
    return out


def _keep(facts, text: bytes, location: str) -> None:
    rec = config_record(text, location)
    store = getattr(facts, "kernel_configs", None)
    if rec is not None and store is not None:
        store.append(rec)


DETECTORS = [detect_kernel_config]
