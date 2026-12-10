"""Corpus A: distribution container images with the package database removed.

Build: ``python -m bench build A`` (or ``A.build(only=[...])``).

Per item: pull one image for one platform, install a realistic package set inside the container, query the
package manager inside the container (the truth), export the filesystem and write ``rootfs-nodb.tar`` with the
package database and package caches removed. ``truth.json`` lists every installed package with its files and
which of those files are ELF. Items are idempotent: an item whose files exist is skipped.
"""

from __future__ import annotations

import json
import re
import subprocess
import tarfile
from pathlib import Path
from typing import Any

from bench import common

CORPUS = "A"

PLATFORMS = {
    "amd64": "linux/amd64", "arm64": "linux/arm64", "armv7": "linux/arm/v7", "386": "linux/386",
    "ppc64le": "linux/ppc64le", "s390x": "linux/s390x", "riscv64": "linux/riscv64",
}

# family id, image reference, install kind, architectures
FAMILIES: list[tuple[str, str, str, list[str]]] = [
    ("debian12", "debian:12", "apt", ["amd64", "arm64", "armv7", "386", "ppc64le", "s390x"]),
    ("debian13", "debian:13", "apt", ["amd64", "arm64", "armv7", "386", "ppc64le", "s390x"]),
    ("ubuntu2204", "ubuntu:22.04", "apt", ["amd64", "arm64", "armv7", "ppc64le", "riscv64"]),
    ("ubuntu2404", "ubuntu:24.04", "apt", ["amd64", "arm64", "armv7", "ppc64le", "riscv64"]),
    ("alpine318", "alpine:3.18", "apk", ["amd64", "arm64", "armv7", "riscv64"]),
    ("alpine320", "alpine:3.20", "apk", ["amd64", "arm64", "armv7", "riscv64"]),
    ("alpine322", "alpine:3.22", "apk", ["amd64", "arm64", "armv7", "riscv64"]),
    ("fedora40", "fedora:40", "dnf", ["amd64", "arm64"]),
    ("fedora41", "fedora:41", "dnf", ["amd64", "arm64"]),
    ("opensuse156", "opensuse/leap:15.6", "zypper", ["amd64", "arm64"]),
    ("arch", "archlinux:latest", "pacman", ["amd64"]),
]

TRUTH_KIND = {"apt": "deb", "apk": "apk", "dnf": "rpm", "zypper": "rpm", "pacman": "pacman"}

# Paths removed from the exported filesystem (package databases and package caches).
DB_PREFIXES = [
    "var/lib/dpkg", "lib/apk/db", "usr/lib/apk/db", "var/lib/rpm", "usr/lib/sysimage/rpm", "var/lib/pacman",
    "var/cache/apt", "var/cache/dnf", "var/cache/yum", "var/cache/zypp", "var/cache/pacman", "var/cache/apk",
]

DEB_PKGS = ["ca-certificates", "openssh-server", "openssh-client", "curl", "wget", "nginx-light", "dnsmasq",
            "openssl", "sqlite3", "python3", "perl", "git", "busybox", "iproute2", "iptables", "nftables",
            "tcpdump", "rsync", "lua5.4", "jq", "gnupg", "zstd", "xz-utils", "bzip2", "file", "strace", "socat",
            "htop", "libxml2-utils"]
APK_PKGS = ["ca-certificates", "openssh", "curl", "wget", "nginx", "dnsmasq", "openssl", "sqlite", "python3",
            "perl", "git", "busybox", "iproute2", "iptables", "nftables", "tcpdump", "rsync", "lua5.4", "jq",
            "gnupg", "zstd", "xz", "bzip2", "file", "strace", "socat", "htop", "libxml2-utils"]
DNF_PKGS = ["ca-certificates", "openssh-server", "openssh-clients", "curl", "wget", "nginx", "dnsmasq", "openssl",
            "sqlite", "python3", "perl", "git", "busybox", "iproute", "iptables-nft", "nftables", "tcpdump", "rsync",
            "lua", "jq", "gnupg2", "zstd", "xz", "bzip2", "file", "strace", "socat", "htop", "libxml2"]
ZYPPER_PKGS = ["ca-certificates", "openssh", "openssh-clients", "curl", "wget", "nginx", "dnsmasq", "openssl",
               "sqlite3", "python3", "perl", "git-core", "busybox", "iproute2", "iptables", "nftables", "tcpdump",
               "rsync", "lua54", "jq", "gpg2", "zstd", "xz", "bzip2", "file", "strace", "socat", "htop",
               "libxml2-tools"]
PACMAN_PKGS = ["ca-certificates", "openssh", "curl", "wget", "nginx", "dnsmasq", "openssl", "sqlite", "python",
               "perl", "git", "busybox", "iproute2", "iptables", "nftables", "tcpdump", "rsync", "lua", "jq",
               "gnupg", "zstd", "xz", "bzip2", "file", "strace", "socat", "htop", "libxml2"]

INSTALL = {
    "apt": """set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -q >/dev/null
good=""
for p in @PKGS@; do
  if apt-cache show "$p" >/dev/null 2>&1; then good="$good $p"; else echo "skip-missing $p" >&2; fi
done
apt-get install -y -q --no-install-recommends $good >/dev/null
""",
    "apk": """set -e
apk update >/dev/null
good=""
for p in @PKGS@; do
  if apk search -e "$p" | grep -q "^$p-[0-9]"; then good="$good $p"; else echo "skip-missing $p" >&2; fi
done
apk add --no-cache $good >/dev/null
""",
    "dnf": """set -e
dnf -y -q --setopt=install_weak_deps=False install @PKGS@ >/dev/null
""",
    "zypper": """set -e
zypper -n --gpg-auto-import-keys refresh >/dev/null
zypper -n install --no-recommends @PKGS@ >/dev/null
""",
    "pacman": """set -e
pacman-key --init >/dev/null 2>&1 || true
pacman-key --populate archlinux >/dev/null 2>&1 || true
pacman -Sy --noconfirm --needed @PKGS@ >/dev/null
""",
}

PKGS_FOR = {"apt": DEB_PKGS, "apk": APK_PKGS, "dnf": DNF_PKGS, "zypper": ZYPPER_PKGS, "pacman": PACMAN_PKGS}

TRUTH = {
    "deb": """dpkg-query -W -f='P\\t${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\t${Architecture}\\n'
for f in /var/lib/dpkg/info/*.list; do
  pkg=$(basename "$f" .list); pkg=${pkg%%:*}
  sed "s|^|F\\t$pkg\\t|" "$f"
done
""",
    "apk": r"""awk '
function flush(   i) {
  if (p != "") {
    printf "P\t%s\t%s\t%s\t%s\t%s\n", p, v, o, a, l
    for (i = 1; i <= nf; i++) printf "F\t%s\t%s\n", p, files[i]
  }
  p = ""; v = ""; o = ""; a = ""; l = ""; dir = ""; nf = 0
}
/^$/ { flush(); next }
{ k = substr($0, 1, 2); val = substr($0, 3)
  if (k == "P:") p = val
  else if (k == "V:") v = val
  else if (k == "o:") o = val
  else if (k == "A:") a = val
  else if (k == "L:") l = val
  else if (k == "F:") dir = "/" val
  else if (k == "R:") files[++nf] = dir "/" val
}
END { flush() }' /lib/apk/db/installed
""",
    "rpm": r"""rpm -qa --qf 'P\t%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{SOURCERPM}\t%{ARCH}\t%{LICENSE}\n'
rpm -qa --qf '%{NAME}\n' | while IFS= read -r p; do rpm -ql "$p" | sed "s|^|F\t$p\t|"; done
""",
    "pacman": r"""pacman -Qi | awk '
/^Name/ { sub(/^[^:]*: */, ""); n = $0 }
/^Version/ { sub(/^[^:]*: */, ""); v = $0 }
/^Architecture/ { sub(/^[^:]*: */, ""); a = $0 }
/^Licenses/ { sub(/^[^:]*: */, ""); l = $0 }
/^$/ { if (n != "") printf "P\t%s\t%s\t%s\t%s\t%s\n", n, v, n, a, l; n = ""; v = ""; a = ""; l = "" }
END { if (n != "") printf "P\t%s\t%s\t%s\t%s\t%s\n", n, v, n, a, l }'
pacman -Ql | awk '{ p = $1; sub(/^[^ ]* /, ""); if ($0 !~ /\/$/) printf "F\t%s\t%s\n", p, $0 }'
""",
}


class Unavailable(RuntimeError):
    """The image has no build for the requested platform."""


# ---- paths and tars -------------------------------------------------------------------------------------

def _rel(path: str) -> str:
    """Tar or package path without leading ./ or /, duplicate slashes collapsed."""
    p = re.sub(r"^(\./|/)+", "", path)
    return re.sub(r"/+", "/", p)


def _abs(path: str) -> str:
    return "/" + _rel(path)


def _excluded(rel: str) -> bool:
    return any(rel == p or rel.startswith(p + "/") for p in DB_PREFIXES)


def strip_tar(src: Path, out: Path, truth_paths: set[str], stored_dirs: set[str] | None = None) -> set[str]:
    """Copy ``src`` (a docker export) to ``out`` without the package database. Returns the truth paths
    (absolute) that are ELF regular files. ``stored_dirs``, when given, receives the legacy directories (``/bin/``,
    ``/sbin/``, ``/lib/``, ``/lib64/``) the export stores members under (they are not links into /usr)."""
    from bench.scorers._measure import USR_MERGE_DIRS
    elf: set[str] = set()
    with tarfile.open(src, "r:") as rd, tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as wr:
        for m in rd:
            rel = _rel(m.name)
            if _excluded(rel):
                continue
            if stored_dirs is not None:
                stored_dirs.update(d for d, _ in USR_MERGE_DIRS if ("/" + rel).startswith(d))
            if m.isreg():
                f = rd.extractfile(m)
                if "/" + rel in truth_paths:
                    if f.read(4) == b"\x7fELF":
                        elf.add("/" + rel)
                    f.seek(0)
                wr.addfile(m, f)
            else:
                wr.addfile(m)
    return elf


# ---- truth parsing ------------------------------------------------------------------------------------

def _upstream(version: str) -> str:
    """Upstream version of a full version: no epoch, no distribution revision."""
    rest = version.split(":", 1)[1] if ":" in version else version
    return rest.rsplit("-", 1)[0] if "-" in rest else rest


def _pkg(kind: str, f: list[str]) -> dict[str, Any] | None:
    if kind == "deb":
        name, ver, sname, sver, arch = f[0], f[1], f[2] or f[0], f[3], f[4]
        return {"name": name, "version": ver, "upstream": _upstream(ver), "source": sname,
                "source_version": sver, "arch": arch, "licence": None}
    if kind == "apk":
        name, ver, origin, arch, lic = f[0], f[1], f[2], f[3], f[4]
        return {"name": name, "version": ver, "upstream": re.sub(r"-r\d+$", "", ver), "source": origin or name,
                "source_version": None, "arch": arch, "licence": lic or None}
    if kind == "rpm":
        name, epoch, ver, rel, srpm, arch, lic = f[0], f[1], f[2], f[3], f[4], f[5], f[6]
        from bench.scorers.A import rpm_upstream  # Release "2.p5": upstream's patch level (Fedora sudo)
        epoch = "" if epoch in ("", "(none)", "0") else epoch
        full = (epoch + ":" if epoch else "") + ver + "-" + rel
        src, src_ver = name, None
        if srpm not in ("", "(none)"):
            parts = re.sub(r"\.src\.rpm$", "", srpm).rsplit("-", 2)
            src = parts[0]
            src_ver = "-".join(parts[1:]) if len(parts) == 3 else None
        return {"name": name, "version": full, "upstream": rpm_upstream(full, ver), "source": src,
                "source_version": src_ver, "arch": arch, "licence": None if lic in ("", "(none)") else lic}
    if kind == "pacman":
        name, ver, src, arch, lic = f[0], f[1], f[2], f[3], f[4]
        return {"name": name, "version": ver, "upstream": _upstream(ver), "source": src or name,
                "source_version": None, "arch": arch, "licence": lic or None}
    raise ValueError(kind)


def parse_truth(kind: str, text: str) -> tuple[dict[str, dict], dict[str, list[str]]]:
    pkgs: dict[str, dict] = {}
    files: dict[str, list[str]] = {}
    for line in text.splitlines():
        f = line.split("\t")
        if f[0] == "P" and len(f) >= 2:
            rec = _pkg(kind, f[1:])
            if rec and rec["name"] not in pkgs:
                pkgs[rec["name"]] = rec
        elif f[0] == "F" and len(f) >= 3:
            files.setdefault(f[1], []).append(_abs(f[2]))
    return pkgs, files


# ---- docker ------------------------------------------------------------------------------------------------

def _docker(*args: str, input_text: str | None = None, timeout: int = 3600, check: bool = True):
    p = subprocess.run(["docker", *args], input=input_text, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"docker {args[0]} failed ({p.returncode}): {p.stderr[-1500:]}")
    return p


def build_item(fam: str, image: str, install: str, arch: str) -> dict[str, Any]:
    item = f"{fam}-{arch}"
    root = common.corpus_dir(CORPUS)
    dest = root / "items" / item
    dest.mkdir(parents=True, exist_ok=True)
    tmp = common.data_root() / "tmp" / CORPUS / item
    tmp.mkdir(parents=True, exist_ok=True)
    plat = PLATFORMS[arch]

    pull = _docker("pull", "--platform", plat, image, timeout=3600, check=False)
    text = pull.stdout + pull.stderr
    m = re.search(r"Digest: (sha256:[0-9a-f]{64})", text)
    if pull.returncode != 0 or not m:
        raise Unavailable(f"{image} {plat}: {text[-300:]}")
    digest = m.group(1)
    ref = image.split(":")[0] + "@" + digest  # pinned by digest from here on

    name = f"fb-a-{item}"
    _docker("rm", "-f", name, check=False)
    _docker("run", "-d", "--name", name, "--platform", plat, ref, "sleep", "86400")
    full = tmp / "full.tar"
    kind = TRUTH_KIND[install]
    install_sh = tmp / "install.sh"
    truth_sh = tmp / "truth.sh"
    install_sh.write_text(INSTALL[install].replace("@PKGS@", " ".join(PKGS_FOR[install])), encoding="utf-8",
                          newline="\n")
    truth_sh.write_text(TRUTH[kind], encoding="utf-8", newline="\n")
    try:
        # Scripts go in as files (LF endings) and run inside the container, then are removed again.
        _docker("cp", str(install_sh), f"{name}:/fb-install.sh")
        _docker("exec", name, "sh", "/fb-install.sh", timeout=7200)
        _docker("cp", str(truth_sh), f"{name}:/fb-truth.sh")
        truth_raw = _docker("exec", name, "sh", "/fb-truth.sh", timeout=1200).stdout
        _docker("exec", name, "rm", "-f", "/fb-install.sh", "/fb-truth.sh", check=False)
        _docker("export", "-o", str(full), name, timeout=3600)
    finally:
        _docker("rm", "-f", name, check=False)

    pkgs, files = parse_truth(kind, truth_raw)
    all_paths = {p for fl in files.values() for p in fl}
    out_tar = dest / "rootfs-nodb.tar"
    # on a usr-merged image the package manager lists /bin/x and the file is stored at /usr/bin/x: both are probed
    from bench.scorers._measure import USR_MERGE_DIRS, usr_merge
    stored: set[str] = set()
    elf = strip_tar(full, out_tar, all_paths | {usr_merge(p) for p in all_paths}, stored)
    full.unlink(missing_ok=True)
    merged = [(d, real) for d, real in USR_MERGE_DIRS if d not in stored]

    packages = []
    for pname in sorted(pkgs):
        rec = pkgs[pname]
        fl = sorted(set(files.get(pname, [])))
        rec["files"] = fl
        # every file of the package whose real path is an ELF file, under its real path
        rec["elf_files"] = sorted({usr_merge(p, merged) for p in fl if usr_merge(p, merged) in elf})
        packages.append(rec)
    elf = {p for rec in packages for p in rec["elf_files"]}
    truth = {"item": item, "family": fam, "install": install, "truth_source": f"{kind} queried in container",
             "image": image, "image_ref": ref, "image_digest": digest, "platform": plat, "arch": arch,
             "package_count": len(packages), "elf_file_count": len(elf), "packages": packages}
    truth_path = dest / "truth.json"
    truth_path.write_text(json.dumps(truth, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    files_map = {f"items/{item}/rootfs-nodb.tar": common.sha256_file(out_tar),
                 f"items/{item}/truth.json": common.sha256_file(truth_path)}
    return {"family": fam, "image": image, "image_digest": digest, "platform": plat, "arch": arch,
            "package_manager": kind, "package_count": len(packages), "elf_file_count": len(elf),
            "files": files_map}


def build(limit: int | None = None, only: list[str] | None = None, parallel: int = 2) -> None:
    """Build corpus A items (skips items already built). ``only`` restricts to item ids such as
    ``debian12-amd64``; ``limit`` caps how many items are attempted in this call; ``parallel`` builds that many
    items at once (manifest writes are serialised)."""
    import threading
    from concurrent.futures import ThreadPoolExecutor

    lock = threading.Lock()
    plan = [(fam, image, install, arch) for fam, image, install, archs in FAMILIES for arch in archs]
    todo = []
    built: list[str] = []
    manifest = common.load_manifest(CORPUS)
    for fam, image, install, arch in plan:
        item = f"{fam}-{arch}"
        if only and item not in only:
            continue
        if item in manifest["items"] and all((common.corpus_dir(CORPUS) / rel).exists()
                                             for rel in manifest["items"][item]["files"]):
            built.append(item)
            continue
        todo.append((fam, image, install, arch))
    if limit is not None:
        todo = todo[:limit]
    failures: dict[str, str] = {}

    def one(job):
        fam, image, install, arch = job
        item = f"{fam}-{arch}"
        print(f"[A] building {item} ({image}, {PLATFORMS[arch]})", flush=True)
        try:
            rec = build_item(fam, image, install, arch)
        except Unavailable as e:
            with lock:
                failures[item] = f"unavailable: {e}"[-800:]
            print(f"[A] {item} unavailable", flush=True)
            return None
        except Exception as e:  # keep going; the failure is recorded
            with lock:
                failures[item] = f"error: {e}"[-800:]
            print(f"[A] {item} failed: {e}"[-400:], flush=True)
            return None
        with lock:
            m = common.load_manifest(CORPUS)
            m["items"][item] = rec
            common.save_manifest(CORPUS, m)
        print(f"[A] {item} done: {rec['package_count']} packages, {rec['elf_file_count']} ELF", flush=True)
        return item

    with ThreadPoolExecutor(max_workers=max(1, parallel)) as ex:
        for item in ex.map(one, todo):
            if item:
                built.append(item)
    if built:
        common.assign(CORPUS, built)
    fail_path = common.corpus_dir(CORPUS) / "build-failures.json"
    prev = json.loads(fail_path.read_text(encoding="utf-8")) if fail_path.exists() else {}
    prev.update(failures)
    fail_path.write_text(json.dumps(prev, indent=1, sort_keys=True), encoding="utf-8")


CHECKSEC_IMAGE = "firmbom-bench-j:1"  # corpus J's builder: checksec 2.6.0 (Debian trixie)


def add_checksec(only: list[str] | None = None) -> None:
    """Write ``items/<id>/checksec.json``: the checksec reading of every ELF file of a truth package (the files
    A's scorer counts), taken in the corpus J builder image on the item's extracted rootfs (the Docker volume
    ``fbx-<id>`` that the A scorer's baselines use). Truth for ``A.checksec_agreement``; nothing comes from
    firmbom. Items that already have the file are skipped; the manifest records the new file's hash."""
    from bench.scorers.A import extract_volume  # the same volume layout as the baselines (no firmbom code)
    m = common.load_manifest(CORPUS)
    tmp = common.data_root() / "tmp" / "A-checksec"
    tmp.mkdir(parents=True, exist_ok=True)
    ver = _docker("run", "--rm", CHECKSEC_IMAGE, "checksec", "--version", timeout=600, check=False).stdout.strip()
    for item, tar, truth_path in items():
        if only and item not in only:
            continue
        out = truth_path.parent / "checksec.json"
        if out.exists() or not truth_path.exists():
            continue
        truth = json.loads(truth_path.read_text(encoding="utf-8"))
        rels = sorted({e.lstrip("/") for p in truth["packages"] for e in (p.get("elf_files") or [])})
        vol = extract_volume(item, tar.parent)
        script = tmp / f"{item}.sh"
        with open(script, "w", encoding="utf-8", newline="\n") as fh:  # LF: run by sh in the container
            fh.write("cd /w/root\n" + "\n".join(
                f"echo '@@{r}'; checksec --format=json --file='{r}' 2>/dev/null | tr -d '\\n'; echo"
                for r in rels) + "\n")
        p = _docker("run", "--rm", "-v", f"{vol}:/w:ro", "-v", f"{tmp.as_posix()}:/s:ro", CHECKSEC_IMAGE,
                    "sh", f"/s/{item}.sh", timeout=7200)
        readings: dict[str, Any] = {}
        cur = None
        for line in p.stdout.splitlines():
            if line.startswith("@@"):
                cur = line[2:]
            elif cur and line.strip().startswith("{"):
                try:
                    readings["/" + cur] = next(iter(json.loads(line.strip()).values()))
                except (ValueError, StopIteration):
                    readings["/" + cur] = {"error": "unreadable checksec output"}
        out.write_text(json.dumps({"item": item, "tool": "checksec", "version": ver, "image": CHECKSEC_IMAGE,
                                   "readings": readings}, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        rel = out.relative_to(common.corpus_dir(CORPUS)).as_posix()
        if item in m["items"]:
            m["items"][item].setdefault("files", {})[rel] = common.sha256_file(out)
        print(f"[A] {item}: checksec readings for {len(readings)} of {len(rels)} ELF files", flush=True)
    common.save_manifest(CORPUS, m)


def items() -> list[tuple[str, Path, Path]]:
    """Built items as (item id, rootfs tar, truth.json)."""
    root = common.corpus_dir(CORPUS)
    out = []
    for item in sorted(common.load_manifest(CORPUS)["items"]):
        out.append((item, root / "items" / item / "rootfs-nodb.tar", root / "items" / item / "truth.json"))
    return out
