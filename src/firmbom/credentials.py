"""Preset accounts and credentials in an image: /etc/passwd + /etc/shadow per root filesystem, and SSH
authorized_keys files.

Findings are the ones firmware security reviews report (CWE-798 / CWE-521 / CWE-258): a login account with
an empty password, a password hash that every device ships with (and its scheme, DES and MD5 crypt being
weak), extra UID-0 accounts and preset SSH keys. Hashes and key material are never output: an account
reports its hash *scheme* only, a key its type and SHA-256 fingerprint. Deterministic, no cracking.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Callable, Iterable

NOLOGIN = re.compile(r"(?:^|/)(?:nologin|false|sync|shutdown|halt|true)$")
SCHEMES = [("$1$", "md5-crypt"), ("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2y$", "bcrypt"), ("$5$", "sha256-crypt"),
           ("$6$", "sha512-crypt"), ("$y$", "yescrypt"), ("$gy$", "gost-yescrypt"), ("$7$", "scrypt"),
           ("$sha1$", "sha1-crypt"), ("$md5", "sun-md5")]
WEAK = {"des-crypt", "md5-crypt", "sun-md5"}
KEY_LINE = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]{40,})")
MAX_READ = 1 << 20


def scheme(field: str) -> str:
    """'empty', 'locked', 'shadow' (the hash is in /etc/shadow) or the hash scheme of a password field."""
    if field == "":
        return "empty"
    if field in ("x", "*x"):
        return "shadow"
    if field[0] in "!*":
        return "locked"
    for p, name in SCHEMES:
        if field.startswith(p):
            return name
    if len(field) == 13 and re.fullmatch(r"[./0-9A-Za-z]{13}", field):
        return "des-crypt"
    return "unknown"


def _rows(text: str, n: int) -> list[list[str]]:
    out = []
    for line in text.splitlines():
        if not line or line.startswith(("#", "+", "-")):
            continue
        f = line.split(":")
        if len(f) >= n:
            out.append(f)
    return out


def accounts(passwd: str, shadow: str | None) -> list[dict[str, Any]]:
    sh = {f[0]: f[1] for f in _rows(shadow or "", 2)}
    out = []
    for f in _rows(passwd, 7):
        user, pw, uid, shell = f[0], f[1], f[2], f[6].strip()
        s = scheme(pw)
        if s == "shadow":
            s = scheme(sh[user]) if user in sh else "no-shadow-entry"
        # an empty shell field means the system's default shell (/bin/sh): a login account, not a locked one
        out.append({"user": user, "uid": int(uid) if uid.isdigit() else None, "shell": shell or "/bin/sh",
                    "login": not NOLOGIN.search(shell or "/bin/sh"), "password": s})
    return out


def authorized_keys(text: str) -> list[dict[str, str]]:
    keys = []
    for line in text.splitlines():
        m = KEY_LINE.search(line)
        if not m or line.lstrip().startswith("#"):
            continue
        try:
            blob = base64.b64decode(m.group(2), validate=True)
        except ValueError:
            continue
        fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        keys.append({"type": m.group(1), "fingerprint": "SHA256:" + fp})
    return keys


def findings_for(root: str, accts: list[dict[str, Any]]) -> list[dict[str, str]]:
    out = []
    for a in accts:
        who = {"root": root, "user": a["user"]}
        if a["uid"] == 0 and a["user"] != "root" and a["password"] != "locked":
            out.append({**who, "severity": "high", "issue": "additional UID-0 account", "cwe": "CWE-250"})
        if not a["login"]:
            continue
        if a["password"] == "empty":
            out.append({**who, "severity": "high", "issue": "login account with an empty password",
                        "cwe": "CWE-258"})
        elif a["password"] in WEAK:
            out.append({**who, "severity": "high", "issue": f"preset password, weak {a['password']} hash",
                        "cwe": "CWE-798"})
        elif a["password"] not in ("locked", "no-shadow-entry", "unknown"):
            out.append({**who, "severity": "medium", "issue": f"preset password ({a['password']} hash) shipped in the image",
                        "cwe": "CWE-798"})
    return out


def analyze(files: Iterable[tuple[str, Callable[[], bytes]]]) -> dict[str, Any]:
    """files: (path, reader) for every leaf file. Returns {} when the image has no account database."""
    by_root: dict[str, dict[str, Callable[[], bytes]]] = {}
    keyfiles: list[tuple[str, Callable[[], bytes]]] = []
    for path, read in files:
        for name in ("etc/passwd", "etc/shadow"):
            if path == name or path.endswith("/" + name):
                by_root.setdefault(path[: -len(name)].rstrip("/") or "/", {})[name] = read
        base = path.rsplit("/", 1)[-1]
        if base in ("authorized_keys", "authorized_keys2") or path.endswith("/dropbear/authorized_keys"):
            keyfiles.append((path, read))

    def text(read) -> str:
        try:
            return read()[:MAX_READ].decode("utf-8", "replace")
        except OSError:
            return ""

    roots, findings = [], []
    for root in sorted(by_root):
        fs = by_root[root]
        if "etc/passwd" not in fs:
            continue
        accts = accounts(text(fs["etc/passwd"]), text(fs["etc/shadow"]) if "etc/shadow" in fs else None)
        if not accts:
            continue
        roots.append({"root": root, "shadow": "etc/shadow" in fs, "accounts": accts})
        findings += findings_for(root, accts)
    keys = []
    for path, read in sorted(keyfiles):
        ks = authorized_keys(text(read))
        if ks:
            keys.append({"path": path, "keys": ks})
            findings.append({"root": path, "user": path.rsplit("/", 2)[-2] if path.count("/") >= 2 else "",
                             "severity": "medium", "issue": f"{len(ks)} preset SSH authorized key(s)", "cwe": "CWE-798"})
    if not roots and not keys:
        return {}
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["root"], f["user"], f["issue"]))
    return {"filesystems": roots, "authorized_keys": keys, "findings": findings,
            "summary": {"filesystems": len(roots), "login_accounts": sum(1 for r in roots for a in r["accounts"] if a["login"]),
                        "high": sum(1 for f in findings if f["severity"] == "high"),
                        "medium": sum(1 for f in findings if f["severity"] == "medium")}}


def overview(view) -> dict[str, Any]:
    # every file node, not only the leaves: an account database or key file inside a nested filesystem is
    # reached the same way as one at the top of the image; a database is matched wherever an etc/ directory is
    files = [(n.path, (lambda n=n: view.read(n, MAX_READ))) for n in view.files()
             if n.path.endswith(("etc/passwd", "etc/shadow", "authorized_keys", "authorized_keys2"))]
    return analyze(files)
