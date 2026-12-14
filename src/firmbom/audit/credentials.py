"""Preset accounts and credentials in an image: /etc/passwd + /etc/shadow per root filesystem, and SSH
authorized_keys files.

Findings are the ones firmware security reviews report (CWE-798 / CWE-521 / CWE-258): a login account with
an empty password, a password hash that every device ships with (and its scheme, DES and MD5 crypt being
weak), extra UID-0 accounts and preset SSH keys. Hashes and key material are never output: an account
reports its hash *scheme* only, a key its type and SHA-256 fingerprint. Deterministic, no cracking.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import re
from typing import Any, Callable, Iterable

NOLOGIN = re.compile(r"(?:^|/)(?:nologin|false|sync|shutdown|halt|true)$")
SCHEMES = [("$1$", "md5-crypt"), ("$apr1$", "apr1-crypt"), ("$2a$", "bcrypt"), ("$2b$", "bcrypt"), ("$2y$", "bcrypt"), ("$5$", "sha256-crypt"),
           ("$6$", "sha512-crypt"), ("$y$", "yescrypt"), ("$gy$", "gost-yescrypt"), ("$7$", "scrypt"),
           ("$sha1$", "sha1-crypt"), ("$md5", "sun-md5")]
WEAK = {"des-crypt", "md5-crypt", "sun-md5"}
KEY_LINE = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[\w@.-]+)\s+([A-Za-z0-9+/=]{40,})")
MAX_READ = 1 << 20
# sha-crypt rounds above this are not checked against the default passwords: the hash names its own cost (glibc
# accepts up to 999999999), so a crafted shadow line could otherwise make the check run for hours
MAX_VERIFY_ROUNDS = 1_000_000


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
    if field.startswith("{SHA}"):
        return "htpasswd-sha1"
    if len(field) == 13 and re.fullmatch(r"[./0-9A-Za-z]{13}", field):
        return "des-crypt"
    return "unknown"


# Well-known default passwords of vendors and common firmware (short list; the public default-credential
# collections, e.g. SecLists' default-credential lists, are its source). A hash is checked against these with
# the entry's own salt and scheme: a match is a preset password, and no password is output.
DEFAULT_PASSWORDS = ("admin", "root", "password", "toor", "1234", "12345", "123456", "12345678", "default", "user",
                     "guest", "support", "changeme", "pass", "admin123", "ubnt", "vagrant", "system", "sysadmin",
                     "1111", "0000", "public", "private", "operator", "service", "supervisor", "cisco", "login",
                     "raspberry", "tomato", "zyxel", "dreambox", "pi", "password1", "root123", "adminadmin")
ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
VERIFIABLE = {"md5-crypt", "sha256-crypt", "sha512-crypt", "apr1-crypt", "htpasswd-sha1"}


def _to64(v: int, n: int) -> str:
    out = ""
    for _ in range(n):
        out += ITOA64[v & 0x3F]
        v >>= 6
    return out


def md5_crypt(pw: bytes, salt: bytes, magic: bytes = b"$1$") -> str:
    """md5-crypt (Poul-Henning Kamp) and Apache's apr1 variant, in pure Python."""
    salt = salt[:8]
    alt = hashlib.md5(pw + salt + pw).digest()
    ctx = hashlib.md5(pw + magic + salt)
    n = len(pw)
    while n > 0:
        ctx.update(alt[:min(n, 16)])
        n -= 16
    i = len(pw)
    while i:
        ctx.update(b"\x00" if i & 1 else pw[:1])
        i >>= 1
    final = ctx.digest()
    for i in range(1000):
        c = hashlib.md5()
        c.update(pw if i & 1 else final)
        if i % 3:
            c.update(salt)
        if i % 7:
            c.update(pw)
        c.update(final if i & 1 else pw)
        final = c.digest()
    f = final
    enc = "".join(_to64((f[a] << 16) | (f[b] << 8) | f[c], 4)
                  for a, b, c in ((0, 6, 12), (1, 7, 13), (2, 8, 14), (3, 9, 15), (4, 10, 5)))
    return magic.decode() + salt.decode("latin-1") + "$" + enc + _to64(f[11], 2)


_SHA512_ORDER = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
                 (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
                 (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41)]
_SHA256_ORDER = [(0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23), (24, 4, 14), (15, 25, 5), (6, 16, 26),
                 (27, 7, 17), (18, 28, 8), (9, 19, 29)]


def sha_crypt(pw: bytes, salt: bytes, rounds: int = 5000, sha512: bool = True, explicit_rounds: bool = False) -> str:
    """sha256-crypt and sha512-crypt (Ulrich Drepper's specification), in pure Python."""
    H = hashlib.sha512 if sha512 else hashlib.sha256
    dsz = 64 if sha512 else 32
    magic = b"$6$" if sha512 else b"$5$"
    salt = salt[:16]
    n = len(pw)
    b = H(pw + salt + pw).digest()
    a = H(pw + salt)
    k = n
    while k >= dsz:
        a.update(b)
        k -= dsz
    a.update(b[:k])
    k = n
    while k:
        a.update(b if k & 1 else pw)
        k >>= 1
    A = a.digest()
    P = (H(pw * n).digest() * (n // dsz + 1))[:n]
    S = (H(salt * (16 + A[0])).digest() * (len(salt) // dsz + 1))[:len(salt)]
    for i in range(rounds):
        c = H()
        c.update(P if i & 1 else A)
        if i % 3:
            c.update(S)
        if i % 7:
            c.update(P)
        c.update(A if i & 1 else P)
        A = c.digest()
    if sha512:
        enc = "".join(_to64((A[x] << 16) | (A[y] << 8) | A[z], 4) for x, y, z in _SHA512_ORDER)
        enc += _to64(A[63], 2)
    else:
        enc = "".join(_to64((A[x] << 16) | (A[y] << 8) | A[z], 4) for x, y, z in _SHA256_ORDER)
        enc += _to64((A[31] << 8) | A[30], 3)
    rounds_part = f"rounds={rounds}$" if (rounds != 5000 or explicit_rounds) else ""
    return magic.decode() + rounds_part + salt.decode("latin-1") + "$" + enc


@functools.lru_cache(maxsize=4096)  # the same hash in several roots or in htpasswd and shadow is checked once
def _hash_matches_default(field: str, scheme_name: str) -> bool:
    """True when the hash field is the hash of one of DEFAULT_PASSWORDS under the field's own salt and scheme."""
    if scheme_name not in VERIFIABLE:
        return False
    try:
        for cand in DEFAULT_PASSWORDS:
            pw = cand.encode()
            if scheme_name == "htpasswd-sha1":
                if field == "{SHA}" + base64.b64encode(hashlib.sha1(pw).digest()).decode():
                    return True
                continue
            if scheme_name == "apr1-crypt":
                parts = field.split("$")  # '', 'apr1', salt, hash
                if len(parts) >= 4 and md5_crypt(pw, parts[2].encode("latin-1"), b"$apr1$") == field:
                    return True
                continue
            if scheme_name == "md5-crypt":
                parts = field.split("$")
                if len(parts) >= 4 and md5_crypt(pw, parts[2].encode("latin-1")) == field:
                    return True
                continue
            # sha256-crypt / sha512-crypt: optional rounds=N$ then the salt
            parts = field.split("$")
            rounds, salt, explicit = 5000, (parts[2] if len(parts) > 2 else ""), False
            if salt.startswith("rounds="):
                rounds, explicit = int(salt[7:]), True
                salt = parts[3]
                if rounds > MAX_VERIFY_ROUNDS:  # the image chooses the work: too dear to try every default against
                    return False
            if sha_crypt(pw, salt.encode("latin-1"), rounds, scheme_name == "sha512-crypt", explicit) == field:
                return True
    except (ValueError, IndexError):
        return False
    return False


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
        field, s = pw, scheme(pw)
        if s == "shadow":
            field = sh.get(user, "")
            s = scheme(sh[user]) if user in sh else "no-shadow-entry"
        # the hash is checked against the default list here and never kept: only the verdict leaves this function
        try:
            default = s in VERIFIABLE and _hash_matches_default(field, s)
        except Exception:  # noqa: BLE001 - one malformed record must not lose the others
            default = False
        # an empty shell field means the system's default shell (/bin/sh): a login account, not a locked one
        # ASCII decimal only, bounded: str.isdigit() accepts "²", which int() rejects
        uid_ok = uid.isascii() and uid.isdecimal() and len(uid) <= 10
        out.append({"user": user, "uid": int(uid) if uid_ok else None, "shell": shell or "/bin/sh",
                    "login": not NOLOGIN.search(shell or "/bin/sh"), "password": s, "default_password": default})
    return out


def htpasswd_accounts(text: str) -> list[dict[str, Any]]:
    """Apache/lighttpd style ``user:hash`` lines (htpasswd); comments and blank lines are skipped."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or ":" not in s:
            continue
        user, _, field = s.partition(":")
        if not user or not field:
            continue
        sch = scheme(field)
        out.append({"user": user, "password": sch, "default_password": sch in VERIFIABLE and
                    _hash_matches_default(field, sch)})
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
        elif a.get("default_password"):
            weak = "weak " if a["password"] in WEAK else ""
            out.append({**who, "severity": "high",
                        "issue": f"preset password, well-known default (verified), {weak}{a['password']} hash",
                        "cwe": "CWE-798"})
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
    htfiles: list[tuple[str, Callable[[], bytes]]] = []
    for path, read in files:
        for name in ("etc/passwd", "etc/shadow"):
            if path == name or path.endswith("/" + name):
                by_root.setdefault(path[: -len(name)].rstrip("/") or "/", {})[name] = read
        base = path.rsplit("/", 1)[-1]
        if base in ("authorized_keys", "authorized_keys2") or path.endswith("/dropbear/authorized_keys"):
            keyfiles.append((path, read))
        if base in ("htpasswd", ".htpasswd"):
            htfiles.append((path, read))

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
    htp = []
    for path, read in sorted(htfiles):
        accs = htpasswd_accounts(text(read))
        if not accs:
            continue
        htp.append({"path": path, "accounts": accs})
        findings += [{"root": path, "user": a["user"], "severity": "high", "cwe": "CWE-798",
                      "issue": "preset password, well-known default (verified), htpasswd entry"}
                     for a in accs if a["default_password"]]
    if not roots and not keys and not htp:
        return {}
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["root"], f["user"], f["issue"]))
    return {"filesystems": roots, "authorized_keys": keys, "htpasswd": htp, "findings": findings,
            "summary": {"filesystems": len(roots), "login_accounts": sum(1 for r in roots for a in r["accounts"] if a["login"]),
                        "high": sum(1 for f in findings if f["severity"] == "high"),
                        "medium": sum(1 for f in findings if f["severity"] == "medium")}}


def overview(view) -> dict[str, Any]:
    # every file node, not only the leaves: an account database or key file inside a nested filesystem is
    # reached the same way as one at the top of the image; a database is matched wherever an etc/ directory is
    files = [(n.path, (lambda n=n: view.read(n, MAX_READ))) for n in view.files()
             if n.path.endswith(("etc/passwd", "etc/shadow", "authorized_keys", "authorized_keys2", "htpasswd"))]
    return analyze(files)
