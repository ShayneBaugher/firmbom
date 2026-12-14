"""Preset accounts, password hash schemes and SSH keys."""

import base64
import json

from firmbom.audit.credentials import analyze, scheme

PASSWD = """root:x:0:0:root:/root:/bin/sh
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
acmeadmin:x:1000:1000::/home/acmeadmin:/bin/ash
acmesvc:x:0:0::/:/bin/sh
guest::1001:1001::/home/guest:/bin/sh
ftp:*:21:21::/srv/ftp:/bin/false
"""
SHADOW = """root:$1$acme$Zq1yQAbCdEfGhIjKlMnOp/:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
acmeadmin:$6$acmesalt$abcdefghijklmnopqrstuvwxyz0123456789:19000::::::
acmesvc:!:19000::::::
"""


def _f(d):
    return [(p, (lambda b=b: b.encode())) for p, b in d.items()]


def test_schemes():
    assert scheme("") == "empty" and scheme("!") == "locked" and scheme("*") == "locked" and scheme("x") == "shadow"
    assert scheme("$1$a$b") == "md5-crypt" and scheme("$6$a$b") == "sha512-crypt" and scheme("$y$j9T$a$b") == "yescrypt"
    assert scheme("abJnggxhB/yWI") == "des-crypt" and scheme("$2b$10$x") == "bcrypt"


def test_findings_never_carry_hashes():
    blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(36)).decode()
    out = analyze(_f({"fw.bin/rootfs/etc/passwd": PASSWD, "fw.bin/rootfs/etc/shadow": SHADOW,
                      "fw.bin/rootfs/root/.ssh/authorized_keys": f"ssh-ed25519 {blob} acme@build\n",
                      "fw.bin/rootfs/usr/share/doc/passwd": "not an account db"}))
    (fs,) = out["filesystems"]
    assert fs["root"] == "fw.bin/rootfs" and fs["shadow"]
    pw = {a["user"]: a["password"] for a in fs["accounts"]}
    assert pw == {"root": "md5-crypt", "daemon": "locked", "acmeadmin": "sha512-crypt", "acmesvc": "locked",
                  "guest": "empty", "ftp": "locked"}
    issues = {(f["user"], f["issue"]) for f in out["findings"]}
    assert ("root", "preset password, weak md5-crypt hash") in issues
    assert ("guest", "login account with an empty password") in issues
    assert ("acmeadmin", "preset password (sha512-crypt hash) shipped in the image") in issues
    assert not any(u == "acmesvc" for u, _ in issues)  # UID 0 but locked
    assert any("authorized key" in i for _, i in issues)
    assert out["authorized_keys"][0]["keys"][0]["fingerprint"].startswith("SHA256:")
    assert out["summary"] == {"filesystems": 1, "login_accounts": 4, "high": 2, "medium": 2}
    text = json.dumps(out)
    assert "$1$acme" not in text and "abcdefghijklmnop" not in text and blob not in text


def test_nothing_without_account_database():
    assert analyze(_f({"fw.bin/bin/busybox": "x"})) == {}
