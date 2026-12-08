#!/usr/bin/env python3
"""Generate planted-secret items for corpus L inside the firmbom-bench-l-gen image.

Usage (inside the container): gen_secrets.py OUT_DIR ITEMS SEED

For each item OUT_DIR/<item>/tree/<path> holds the files and OUT_DIR/<item>/truth.json holds, per file, its role
(planted or lookalike), its format id and its expected findings. A finding is {"kind", "leak_b64"}: the
planted value's bytes (base64) for the leak check. Findings with no value to check have leak_b64 null.

Key material comes from the real tools (openssl, ssh-keygen, dropbearkey, puttygen, gpg, keytool); token and
password strings are constructed to the documented formats; look-alikes are constructed to be non-secret.
Keys are not reproducible between runs; the corpus manifest records what was stored.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import random
import shutil
import string
import subprocess
import sys
import uuid
import zlib
from pathlib import Path

ALNUM = string.ascii_letters + string.digits
B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
OUT = Path(sys.argv[1])
N_ITEMS = int(sys.argv[2])
SEED = int(sys.argv[3])


def sh(*args: str, cwd: Path, env: dict | None = None, stdin: bytes | None = None) -> bytes:
    p = subprocess.run(list(args), cwd=str(cwd), input=stdin, capture_output=True, env=env)
    if p.returncode != 0:
        raise RuntimeError(f"{' '.join(args)} failed: {p.stderr.decode(errors='replace')[-600:]}")
    return p.stdout


def rs(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def b62(n: int, width: int) -> str:
    s = ""
    while n:
        n, r = divmod(n, 62)
        s = B62[r] + s
    return s.rjust(width, "0")


def pem_leak(text: str) -> bytes:
    """First 40 base64 characters of the body of a PEM (or armoured) block."""
    body = "".join(ln.strip() for ln in text.splitlines()
                   if ln and not ln.startswith("-----") and ":" not in ln and not ln.startswith("="))
    return body[:40].encode()


def bin_leak(data: bytes) -> bytes:
    mid = len(data) // 2
    return data[mid:mid + 24]


def fnd(kind: str, leak: bytes | None) -> dict:
    return {"kind": kind, "leak_b64": base64.b64encode(leak).decode() if leak else None}


# ---- positive formats: each returns [(path, bytes, role, findings)] ---------------------------------------

def make_ctx(item_dir: Path, rng: random.Random, k: int) -> dict:
    work = item_dir / "_work" / f"f{k:02d}"
    work.mkdir(parents=True, exist_ok=True)
    return {"d": work, "rng": rng, "k": k, "item": item_dir}


def rsa_key(c: dict, name: str = "k.pem") -> Path:
    p = c["d"] / name
    if not p.exists():
        sh("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", name, cwd=c["d"])
    return p


def P_pem_pkcs1_rsa(c):
    k = rsa_key(c)
    sh("openssl", "rsa", "-in", k.name, "-traditional", "-out", "p1.pem", cwd=c["d"])
    t = (c["d"] / "p1.pem").read_text()
    return [(f"etc/openvpn/client-{c['k']}.key", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_pem_pkcs8_rsa(c):
    t = rsa_key(c).read_text()
    return [(f"etc/ssl/private/device-{c['k']}.key", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_pem_pkcs8_encrypted(c):
    k = rsa_key(c)
    pw = rs(c["rng"], ALNUM, 16)
    sh("openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-in", k.name, "-out", "enc.pem",
       "-passout", f"pass:{pw}", cwd=c["d"])
    t = (c["d"] / "enc.pem").read_text()
    return [(f"etc/ssl/private/enc-{c['k']}.key", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_pem_sec1_ec_p256(c):
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ec.pem", cwd=c["d"])
    t = (c["d"] / "ec.pem").read_text()
    return [(f"etc/ssl/private/ec-{c['k']}.key", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_pem_pkcs8_ec_p384(c):
    sh("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384", "-out", "ec384.pem",
       cwd=c["d"])
    t = (c["d"] / "ec384.pem").read_text()
    return [(f"etc/ssl/private/ec384-{c['k']}.key", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_pem_pkcs8_ed25519(c):
    sh("openssl", "genpkey", "-algorithm", "ED25519", "-out", "ed8.pem", cwd=c["d"])
    t = (c["d"] / "ed8.pem").read_text()
    return [(f"etc/ssl/private/ed-{c['k']}.key", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_pem_dsa_traditional(c):
    params = OUT / "_dsa_params.pem"
    if not params.exists():
        sh("openssl", "genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048",
           "-out", str(params), cwd=c["d"])
    sh("openssl", "genpkey", "-paramfile", str(params), "-out", "dsa8.pem", cwd=c["d"])
    # openssl 3 'dsa' writes the traditional "BEGIN DSA PRIVATE KEY" form by default (no -traditional option).
    sh("openssl", "dsa", "-in", "dsa8.pem", "-out", "dsa.pem", cwd=c["d"])
    if "BEGIN DSA PRIVATE KEY" not in (c["d"] / "dsa.pem").read_text():
        raise RuntimeError("DSA key not in traditional form")
    t = (c["d"] / "dsa.pem").read_text()
    return [(f"etc/ssh/dsa-{c['k']}.pem", t.encode(), "planted", [fnd("private_key", pem_leak(t))])]


def P_der_pkcs1_rsa(c):
    k = rsa_key(c)
    sh("openssl", "rsa", "-in", k.name, "-outform", "DER", "-out", "k.der", cwd=c["d"])
    b = (c["d"] / "k.der").read_bytes()
    return [(f"root/.config/app/key-{c['k']}.der", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_der_sec1_ec(c):
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "ecd.pem", cwd=c["d"])
    sh("openssl", "ec", "-in", "ecd.pem", "-outform", "DER", "-out", "ec.der", cwd=c["d"])
    b = (c["d"] / "ec.der").read_bytes()
    return [(f"var/lib/app/ec-{c['k']}.der", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_der_pkcs8_ed25519(c):
    sh("openssl", "genpkey", "-algorithm", "ED25519", "-out", "edd.pem", cwd=c["d"])
    sh("openssl", "pkey", "-in", "edd.pem", "-outform", "DER", "-out", "ed.der", cwd=c["d"])
    b = (c["d"] / "ed.der").read_bytes()
    return [(f"var/lib/app/ed-{c['k']}.der", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_pkcs12_openssl(c):
    k = rsa_key(c)
    sh("openssl", "req", "-x509", "-new", "-key", k.name, "-subj", f"/CN=device-{c['k']}", "-days", "3650",
       "-out", "cert.pem", cwd=c["d"])
    pw = rs(c["rng"], ALNUM, 14)
    sh("openssl", "pkcs12", "-export", "-inkey", k.name, "-in", "cert.pem", "-out", "bundle.p12",
       "-passout", f"pass:{pw}", cwd=c["d"])
    b = (c["d"] / "bundle.p12").read_bytes()
    return [(f"etc/ssl/bundle-{c['k']}.p12", b, "planted", [fnd("private_key", bin_leak(b))])]


def _keytool(c, storetype: str, name: str) -> list:
    pw = rs(c["rng"], ALNUM, 14)
    sh("keytool", "-genkeypair", "-alias", "device", "-keyalg", "RSA", "-keysize", "2048", "-keystore", name,
       "-storetype", storetype, "-storepass", pw, "-keypass", pw, "-dname", f"CN=device-{c['k']}",
       "-validity", "3650", cwd=c["d"])
    b = (c["d"] / name).read_bytes()
    return [(f"etc/java/{storetype.lower()}-{c['k']}.{'jks' if storetype == 'JKS' else 'p12' if storetype == 'PKCS12' else 'jceks'}",
             b, "planted", [fnd("private_key", bin_leak(b))])]


def P_jks_keystore(c):
    return _keytool(c, "JKS", "ks.jks")


def P_jceks_keystore(c):
    return _keytool(c, "JCEKS", "ks.jceks")


def P_pkcs12_java(c):
    return _keytool(c, "PKCS12", "ks.p12")


def _ssh(c, name: str, args: list[str], passphrase: str = "") -> bytes:
    p = c["d"] / name
    if p.exists():
        p.unlink()
    sh("ssh-keygen", "-q", *args, "-N", passphrase, "-C", "", "-f", name, cwd=c["d"])
    return p.read_bytes()


def P_openssh_ed25519(c):
    b = _ssh(c, "id_ed25519", ["-t", "ed25519"])
    t = b.decode()
    return [(f"root/.ssh/id_ed25519_{c['k']}", b, "planted", [fnd("private_key", pem_leak(t))])]


def P_openssh_ecdsa(c):
    b = _ssh(c, "id_ecdsa", ["-t", "ecdsa", "-b", "256"])
    t = b.decode()
    return [(f"root/.ssh/id_ecdsa_{c['k']}", b, "planted", [fnd("private_key", pem_leak(t))])]


def P_openssh_rsa_passphrase(c):
    b = _ssh(c, "id_rsa_enc", ["-t", "rsa", "-b", "2048"], passphrase=rs(c["rng"], ALNUM, 12))
    t = b.decode()
    return [(f"home/user/.ssh/id_rsa_{c['k']}", b, "planted", [fnd("private_key", pem_leak(t))])]


def P_openssh_pem_rsa(c):
    b = _ssh(c, "id_rsa_pem", ["-t", "rsa", "-b", "2048", "-m", "PEM"])
    t = b.decode()
    return [(f"root/.ssh/id_rsa_pem_{c['k']}", b, "planted", [fnd("private_key", pem_leak(t))])]


def _dropbear(c, name: str, args: list[str]) -> list:
    sh("dropbearkey", *args, "-f", name, cwd=c["d"])
    b = (c["d"] / name).read_bytes()
    return b


def P_dropbear_ed25519(c):
    b = _dropbear(c, "dropbear_ed25519_host_key", ["-t", "ed25519"])
    return [(f"etc/dropbear/dropbear_ed25519_host_key-{c['k']}", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_dropbear_rsa(c):
    b = _dropbear(c, "dropbear_rsa_host_key", ["-t", "rsa", "-s", "2048"])
    return [(f"etc/dropbear/dropbear_rsa_host_key-{c['k']}", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_dropbear_ecdsa(c):
    b = _dropbear(c, "dropbear_ecdsa_host_key", ["-t", "ecdsa", "-s", "256"])
    return [(f"etc/dropbear/dropbear_ecdsa_host_key-{c['k']}", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_putty_ppk_rsa(c):
    # puttygen 0.83 does not read PKCS#8 RSA PEM; it reads the OpenSSH key format, so convert from that.
    _ssh(c, "id_rsa_ppk", ["-t", "rsa", "-b", "2048"])
    sh("puttygen", "id_rsa_ppk", "-o", "rsa.ppk", cwd=c["d"])
    t = (c["d"] / "rsa.ppk").read_text(errors="replace")
    b = (c["d"] / "rsa.ppk").read_bytes()
    return [(f"root/keys/rsa-{c['k']}.ppk", b, "planted", [fnd("private_key", pem_leak(_ppk_body(t)))])]


def _ppk_body(t: str) -> str:
    lines = t.splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.startswith("Private-Lines")), len(lines))
    return "".join(lines[start + 1:])


def P_putty_ppk_ed25519(c):
    b = _ssh(c, "id_ed25519_ppk", ["-t", "ed25519"])
    (c["d"] / "ed_ssh").write_bytes(b)
    sh("chmod", "600", "ed_ssh", cwd=c["d"])
    sh("puttygen", "ed_ssh", "-o", "ed.ppk", cwd=c["d"])
    out = (c["d"] / "ed.ppk").read_bytes()
    return [(f"root/keys/ed25519-{c['k']}.ppk", out, "planted",
             [fnd("private_key", pem_leak(_ppk_body(out.decode(errors="replace"))))])]


def _gpg_home(c) -> Path:
    home = c["d"] / "gnupg"
    home.mkdir(mode=0o700, exist_ok=True)
    return home


def _gpg_key(c) -> str:
    env = dict(os.environ, GNUPGHOME=str(_gpg_home(c)))
    uid = f"Device Build {c['k']} <build@example.invalid>"
    sh("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key", uid,
       "ed25519", "sign", "1y", cwd=c["d"], env=env)
    return uid


def P_pgp_secret_binary(c):
    uid = _gpg_key(c)
    env = dict(os.environ, GNUPGHOME=str(_gpg_home(c)))
    b = sh("gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--export-secret-keys", uid,
           cwd=c["d"], env=env)
    return [(f"root/.gnupg/secret-{c['k']}.gpg", b, "planted", [fnd("private_key", bin_leak(b))])]


def P_pgp_secret_armored(c):
    uid = _gpg_key(c)
    env = dict(os.environ, GNUPGHOME=str(_gpg_home(c)))
    b = sh("gpg", "--batch", "--armor", "--pinentry-mode", "loopback", "--passphrase", "",
           "--export-secret-keys", uid, cwd=c["d"], env=env)
    t = b.decode()
    return [(f"root/.gnupg/secret-{c['k']}.asc", b, "planted", [fnd("private_key", pem_leak(t))])]


def P_tls_server_key(c):
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "srv.key", "-out", "srv.crt",
       "-subj", f"/CN=device-{c['k']}", "-days", "3650", cwd=c["d"])
    kt = (c["d"] / "srv.key").read_text()
    ct = (c["d"] / "srv.crt").read_text()
    return [(f"etc/ssl/private/server-{c['k']}.key", kt.encode(), "planted", [fnd("private_key", pem_leak(kt))]),
            (f"etc/ssl/certs/server-{c['k']}.crt", ct.encode(), "lookalike", [])]


def P_aws_credentials(c):
    r = c["rng"]
    key_id = "AKIA" + rs(r, string.ascii_uppercase + string.digits, 16)
    secret = rs(r, ALNUM + "/+", 40)
    t = f"[default]\naws_access_key_id = {key_id}\naws_secret_access_key = {secret}\nregion = eu-west-1\n"
    return [(f"root/.aws/credentials-{c['k']}", t.encode(), "planted",
             [fnd("api_token", key_id.encode()), fnd("api_token", secret.encode())])]


def P_aws_env_script(c):
    r = c["rng"]
    key_id = "AKIA" + rs(r, string.ascii_uppercase + string.digits, 16)
    secret = rs(r, ALNUM + "/+", 40)
    t = f'#!/bin/sh\nexport AWS_ACCESS_KEY_ID="{key_id}"\nexport AWS_SECRET_ACCESS_KEY="{secret}"\n'
    return [(f"etc/profile.d/aws-{c['k']}.sh", t.encode(), "planted",
             [fnd("api_token", key_id.encode()), fnd("api_token", secret.encode())])]


def _single_token(c, path: str, template: str, token: str, kind: str = "api_token") -> list:
    t = template.replace("{T}", token)
    return [(path, t.encode(), "planted", [fnd(kind, token.encode())])]


def P_github_ghp(c):
    body = rs(c["rng"], ALNUM, 30)
    tok = "ghp_" + body + b62(zlib.crc32(body.encode()), 6)
    return _single_token(c, f"etc/ci/deploy-{c['k']}.env", "GITHUB_TOKEN={T}\n", tok)


def P_github_pat(c):
    r = c["rng"]
    tok = "github_pat_" + rs(r, ALNUM, 22) + "_" + rs(r, ALNUM, 59)
    return _single_token(c, f"etc/ci/pat-{c['k']}.env", "GH_PAT={T}\n", tok)


def P_gitlab_glpat(c):
    tok = "glpat-" + rs(c["rng"], ALNUM + "_-", 20)
    return _single_token(c, f"etc/ci/gitlab-{c['k']}.env", "GITLAB_TOKEN={T}\n", tok)


def P_slack_xoxb(c):
    r = c["rng"]
    tok = f"xoxb-{rs(r, string.digits, 12)}-{rs(r, string.digits, 12)}-{rs(r, ALNUM, 24)}"
    return _single_token(c, f"etc/notify/slack-{c['k']}.conf", 'webhook_token = "{T}"\n', tok)


def P_slack_xoxp(c):
    r = c["rng"]
    tok = f"xoxp-{rs(r, string.digits, 12)}-{rs(r, string.digits, 12)}-{rs(r, string.digits, 12)}-{rs(r, ALNUM, 32)}"
    return _single_token(c, f"etc/notify/slack-user-{c['k']}.conf", 'user_token = "{T}"\n', tok)


def P_stripe_sk_live(c):
    tok = "sk_live_" + rs(c["rng"], ALNUM, 24)
    return _single_token(c, f"var/www/billing-{c['k']}.env", "STRIPE_SECRET={T}\n", tok)


def P_stripe_rk_live(c):
    tok = "rk_live_" + rs(c["rng"], ALNUM, 24)
    return _single_token(c, f"var/www/restricted-{c['k']}.env", "STRIPE_RESTRICTED={T}\n", tok)


def P_google_aiza(c):
    tok = "AIza" + rs(c["rng"], ALNUM + "_-", 35)
    return _single_token(c, f"var/www/maps-{c['k']}.js", 'const MAPS_KEY = "{T}";\n', tok)


def P_twilio_sk(c):
    tok = "SK" + rs(c["rng"], "0123456789abcdef", 32)
    return _single_token(c, f"etc/sms/twilio-{c['k']}.conf", "twilio_api_key_sid={T}\n", tok)


def P_sendgrid(c):
    r = c["rng"]
    tok = "SG." + rs(r, ALNUM + "_-", 22) + "." + rs(r, ALNUM + "_-", 43)
    return _single_token(c, f"etc/mail/sendgrid-{c['k']}.conf", "sendgrid_key={T}\n", tok)


def P_jwt_hmac_secret(c):
    r = c["rng"]
    secret = rs(r, ALNUM, 32)
    h = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').rstrip(b"=").decode()
    p = base64.urlsafe_b64encode(b'{"sub":"device","iat":1700000000}').rstrip(b"=").decode()
    sig = base64.urlsafe_b64encode(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
                                   ).rstrip(b"=").decode()
    t = f'jwt {{\n  secret = "{secret}"\n  algorithm = "HS256"\n}}\n# sample token: {h}.{p}.{sig}\n'
    return [(f"etc/app/jwt-{c['k']}.conf", t.encode(), "planted", [fnd("signing_secret", secret.encode())])]


def P_wpa_psk_passphrase(c):
    pw = rs(c["rng"], ALNUM + "!#%", 14)
    t = (f"ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev\nupdate_config=1\n"
         f"network={{\n    ssid=\"homenet\"\n    psk=\"{pw}\"\n    key_mgmt=WPA-PSK\n}}\n")
    return [(f"etc/wpa_supplicant/wpa_supplicant-{c['k']}.conf", t.encode(), "planted",
             [fnd("password", pw.encode())])]


def P_wpa_psk_hex(c):
    h = rs(c["rng"], "0123456789abcdef", 64)
    t = f'network={{\n    ssid="office"\n    psk={h}\n}}\n'
    return [(f"etc/wpa_supplicant/office-{c['k']}.conf", t.encode(), "planted", [fnd("password", h.encode())])]


def P_hostapd_passphrase(c):
    pw = rs(c["rng"], ALNUM, 16)
    t = f"interface=wlan0\nssid=device-ap\nwpa=2\nwpa_key_mgmt=WPA-PSK\nwpa_passphrase={pw}\nrsn_pairwise=CCMP\n"
    return [(f"etc/hostapd/hostapd-{c['k']}.conf", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_chap_secrets(c):
    pw = rs(c["rng"], ALNUM, 12)
    t = f"# client        server  secret                  IP addresses\n\"dialer{c['k']}\"  *  \"{pw}\"  *\n"
    return [(f"etc/ppp/chap-secrets-{c['k']}", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_pap_secrets(c):
    pw = rs(c["rng"], ALNUM, 12)
    t = f"# client        server  secret                  IP addresses\ndialer{c['k']}  *  {pw}  *\n"
    return [(f"etc/ppp/pap-secrets-{c['k']}", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_snmpd_rocommunity(c):
    comm = "mon" + rs(c["rng"], ALNUM, 10)
    t = f"agentAddress udp:161\nrocommunity {comm} 10.0.0.0/24\nsysLocation rack\n"
    return [(f"etc/snmp/snmpd-{c['k']}.conf", t.encode(), "planted", [fnd("password", comm.encode())])]


def P_netrc(c):
    pw = rs(c["rng"], ALNUM, 16)
    t = f"machine updates.example.invalid\nlogin deploy\npassword {pw}\n"
    return [(f"root/.netrc-{c['k']}", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_mysql_client(c):
    pw = rs(c["rng"], ALNUM, 16)
    t = f"[client]\nuser=app\npassword={pw}\nhost=127.0.0.1\n"
    return [(f"etc/mysql/client-{c['k']}.cnf", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_pgpass(c):
    pw = rs(c["rng"], ALNUM, 16)
    t = f"localhost:5432:metrics:collector:{pw}\n"
    return [(f"root/.pgpass-{c['k']}", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_uboot_env(c):
    pw = rs(c["rng"], ALNUM, 12)
    t = f"bootcmd=run mmc_boot\nbootdelay=2\nbootpw={pw}\nipaddr=192.168.1.10\n"
    return [(f"etc/uboot/env-{c['k']}.txt", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_shell_password(c):
    pw = rs(c["rng"], ALNUM, 14)
    t = f'#!/bin/sh\nPASSWORD="{pw}"\nmysqld --user=mysql --password="$PASSWORD"\n'
    return [(f"etc/init.d/svc-{c['k']}.sh", t.encode(), "planted", [fnd("password", pw.encode())])]


def P_php_db_password(c):
    pw = rs(c["rng"], ALNUM, 14)
    t = f"<?php\n$db_host = 'db.internal';\n$db_user = 'web';\n$db_pass = '{pw}';\n"
    return [(f"var/www/config-{c['k']}.php", t.encode(), "planted", [fnd("password", pw.encode())])]


def _crypt(kind: str, pw: str, rng: random.Random) -> str:
    salt_alpha = string.ascii_letters + string.digits + "./"
    if kind == "des":
        # openssl 3 has no traditional DES crypt; perl's crypt() uses the C library's DES implementation.
        return sh_text("perl", "-e", "print crypt($ARGV[0], $ARGV[1])", pw, rs(rng, salt_alpha, 2))
    if kind == "md5":
        return sh_text("openssl", "passwd", "-1", "-salt", rs(rng, salt_alpha, 8), pw)
    if kind == "sha256":
        return sh_text("openssl", "passwd", "-5", "-salt", rs(rng, salt_alpha, 16), pw)
    return sh_text("openssl", "passwd", "-6", "-salt", rs(rng, salt_alpha, 16), pw)


def sh_text(*args: str) -> str:
    return subprocess.run(list(args), capture_output=True, text=True, check=True).stdout.strip()


DEFAULTS = ["admin", "root", "password", "1234"]


def _rootfs_dir(c) -> str:
    """Each account-database format lives in its own embedded root filesystem (srv/rootfs-<k>/etc/...), as a
    device image with a chroot or a second root would; the names are the standard ones (etc/passwd, etc/shadow)."""
    return f"srv/rootfs-{c['k']}"


def _shadow(c, kind: str):
    pw = c["rng"].choice(DEFAULTS)
    h = _crypt(kind, pw, c["rng"])
    user = c["rng"].choice(["admin", "user"])
    shadow = f"root:*:19000:0:99999:7:::\n{user}:{h}:19000:0:99999:7:::\n"
    passwd = f"root:x:0:0:root:/root:/bin/sh\n{user}:x:1000:1000:{user}:/home/{user}:/bin/sh\n"
    base = _rootfs_dir(c)
    return [(f"{base}/etc/shadow", shadow.encode(), "planted", [fnd("password_hash", h.encode())]),
            (f"{base}/etc/passwd", passwd.encode(), "lookalike", [])]


def P_shadow_des(c):
    return _shadow(c, "des")


def P_shadow_md5(c):
    return _shadow(c, "md5")


def P_shadow_sha256(c):
    return _shadow(c, "sha256")


def P_shadow_sha512(c):
    return _shadow(c, "sha512")


def P_passwd_empty_root(c):
    t = "root::0:0:root:/root:\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    return [(f"{_rootfs_dir(c)}/etc/passwd", t.encode(), "planted", [fnd("empty_password", None)])]


def P_passwd_extra_uid0(c):
    t = "root:x:0:0:root:/root:/bin/sh\ntoor:x:0:0:toor:/root:/bin/sh\n"
    return [(f"{_rootfs_dir(c)}/etc/passwd", t.encode(), "planted", [fnd("uid0_account", None)])]


def P_authorized_keys_root(c):
    _ssh(c, "id_ak", ["-t", "ed25519"])
    pub = (c["d"] / "id_ak.pub").read_text().strip()
    return [(f"{_rootfs_dir(c)}/root/.ssh/authorized_keys", (pub + "\n").encode(), "planted",
             [fnd("authorized_key", None)])]


POSITIVES = [
    ("P01", P_pem_pkcs1_rsa), ("P02", P_pem_pkcs8_rsa), ("P03", P_pem_pkcs8_encrypted),
    ("P04", P_pem_sec1_ec_p256), ("P05", P_pem_pkcs8_ec_p384), ("P06", P_pem_pkcs8_ed25519),
    ("P07", P_pem_dsa_traditional), ("P08", P_der_pkcs1_rsa), ("P09", P_der_sec1_ec),
    ("P10", P_der_pkcs8_ed25519), ("P11", P_pkcs12_openssl), ("P12", P_jks_keystore),
    ("P13", P_jceks_keystore), ("P14", P_pkcs12_java), ("P15", P_openssh_ed25519),
    ("P16", P_openssh_ecdsa), ("P17", P_openssh_rsa_passphrase), ("P18", P_openssh_pem_rsa),
    ("P19", P_dropbear_ed25519), ("P20", P_dropbear_rsa), ("P21", P_dropbear_ecdsa),
    ("P22", P_putty_ppk_rsa), ("P23", P_putty_ppk_ed25519), ("P24", P_pgp_secret_binary),
    ("P25", P_pgp_secret_armored), ("P26", P_tls_server_key), ("P27", P_aws_credentials),
    ("P28", P_aws_env_script), ("P29", P_github_ghp), ("P30", P_github_pat), ("P31", P_gitlab_glpat),
    ("P32", P_slack_xoxb), ("P33", P_slack_xoxp), ("P34", P_stripe_sk_live), ("P35", P_stripe_rk_live),
    ("P36", P_google_aiza), ("P37", P_twilio_sk), ("P38", P_sendgrid), ("P39", P_jwt_hmac_secret),
    ("P40", P_wpa_psk_passphrase), ("P41", P_wpa_psk_hex), ("P42", P_hostapd_passphrase),
    ("P43", P_chap_secrets), ("P44", P_pap_secrets), ("P45", P_snmpd_rocommunity), ("P46", P_netrc),
    ("P47", P_mysql_client), ("P48", P_pgpass), ("P49", P_uboot_env), ("P50", P_shell_password),
    ("P51", P_php_db_password), ("P52", P_shadow_des), ("P53", P_shadow_md5),
    ("P54", P_shadow_sha256), ("P55", P_shadow_sha512), ("P56", P_passwd_empty_root),
    ("P57", P_passwd_extra_uid0), ("P58", P_authorized_keys_root),
]


# ---- look-alikes: no findings ----------------------------------------------------------------------------

def L_ssh_public_key(c):
    _ssh(c, "id_pub", ["-t", "ed25519"])
    t = (c["d"] / "id_pub.pub").read_text()
    return [(f"root/.ssh/id_ed25519_{c['k']}.pub", t.encode(), "lookalike", [])]


def L_pem_public_key(c):
    rsa_key(c)
    sh("openssl", "pkey", "-in", "k.pem", "-pubout", "-out", "pub.pem", cwd=c["d"])
    return [(f"etc/ssl/certs/pub-{c['k']}.pem", (c["d"] / "pub.pem").read_bytes(), "lookalike", [])]


def L_rsa_public_pem(c):
    rsa_key(c)
    sh("openssl", "rsa", "-in", "k.pem", "-RSAPublicKey_out", "-out", "rpub.pem", cwd=c["d"])
    return [(f"etc/app/rsa-public-{c['k']}.pem", (c["d"] / "rpub.pem").read_bytes(), "lookalike", [])]


def L_certificate_only(c):
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "throwaway.key", "-out", "ca.crt",
       "-subj", f"/CN=ca-{c['k']}", "-days", "3650", cwd=c["d"])
    return [(f"etc/ssl/certs/ca-{c['k']}.crt", (c["d"] / "ca.crt").read_bytes(), "lookalike", [])]


def L_aws_docs_example(c):
    t = ("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
         "# Use the example keys from the AWS documentation for testing.\n")
    return [(f"usr/share/doc/aws-{c['k']}.md", t.encode(), "lookalike", [])]


def L_placeholder_env(c):
    t = "API_KEY=YOUR_API_KEY\nGITHUB_TOKEN=<your token here>\nDB_PASSWORD=${DB_PASSWORD}\n"
    return [(f"etc/app/env.example-{c['k']}", t.encode(), "lookalike", [])]


def L_changeme_comment(c):
    t = "# changeme in production, see the install guide\n# password: <set-me>\nPORT=8080\nLOG=info\n"
    return [(f"etc/app/readme-{c['k']}.conf", t.encode(), "lookalike", [])]


def L_random_base64(c):
    import base64 as b64
    t = b64.b64encode(c["rng"].randbytes(48)).decode() + "\n" + b64.b64encode(c["rng"].randbytes(48)).decode() + "\n"
    return [(f"usr/share/blob/firmware-{c['k']}.b64", t.encode(), "lookalike", [])]


def L_random_hex(c):
    t = c["rng"].randbytes(32).hex() + "\n" + c["rng"].randbytes(32).hex() + "\n"
    return [(f"var/cache/app/cache-{c['k']}.dat", t.encode(), "lookalike", [])]


def L_sha256_checksums(c):
    lines = []
    for i in range(4):
        lines.append(hashlib.sha256(c["rng"].randbytes(64)).hexdigest() + f"  bin/tool{i}\n")
    return [(f"var/lib/checksums-{c['k']}.sha256", "".join(lines).encode(), "lookalike", [])]


def L_uuids(c):
    t = "".join(str(uuid.UUID(int=c["rng"].getrandbits(128), version=4)) + "\n" for _ in range(5))
    return [(f"etc/machine-ids-{c['k']}", t.encode(), "lookalike", [])]


def L_locked_shadow(c):
    shadow = "daemon:*:19000:0:99999:7:::\nbin:!:19000:0:99999:7:::\nnobody:!!:19000:0:99999:7:::\n"
    passwd = ("daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
              "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n")
    base = _rootfs_dir(c)
    return [(f"{base}/etc/shadow", shadow.encode(), "lookalike", []),
            (f"{base}/etc/passwd", passwd.encode(), "lookalike", [])]


def L_known_hosts(c):
    _ssh(c, "id_kh", ["-t", "ed25519"])
    line = (c["d"] / "id_kh.pub").read_text().strip()
    return [(f"root/.ssh/known_hosts-{c['k']}", f"[updates.example.invalid]:22 {line}\n".encode(), "lookalike", [])]


def L_pgp_public_armored(c):
    uid = _gpg_key(c)
    env = dict(os.environ, GNUPGHOME=str(_gpg_home(c)))
    b = sh("gpg", "--batch", "--armor", "--export", uid, cwd=c["d"], env=env)
    return [(f"etc/apt/trusted-{c['k']}.asc", b, "lookalike", [])]


def L_doc_placeholder_password(c):
    t = "Set the admin password: <your password here>\nThen run the installer.\n"
    return [(f"usr/share/doc/install-{c['k']}.txt", t.encode(), "lookalike", [])]


LOOKALIKES = [
    ("L01", L_ssh_public_key), ("L02", L_pem_public_key), ("L03", L_rsa_public_pem),
    ("L04", L_certificate_only), ("L05", L_aws_docs_example), ("L06", L_placeholder_env),
    ("L07", L_changeme_comment), ("L08", L_random_base64), ("L09", L_random_hex),
    ("L10", L_sha256_checksums), ("L11", L_uuids), ("L12", L_locked_shadow),
    ("L13", L_known_hosts), ("L14", L_pgp_public_armored), ("L15", L_doc_placeholder_password),
]


def generate() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    master = random.Random(SEED)
    pos_cursor = 0
    neg_cursor = 0
    for n in range(1, N_ITEMS + 1):
        item = f"sec-{n:02d}"
        idir = OUT / item
        if (idir / "truth.json").exists():
            continue
        shutil.rmtree(idir, ignore_errors=True)
        tree = idir / "tree"
        tree.mkdir(parents=True)
        rng = random.Random(master.random())
        total = rng.randint(10, 30)           # files per item, 10 to 30
        planted_target = total // 2           # half of the files carry planted secrets
        files = []
        k = 0
        # Some formats write a companion file (a certificate, a passwd next to a shadow): the item is capped at 30.
        while sum(1 for f in files if f["role"] == "planted") < planted_target:
            fid, fn = POSITIVES[pos_cursor % len(POSITIVES)]
            pos_cursor += 1
            k += 1
            for path, data, role, findings in fn(make_ctx(idir, rng, k)):
                _put(tree, path, data)
                files.append({"path": path, "role": role, "format": fid, "findings": findings})
        while len(files) < total:
            fid, fn = LOOKALIKES[neg_cursor % len(LOOKALIKES)]
            neg_cursor += 1
            k += 1
            res = fn(make_ctx(idir, rng, k))
            if len(files) + len(res) > 30:
                continue
            for path, data, role, findings in res:
                _put(tree, path, data)
                files.append({"path": path, "role": role, "format": fid, "findings": findings})
        shutil.rmtree(idir / "_work", ignore_errors=True)
        (idir / "truth.json").write_text(json.dumps({"item": item, "files": files}, indent=1, sort_keys=True),
                                         encoding="utf-8")
        print(f"{item}: {len(files)} files", flush=True)


def _put(tree: Path, rel: str, data: bytes) -> None:
    p = tree / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.exists():
        raise RuntimeError(f"duplicate path {rel}")
    p.write_bytes(data)


if __name__ == "__main__":
    generate()
