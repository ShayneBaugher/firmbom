"""Secrets in file contents (firmbom.audit.secrets): token formats, JWTs, signing secrets and configuration passwords.

Every value in this file is invented (Acme) and built to pass its format check; none is a real credential. The
tests also check that no value, and no substring of one, appears in a finding.
"""

import base64
import json

from firmbom.audit import secrets as sec


def _fake(n: int, seed: str = "aB3dE7fG9hJ2kL5mN8pQ1rS4tU6vW0xY") -> str:
    return (seed * (n // len(seed) + 2))[:n]


def _b64url(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _kinds(findings):
    return sorted((f["kind"], f.get("line")) for f in findings)


def _no_value_leaks(findings, values):
    dumped = json.dumps(findings)
    for v in values:
        assert v not in dumped
        assert v[:5] not in dumped


def test_fixed_format_tokens_are_found_with_fingerprints():
    gh = "ghp_" + _fake(36)
    aws = "AKIAQ7XK3MZPB2WLNR5T"
    gl = "glpat-" + _fake(20)
    stripe = "sk_live_" + _fake(24)
    google = "AIza" + _fake(35)
    slack = "xoxb-1234567890-1234567890123-" + _fake(24)
    jwt = ".".join([_b64url({"alg": "HS256", "typ": "JWT"}), _b64url({"sub": "acme-user"}), _fake(43)])
    aws_secret = _fake(39) + "/"  # the secret half of the key pair (an access key id alone is not reported)
    text = "\n".join([f"gh={gh}", f"id={aws}", f'aws_secret_access_key = "{aws_secret}"', f"gitlab {gl}",
                      f"stripe {stripe}", f"g {google}", slack, f"Authorization: Bearer {jwt}"])
    out = sec.scan_content(text.encode(), "app.env")
    descs = sorted(f["description"] for f in out)
    assert descs == sorted(["GitHub token", "AWS access key id", "AWS secret access key",
                            "GitLab personal access token", "Stripe secret key", "Google API key", "Slack token",
                            "JSON Web Token"])
    assert all(f["kind"] == "api_token" and len(f["fingerprint"]) == 12 for f in out)
    _no_value_leaks(out, [gh, aws, gl, stripe, google, slack, jwt, aws_secret])


def test_access_key_id_without_secret_is_not_reported():
    out = sec.scan_content(b"AKIAQ7XK3MZPB2WLNR5T\n", "notes.txt")
    assert out == []


def test_example_tokens_and_fake_jwt_headers_are_not_reported():
    example = "AKIAIOSFODNN7EXAMPLE"
    not_jwt = "eyJabcdefgh.eyJabcdefgh.abcdefghij"  # header does not decode to a JSON object with alg
    out = sec.scan_content(f"{example}\n{not_jwt}\n".encode(), "readme.txt")
    assert out == []


def test_binary_file_gives_tokens_but_no_config_findings():
    gh = "ghp_" + _fake(36)
    blob = b"\x00\x01\x02" + gh.encode() + b"\x00" + b"password=Acme-Bin-Pass-1\x00"
    out = sec.scan_content(blob, "firmware.bin")
    assert [f["description"] for f in out] == ["GitHub token"]
    assert "offset" not in out[0] and out[0]["line"] == 1


def test_jwt_signing_secret_next_to_jwt_configuration():
    text = "jwt_algorithm=HS256\nJWT_SECRET=acme-signing-9f\n"
    out = sec.scan_content(text.encode(), "api.conf")
    assert _kinds(out) == [("signing_secret", 2)]
    _no_value_leaks(out, ["acme-signing-9f"])
    # without JWT context the same key is an ordinary password
    assert [f["kind"] for f in sec.scan_content(b"JWT_SECRET=acme-signing-9f\n", "api.conf")] == ["signing_secret"]
    assert [f["kind"] for f in sec.scan_content(b"SESSION_SECRET=acme-session-9f\n", "api.conf")] == ["password"]


def test_generic_secret_without_jwt_context_is_a_password():
    out = sec.scan_content(b"client_secret = Acme-Client-7\n", "app.conf")
    assert [f["kind"] for f in out] == ["password"]


def test_wireless_and_hotspot_passwords():
    text = ("wpa_passphrase=AcmeHotspot2024\n"
            "psk=\"Acme-Wifi-Pass-77\"\n"
            "DB_PASSWORD=Acme!Db#2024x\n"
            "export API_TOKEN='acme-api-token-0001'\n")
    out = sec.scan_content(text.encode(), "hostapd.conf")
    assert _kinds(out) == [("api_token", 4), ("password", 1), ("password", 2), ("password", 3)]
    _no_value_leaks(out, ["AcmeHotspot2024", "Acme-Wifi-Pass-77", "Acme!Db#2024x", "acme-api-token-0001"])


def test_yaml_json_xml_and_uci_forms():
    yaml = b"db:\n  password: \"s3cret-Acme\"\n"
    jsn = b'{"smtp_password": "Acme-Mail-55"}\n'
    xml = b"<config><api_token>acme-xml-token-0042</api_token></config>\n"
    uci = b"config wifi-iface 'wifinet0'\n\toption key 'AcmeWpaKey-55'\n"
    for name, data, kind in (("app.yml", yaml, "password"), ("app.json", jsn, "password"),
                             ("app.xml", xml, "api_token"), ("wireless", uci, "password")):
        out = sec.scan_content(data, name)
        assert [f["kind"] for f in out] == [kind], name
        _no_value_leaks(out, ["s3cret-Acme", "Acme-Mail-55", "acme-xml-token-0042", "AcmeWpaKey-55"])


def test_placeholders_and_references_are_skipped():
    text = ("password=${DB_PASS}\n"
            "password=<password>\n"
            "password=****\n"
            "password=password\n"
            "password=\n"
            "password=$6$acme$hashhashhash\n"
            "password_file=/etc/acme/pass.txt\n"
            "password=%s\n"
            "password=xxxxxxxx\n"
            "# password=Acme-Commented-1\n")
    assert sec.scan_content(text.encode(), "app.conf") == []


def test_validation_schema_types_are_not_values():
    """OpenWrt's init scripts list option types for uci_load_validate: 'PasswordAuth:bool:1' is a schema."""
    text = ("validate_section_acmed()\n{\n\tuci_load_validate acmed acmed \"$1\" \"$2\" \\\n"
            "\t\t'PasswordAuth:bool:1' \\\n\t\t'RootPasswordAuth:bool:1' \\\n\t\t'admin_password:string' \\\n"
            "\t\t'api_token:or(string,file)'\n}\n")
    assert sec.scan_content(text.encode(), "acmed") == []
    assert [f["kind"] for f in sec.scan_content(b"admin_password: Acme-Strong-Pw9\n", "app.yml")] == ["password"]


def test_preset_default_passwords_are_reported_as_defaults():
    text = "admin_password=changeme\nwpa_passphrase=12345678\nDB_PASSWORD=Acme-Strong-Pw9\n# password=admin\n"
    out = sec.scan_content(text.encode(), "acme.conf")
    assert _kinds(out) == [("password", 1), ("password", 2), ("password", 3)]
    defaults = [f["line"] for f in out if f.get("default")]
    assert defaults == [1, 2]
    assert all("well-known default" in f["description"] for f in out if f.get("default"))
    assert "default" not in out[2]["description"]
    _no_value_leaks(out, ["changeme", "12345678", "Acme-Strong-Pw9"])


def test_netrc_and_ppp_secrets():
    netrc = b"machine acme.example.test login acme password Acme-Net-Pw1\n"
    ppp = b'"acme-user" * "Acme-Ppp-Pw9" *\n'
    out = sec.scan_content(netrc, ".netrc") + sec.scan_content(ppp, "chap-secrets")
    assert [f["kind"] for f in out] == ["password", "password"]
    _no_value_leaks(out, ["Acme-Net-Pw1", "Acme-Ppp-Pw9"])


def test_content_shaped_formats_without_file_names():
    # pgpass, snmpd, rsyncd and PPP entries are recognised by their shape, not by the name of the file
    pgpass = b"db.acme.test:5432:billing:acme:Acme-Pg-Pw1\n"
    snmpd = (b"rocommunity Acme-Ro-Comm\nrwcommunity6 Acme-Rw-Comm\ncreateUser acme SHA Acme-Auth-1 AES Acme-Priv-2\n"
             b"com2sec local localhost Acme-Com2-3\n")
    rsync = b"backup:Acme-Rsync-9\n"
    for name, data, n in (("notes", pgpass, 1), ("conf", snmpd, 5), ("x.secrets", rsync, 1)):
        out = sec.scan_content(data, name)
        assert len(out) == n and all(f["kind"] == "password" for f in out), name
        _no_value_leaks(out, ["Acme-Pg-Pw1", "Acme-Ro-Comm", "Acme-Auth-1", "Acme-Priv-2", "Acme-Com2-3",
                              "Acme-Rsync-9", "Acme-Rw-Comm"])


def test_account_databases_and_address_tables_are_not_secrets():
    passwd = b"root:x:0:0:root:/root:/bin/sh\ndaemon:*:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    hosts = b"10.0.0.1 router.acme.test router\n10.0.0.2 nas.acme.test nas\n"
    known = b"[acme.example.test]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcmVAcmVAcmVAcmVAcmVAcmVAcmVAcmVAcmVAcmVA\n"
    assert sec.scan_content(passwd, "passwd") == []
    assert sec.scan_content(hosts, "hosts") == []
    assert sec.scan_content(known, "known_hosts") == []


def test_jwt_in_a_comment_is_an_example():
    jwt = ".".join([_b64url({"alg": "HS256"}), _b64url({"sub": "acme"}), _fake(43)])
    assert sec.scan_content(f"# example: {jwt}\n".encode(), "app.conf") == []
    assert [f["description"] for f in sec.scan_content(f"token={jwt}\n".encode(), "app.conf")] == ["JSON Web Token"]


def test_certificates_are_never_secrets():
    pem = ("-----BEGIN CERTIFICATE-----\n" + _fake(64 * 12) + "\n-----END CERTIFICATE-----\n")
    assert sec.scan_content(pem.encode(), "ca.crt") == []


def test_value_rules():
    assert sec.value_ok("Acme-Wifi-77", "psk", "password")
    assert not sec.value_ok("abc", "psk", "password")  # under four characters
    assert sec.value_ok("changeme", "password", "password")  # a preset default is a finding
    assert not sec.value_ok("changeme", "api_key", "api_token")
    assert not sec.value_ok("password", "password", "password")  # the key echoed: a template
    assert not sec.value_ok("your_password", "password", "password")
    assert not sec.value_ok("https://acme.example.test/x", "password", "password")
    assert not sec.value_ok("/etc/acme/key", "token", "api_token")
    assert sec.value_ok("acmeacmeacmeacme1", "api_key", "api_token")
    assert not sec.value_ok("aaaaaaaaaaaaaaaaaaaa", "api_key", "api_token")  # one class
    assert not sec.value_ok("acmeacme", "api_key", "api_token")  # shorter than sixteen


def test_overview_maps_findings_to_every_path_of_a_content_group():
    class Node:
        def __init__(self, path, size):
            self.path, self.size = path, size

    body = b"password=Acme-Group-Pw1\n"

    class View:
        def unique_leaf_files(self):
            return {"sha1": [Node("fw.bin/rootfs/etc/app.conf", len(body)),
                             Node("fw.bin/rootfs/backup/app.conf", len(body))]}

        def read(self, node, n):
            return body[:n]

    out = sec.overview(View())
    assert [f["path"] for f in out["findings"]] == ["fw.bin/rootfs/backup/app.conf", "fw.bin/rootfs/etc/app.conf"]
    assert out["summary"]["files_scanned"] == 1 and out["summary"]["by_kind"] == {"password": 2}
    _no_value_leaks(out["findings"], ["Acme-Group-Pw1"])


def test_overview_reports_partial_scans():
    class Node:
        def __init__(self, path, size):
            self.path, self.size = path, size

    class View:
        def unique_leaf_files(self):
            return {"s": [Node("big.log", sec.SCAN_BYTES + 10)]}

        def read(self, node, n):
            return b"line\n" * 4

    out = sec.overview(View())
    assert out["summary"]["files_partly_scanned"] == 1 and out["findings"] == []
