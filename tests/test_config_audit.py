"""Insecure configuration rules: each rule has a positive and a negative case. Inputs are built at run time
from invented ("Acme") names; nothing is read from disk or from a real firmware image."""

from __future__ import annotations

import json

import pytest

from firmbom.audit.config_audit import RULES, audit
from firmbom.model import Node

ROOT = "fw.bin/rootfs"


class FakeView:
    """The part of ScanView that audit() uses: nodes, and read() of a regular file's content."""

    def __init__(self, files: dict[str, str], links: dict[str, str] | None = None):
        self.nodes: list[Node] = []
        self._data: dict[str, bytes] = {}
        for i, (rel, text) in enumerate(files.items()):
            sha = f"sha{i:04d}"
            self._data[sha] = text.encode()
            self.nodes.append(Node(id=i, path=ROOT + rel, kind="file", parent=None, sha256=sha, rel=rel,
                                   size=len(text)))
        for j, (rel, target) in enumerate(sorted((links or {}).items())):
            self.nodes.append(Node(id=10000 + j, path=ROOT + rel, kind="symlink", parent=None, rel=rel,
                                   link_target=target))

    def read(self, node, n=None, offset=0):
        return self._data[node.sha256][:n]


def _run(files: dict[str, str] | None = None, links: dict[str, str] | None = None) -> dict:
    return audit(FakeView(files or {}, links))


def _rules(files=None, links=None) -> set[str]:
    return {f["rule"] for f in _run(files, links)["configuration"]["findings"]}


# (rule id, files, links) that must raise the rule
POSITIVE = [
    ("CFG-NET-001", {}, {"/etc/rc.d/S50telnetd": "../init.d/telnetd"}),
    ("CFG-NET-002", {}, {"/etc/rc5.d/S10rlogind": "../init.d/rlogind"}),
    ("CFG-NET-003", {"/etc/inetd.conf": "shell stream tcp nowait root /usr/sbin/rshd rshd\n"}, {}),
    ("CFG-NET-004", {"/etc/xinetd.d/tftp": "service tftp\n{\n\tsocket_type = dgram\n\tdisable = no\n}\n"}, {}),
    ("CFG-NET-005", {}, {"/etc/systemd/system/multi-user.target.wants/vsftpd.service": "/lib/systemd/system/vsftpd.service"}),
    ("CFG-NET-006", {"/etc/inittab": "::sysinit:/etc/init.d/rcS\n::respawn:/usr/sbin/miniupnpd -f /etc/miniupnpd.conf\n"}, {}),
    ("CFG-NET-007", {"/etc/config/upnpd": "config upnpd 'config'\n\toption enabled '1'\n"}, {}),
    ("CFG-NET-008", {"/etc/miniupnpd.conf": "ext_ifname=wan0\nsecure_mode=no\n"}, {}),
    ("CFG-SSH-001", {"/etc/ssh/sshd_config": "Port 22\nPermitRootLogin yes\n"}, {}),
    ("CFG-SSH-002", {"/etc/ssh/sshd_config": "PermitEmptyPasswords yes\n"}, {}),
    ("CFG-SSH-003", {"/etc/ssh/sshd_config": "Protocol 2,1\n"}, {}),
    ("CFG-SSH-004", {"/etc/config/dropbear": "config dropbear 'main'\n\toption PasswordAuth 'on'\n"
                                            "\toption RootPasswordAuth 'on'\n"}, {}),
    ("CFG-PKG-001", {"/etc/opkg.conf": "dest root /\nlists_dir ext /var/opkg-lists\n"}, {}),
    ("CFG-PKG-002", {"/etc/apt/sources.list": "deb [trusted=yes] http://repo.acme.example stable main\n"}, {}),
    ("CFG-PKG-003", {"/etc/apt/apt.conf.d/99acme": 'APT::Get::AllowUnauthenticated "true";\n'}, {}),
    ("CFG-PKG-004", {"/etc/yum.repos.d/acme.repo": "[acme]\nbaseurl=http://repo.acme.example\ngpgcheck=0\n"}, {}),
    ("CFG-WIFI-001", {"/etc/config/wireless": "config wifi-iface 'default'\n\toption mode 'ap'\n"
                                             "\toption encryption 'none'\n"}, {}),
    ("CFG-WIFI-002", {"/etc/config/wireless": "config wifi-iface 'default'\n\toption encryption 'wep-open'\n"}, {}),
    ("CFG-WIFI-003", {"/etc/hostapd.conf": "interface=wlan0\nssid=acme\nwpa=0\n"}, {}),
    ("CFG-WIFI-004", {"/etc/hostapd.conf": "interface=wlan0\nssid=acme\nwep_key0=ACMEKEY123\n"}, {}),
    ("CWE-78-LUA-FORMVALUE", {"/usr/lib/lua/luci/controller/acme.lua":
                              "module(\"luci.controller.acme\", package.seeall)\n\n"
                              "function action_ping()\n"
                              "\tlocal host = luci.http.formvalue(\"host\")\n"
                              "\tluci.sys.exec(\"ping -c1 \" .. host)\nend\n"}, {}),
    ("CWE-78-PHP-SUPERGLOBAL", {"/www/ping.php": "<?php\nfunction ping() {\n"
                                                 "  $host = $_GET['host'];\n"
                                                 "  system(\"ping -c1 \" . $host);\n}\n"}, {}),
    ("CWE-78-CGI-QUERYSTRING", {"/www/cgi-bin/run": "#!/bin/sh\necho 'Content-type: text/plain'\necho\n"
                                                    "eval $QUERY_STRING\n"}, {}),
]

# (rule id, files, links) that must not raise the rule
NEGATIVE = [
    ("CFG-NET-001", {}, {"/etc/rc.d/K50telnetd": "../init.d/telnetd"}),
    ("CFG-NET-002", {}, {"/etc/rc5.d/S10sshd": "../init.d/sshd"}),
    ("CFG-NET-003", {"/etc/inetd.conf": "#shell stream tcp nowait root /usr/sbin/rshd rshd\n"}, {}),
    ("CFG-NET-004", {"/etc/xinetd.d/tftp": "service tftp\n{\n\tdisable = yes\n}\n"}, {}),
    ("CFG-NET-005", {}, {"/etc/systemd/system/multi-user.target.wants/sshd.service": "/lib/systemd/system/sshd.service"}),
    ("CFG-NET-006", {"/etc/inittab": "::respawn:/sbin/getty 115200 console\n"}, {}),
    ("CFG-NET-007", {"/etc/config/upnpd": "config upnpd 'config'\n\toption enabled '0'\n"}, {}),
    ("CFG-NET-008", {"/etc/miniupnpd.conf": "secure_mode=yes\n"}, {}),
    ("CFG-SSH-001", {"/etc/ssh/sshd_config": "PermitRootLogin prohibit-password\n"}, {}),
    ("CFG-SSH-002", {"/etc/ssh/sshd_config": "PermitEmptyPasswords no\n"}, {}),
    ("CFG-SSH-003", {"/etc/ssh/sshd_config": "Protocol 2\n"}, {}),
    ("CFG-SSH-004", {"/etc/config/dropbear": "config dropbear 'main'\n\toption PasswordAuth 'on'\n"
                                            "\toption RootPasswordAuth 'off'\n"}, {}),
    ("CFG-PKG-001", {"/etc/opkg.conf": "dest root /\noption check_signature 1\n"}, {}),
    ("CFG-PKG-002", {"/etc/apt/sources.list": "deb [arch=armhf] http://repo.acme.example stable main\n"}, {}),
    ("CFG-PKG-003", {"/etc/apt/apt.conf.d/99acme": 'APT::Get::AllowUnauthenticated "false";\n'}, {}),
    ("CFG-PKG-004", {"/etc/yum.repos.d/acme.repo": "[acme]\ngpgcheck=1\nrepo_gpgcheck=0\n"}, {}),
    ("CFG-WIFI-001", {"/etc/config/wireless": "config wifi-iface 'default'\n\toption disabled '1'\n"
                                             "\toption encryption 'none'\n"}, {}),
    ("CFG-WIFI-002", {"/etc/config/wireless": "config wifi-iface 'default'\n\toption encryption 'psk2'\n"}, {}),
    ("CFG-WIFI-003", {"/etc/hostapd.conf": "interface=wlan0\nwpa=2\n"}, {}),
    ("CFG-WIFI-004", {"/etc/hostapd.conf": "interface=wlan0\nwpa=2\n"}, {}),
    ("CWE-78-LUA-FORMVALUE", {"/usr/lib/lua/luci/controller/acme.lua":
                              "function action_ping()\n"
                              "\tlocal host = luci.http.formvalue(\"host\")\n"
                              "\tluci.sys.exec(\"ping -c1 \" .. util.shellquote(host))\nend\n\n"
                              "function action_status()\n\tluci.sys.exec(\"uptime\")\nend\n"}, {}),
    ("CWE-78-PHP-SUPERGLOBAL", {"/www/ping.php": "<?php\nfunction ping() {\n"
                                                 "  $host = $_GET['host'];\n"
                                                 "  system(\"ping -c1 \" . escapeshellarg($host));\n}\n"
                                                 "function uptime() {\n  system('uptime');\n}\n"}, {}),
    ("CWE-78-CGI-QUERYSTRING", {"/www/cgi-bin/run": "#!/bin/sh\necho \"$QUERY_STRING\"\n"}, {}),
]


@pytest.mark.parametrize("rule, files, links", POSITIVE, ids=[p[0] for p in POSITIVE])
def test_rule_fires_on_insecure_setting(rule, files, links):
    assert rule in _rules(files, links)


@pytest.mark.parametrize("rule, files, links", NEGATIVE, ids=[n[0] for n in NEGATIVE])
def test_rule_quiet_on_secure_setting(rule, files, links):
    assert rule not in _rules(files, links)


def test_every_rule_has_a_positive_and_a_negative_case():
    ids = {r["id"] for r in RULES}
    assert {p[0] for p in POSITIVE} == ids
    assert {n[0] for n in NEGATIVE} == ids


def test_rule_table_entries_cite_a_source_and_a_severity():
    for r in RULES:
        assert r["reference"] and r["severity"] in ("low", "medium", "high"), r["id"]


def test_wep_key_is_never_printed():
    out = json.dumps(_run({"/etc/hostapd.conf": "interface=wlan0\nwep_key0=ACMEKEY123\n"}))
    assert "ACMEKEY123" not in out and "<redacted>" in out


def test_web_flow_is_a_weakness_record_with_cwe():
    (case,) = [p for p in POSITIVE if p[0] == "CWE-78-LUA-FORMVALUE"]
    run = _run(case[1])
    (w,) = run["weaknesses"]["findings"]
    assert w["cwe"] == "CWE-78" and w["path"].endswith("controller/acme.lua") and w["line"] == 5


def test_lua_taint_does_not_cross_functions():
    text = ("function action_a()\n\tlocal host = luci.http.formvalue(\"host\")\nend\n\n"
            "function action_b()\n\tluci.sys.exec(\"ping \" .. host)\nend\n")
    assert "CWE-78-LUA-FORMVALUE" not in _rules({"/usr/lib/lua/luci/controller/acme.lua": text})


def test_sshd_first_occurrence_wins_and_match_blocks_are_ignored():
    text = "PermitRootLogin no\nPermitRootLogin yes\n"
    assert "CFG-SSH-001" not in _rules({"/etc/ssh/sshd_config": text})
    text = "Match User acme\n\tPermitRootLogin yes\n"
    assert "CFG-SSH-001" not in _rules({"/etc/ssh/sshd_config": text})


def test_inetd_comment_and_short_lines_are_not_services():
    assert _rules({"/etc/inetd.conf": "tftp dgram udp wait nobody /usr/sbin/tftpd\n"}) == {"CFG-NET-004"}
    assert _rules({"/etc/inetd.conf": "# telnet stream tcp nowait root /usr/sbin/telnetd\n"}) == set()


def test_findings_are_sorted_and_deterministic():
    files = {"/etc/ssh/sshd_config": "PermitRootLogin yes\nPermitEmptyPasswords yes\n",
             "/etc/config/wireless": "config wifi-iface 'a'\n\toption encryption 'none'\n"}
    links = {"/etc/rc.d/S50telnetd": "../init.d/telnetd", "/etc/rc5.d/S10rlogind": "../init.d/rlogind"}
    first = json.dumps(_run(files, links), sort_keys=False)
    assert first == json.dumps(_run(files, links), sort_keys=False)
    paths = [f["path"] for f in _run(files, links)["configuration"]["findings"]]
    assert paths == sorted(paths)


def test_finding_shape_and_no_timestamps():
    (f,) = _run({"/etc/ssh/sshd_config": "PermitRootLogin yes\n"})["configuration"]["findings"]
    assert set(f) == {"rule", "path", "severity", "title", "detail", "evidence", "reference"}
    assert f["path"] == ROOT + "/etc/ssh/sshd_config" and f["detail"].startswith("line 1:")
    assert f["evidence"] == "PermitRootLogin yes"


def test_no_findings_on_an_empty_image():
    run = _run({})
    assert run["configuration"] == {"rules": len(RULES), "findings": []}
    assert run["weaknesses"]["findings"] == [] and run["weaknesses"]["unsafe_api"] == []
    assert run["weaknesses"]["analysis"]["binaries_examined"] == 0
