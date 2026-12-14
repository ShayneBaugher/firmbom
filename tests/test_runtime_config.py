"""Configured layer: reading shipped configuration, and "not affected as configured"."""

import json
import lzma
from pathlib import Path

from firmbom.analyze.detectors.runtime_config import parse_dnsmasq, parse_sshd, parse_uci, root_configs
from firmbom.applic.checks import runtime_config
from firmbom.applic.model import Facts
from firmbom.vulns.db import build, open_db
from firmbom.vulns.match import Subject
from firmbom.applic import match_all

SSHD = '''# acme sshd
Port 22
X11Forwarding no
x11forwarding yes
LoginGraceTime=0
Include /etc/ssh/sshd_config.d/*.conf
Match User acme
  AuthorizedKeysCommand /usr/bin/acme-keys
Match all
PermitRootLogin no
'''


def test_parsers():
    v, cond, opened = parse_sshd(SSHD, lambda pat: ["PasswordAuthentication no\nPort 2222\n"])
    assert v["x11forwarding"] == ["no"] and v["port"] == ["22"]  # the first value wins, as in sshd
    assert v["logingracetime"] == ["0"] and v["passwordauthentication"] == ["no"] and v["permitrootlogin"] == ["no"]
    assert cond == ["authorizedkeyscommand"] and opened is False
    assert parse_sshd(SSHD, lambda pat: None)[2] is True  # an Include that cannot be read: the file is open
    v, opened = parse_dnsmasq("# x\ndomain-needed\ndnssec\nserver=192.0.2.1\nserver=192.0.2.2  # two\nbad line here\n")
    assert v == {"domain-needed": [""], "dnssec": [""], "server": ["192.0.2.1", "192.0.2.2"]} and opened is False
    assert parse_dnsmasq("conf-dir=/etc/dnsmasq.d\n")[1] is True
    u = parse_uci("config dnsmasq\n\toption dnssec '1'\n\tlist server \"192.0.2.1\"\n\nconfig dhcp 'lan'\n\toption start 100\n", "dhcp")
    assert u["dhcp.dnsmasq.dnssec"] == ["1"] and u["dhcp.dnsmasq.server"] == ["192.0.2.1"] and u["dhcp.dhcp.start"] == ["100"]


class _Node:
    def __init__(self, path):
        self.path, self.kind = "img/root" + path, "file"


class _Root:
    def __init__(self, files):
        self.files = files

    def listdir(self, path):
        names = sorted({p[len(path) + 1:].split("/")[0] for p in self.files if p.startswith(path + "/")})
        if not names:
            raise FileNotFoundError(path)
        return names

    def text(self, path, limit=None):
        return self.files.get(path)

    def get(self, path, follow=True):
        return _Node(path) if path in self.files else None


def test_configs_of_a_filesystem():
    root = _Root({"/etc/ssh/sshd_config": SSHD, "/etc/ssh/sshd_config.d/10-acme.conf": "UsePAM yes\n",
                  "/etc/dnsmasq.conf": "dnssec\n", "/etc/config/dhcp": "config dnsmasq\n\toption dnssec '0'\n",
                  "/etc/config/readme.txt": "not uci\n"})
    by = {c["file"]: c for c in root_configs(root)}
    assert by["/etc/ssh/sshd_config"]["family"] == "sshd" and by["/etc/ssh/sshd_config"]["values"]["usepam"] == ["yes"]
    assert by["/etc/ssh/sshd_config"]["path"] == "img/root/etc/ssh/sshd_config" and by["/etc/ssh/sshd_config"]["open"] is False
    assert by["/etc/dnsmasq.conf"]["values"] == {"dnssec": [""]}
    assert by["/etc/config/dhcp"]["values"]["dhcp.dnsmasq.dnssec"] == ["0"] and "/etc/config/readme.txt" not in by


def test_rules_file_is_well_formed():
    runtime_config.load.cache_clear()
    rules = runtime_config.load()
    assert "CVE-2024-6387" in rules
    for cve, r in rules.items():
        assert cve.startswith("CVE-") and r["products"] and r["feature"] and r["basis"] and r["reviewed"], cve
        for s in r["sources"]:
            assert s["family"] in ("sshd", "dnsmasq", "uci") and s["key"] == s["key"].lower() or s["family"] == "uci", cve
            assert ("on" in s) != ("off" in s) and "default" in s, cve


RULES = {
    "CVE-2099-6001": {"products": ["acmessh"], "feature": "X11 forwarding", "basis": "reviewed",
                      "sources": [{"family": "sshd", "key": "x11forwarding", "on": ["yes"], "default": "no"}]},
    "CVE-2099-6002": {"products": ["acmessh"], "feature": "the grace timer", "basis": "reviewed",
                      "sources": [{"family": "sshd", "key": "logingracetime", "off": ["0"], "default": "120"}]},
    "CVE-2099-6003": {"products": ["acmessh"], "feature": "a key helper", "basis": "reviewed",
                      "sources": [{"family": "sshd", "key": "authorizedkeyscommand", "off": ["none"], "default": "none"}]},
    "CVE-2099-6004": {"products": ["acmessh"], "feature": "DNSSEC", "basis": "reviewed", "flags": ["--dnssec"],
                      "sources": [{"family": "dnsmasq", "key": "dnssec", "on": ["*"], "default": None},
                                  {"family": "uci", "key": "dhcp.dnsmasq.dnssec", "on": ["1"], "default": "0"}]},
}


def _db(tmp_path: Path):
    def item(cid):
        return {"id": cid, "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "acme"}],
                "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.8, "baseSeverity": "HIGH"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True,
                                                             "criteria": "cpe:2.3:a:acme:acmessh:*:*:*:*:*:*:*:*",
                                                             "versionEndExcluding": "2.0"}]}]}]}
    nvd = tmp_path / "nvd.json.xz"
    with lzma.open(nvd, "wt", encoding="utf-8") as f:
        json.dump({"cve_items": [item(f"CVE-2099-600{i}") for i in range(1, 6)]}, f)
    db = tmp_path / "v.sqlite"
    build(db, nvd=[nvd])
    return open_db(db)


SUBS = [Subject("s", "acmessh", "1.0", None, "cpe:2.3:a:acme:acmessh:1.0:*:*:*:*:*:*:*")]


def test_configured_layer(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(runtime_config, "load", lambda: RULES)
    con = _db(tmp_path)

    def run(configs, services=(), trust=False):
        f = Facts()
        f.configs = list(configs)
        f.services = list(services)
        f.component_files = {"s": ["img/usr/sbin/acmesshd"]}
        r = match_all(con, SUBS, applicability="all", facts=f, trust_configured=trust)
        return {x["id"]: next((s for s in x.get("applicability", []) if s["check"] == "runtime-config"), None)
                for x in r["findings"]}, r

    v, cond, opened = parse_sshd(SSHD, lambda pat: [])
    sshd = {"family": "sshd", "path": "img/etc/ssh/sshd_config", "file": "/etc/ssh/sshd_config", "values": v,
            "conditional": cond, "open": opened}
    st, r = run([sshd])
    one = st["CVE-2099-6001"]
    assert one["result"] == "does_not_apply" and one["layer"] == "configured" and one["justification"] == "requires_configuration"
    assert "as shipped it is off: /etc/ssh/sshd_config sets x11forwarding no" in one["detail"]
    assert st["CVE-2099-6002"]["result"] == "does_not_apply"   # LoginGraceTime 0
    assert st["CVE-2099-6003"]["result"] == "unknown" and "conditional block" in st["CVE-2099-6003"]["detail"]
    assert st["CVE-2099-6004"]["result"] == "unknown" and "no configuration" in st["CVE-2099-6004"]["detail"]
    assert st["CVE-2099-6005"] is None
    # noted, not counted: a device owner can change configuration
    assert r["summary"]["not_affected"] == 0 and r["summary"]["applicability"]["ruled_out"] == {"runtime-config": 2}
    assert all("analysis" not in x for x in r["findings"])
    # counted on request
    _, r = run([sshd], trust=True)
    assert r["summary"]["not_affected"] == 2
    by = {x["id"]: x for x in r["findings"]}
    assert by["CVE-2099-6001"]["analysis"]["justification"] == "requires_configuration"

    # defaults: a file that says nothing
    bare = dict(sshd, values={}, conditional=[])
    st, _ = run([bare])
    assert st["CVE-2099-6001"]["result"] == "does_not_apply" and "(default no)" in st["CVE-2099-6001"]["detail"]
    assert st["CVE-2099-6002"]["result"] == "applies"            # the timer is on by default
    assert st["CVE-2099-6003"]["result"] == "does_not_apply"
    # an Include that was not read could set anything
    st, _ = run([dict(bare, open=True)])
    assert st["CVE-2099-6001"]["result"] == "unknown"
    # two copies of the file (two root filesystems): one switches it on
    st, _ = run([bare, dict(bare, path="img2/etc/ssh/sshd_config", values={"x11forwarding": ["yes"]})])
    assert st["CVE-2099-6001"]["result"] == "applies"

    # two places a setting can live: the feature is off only when both say so
    dm = {"family": "dnsmasq", "path": "img/etc/dnsmasq.conf", "file": "/etc/dnsmasq.conf", "values": {}, "conditional": [], "open": False}
    uci = {"family": "uci", "path": "img/etc/config/dhcp", "file": "/etc/config/dhcp", "values": {"dhcp.dnsmasq": [""]},
           "conditional": [], "open": False}
    assert run([dm, uci])[0]["CVE-2099-6004"]["result"] == "does_not_apply"
    assert run([dm, dict(uci, values={"dhcp.dnsmasq.dnssec": ["1"]})])[0]["CVE-2099-6004"]["result"] == "applies"
    assert run([dict(dm, values={"dnssec": [""]}), uci])[0]["CVE-2099-6004"]["result"] == "applies"
    # the command line can switch it on as well
    svc = {"name": "acme", "kind": "systemd", "unit": "/lib/systemd/system/acme.service", "enabled": True,
           "files": ["img/usr/sbin/acmesshd"], "listen": [], "options": ["--dnssec", "--keep-in-foreground"]}
    st, _ = run([dm], [svc])
    assert st["CVE-2099-6004"]["result"] == "applies" and "starts it with --dnssec" in st["CVE-2099-6004"]["detail"]
    script = dict(svc, kind="sysv", unit="/etc/init.d/acme")
    assert run([dm], [script])[0]["CVE-2099-6004"]["result"] == "unknown"       # a script may or may not pass it
    assert run([dm, uci], [dict(script, kind="procd")])[0]["CVE-2099-6004"]["result"] == "does_not_apply"  # UCI decides
    other = dict(svc, files=["img/usr/sbin/other"])
    assert run([dm], [other])[0]["CVE-2099-6004"]["result"] == "does_not_apply"  # another program's option
