"""Insecure configuration in the image's files, judged against public guidance.

Findings go to scan.json ``configuration`` ({"rules": <rules evaluated>, "findings": [...]}), each with the rule id,
the file (``path``), severity, title, detail, the offending line or setting (``evidence``, trimmed) and the public
``reference`` the rule is judged against. The web-UI command flows (CWE-78) also go to ``weaknesses``
({"findings": [{"path", "cwe", "rule", "line", "title"}]}).

Rules are rows of RULES: an id, a severity, a title, a reference and the check that reads the file. A rule reports
only a setting the file states; a missing directive is not judged (each check says what it needs). Services are
found from start-up entries (rc S-links, systemd *.wants links, xinetd, inetd.conf, inittab) and reported where
they are enabled. Web flows are the same statement or the same function (Lua and PHP scopes; a shell CGI script is
one flat scope): a request parameter reaching a command-execution call, with no shell-quoting or numeric
conversion on that line. A WEP key is never printed.

Bounded: each file is read up to MAX_READ bytes. Deterministic: findings are sorted and carry no timestamps.
"""

from __future__ import annotations

import posixpath
import re
from typing import Any, Callable

MAX_READ = 1 << 20
EVIDENCE_MAX = 200
TRUE_WORDS = {"1", "on", "yes", "true"}

# inetd and xinetd service names, mapped onto the program names the rules list
INETD_ALIASES = {"telnet": "telnetd", "tftp": "tftpd", "ftp": "ftpd", "login": "rlogind", "shell": "rshd"}

# Each rule is one row. kind "service": a start-up entry names the program (``names``). The other kinds name the
# file (``files``, a regex over the image path) and the check (``check``) with its parameters (``params``).
RULES: list[dict[str, Any]] = [
    {"id": "CFG-NET-001", "kind": "service", "severity": "high", "names": ("telnetd", "in.telnetd", "telnet"),
     "title": "Telnet server enabled at start-up",
     "detail": "A telnet daemon starts at boot. Telnet sends logins and session data in clear text.",
     "reference": "OWASP IoT Top 10 (2018) I2 Insecure Network Services; CWE-319"},
    {"id": "CFG-NET-002", "kind": "service", "severity": "high", "names": ("rlogind", "in.rlogind", "rlogin"),
     "title": "rlogin server enabled at start-up",
     "detail": "An rlogin daemon starts at boot. rlogin trusts host names and sends logins in clear text.",
     "reference": "OWASP IoT Top 10 (2018) I2 Insecure Network Services; CWE-319"},
    {"id": "CFG-NET-003", "kind": "service", "severity": "high", "names": ("rshd", "in.rshd", "rsh"),
     "title": "rsh server enabled at start-up",
     "detail": "An rsh daemon starts at boot. rsh authenticates by host name and sends data in clear text.",
     "reference": "OWASP IoT Top 10 (2018) I2 Insecure Network Services; CWE-319"},
    {"id": "CFG-NET-004", "kind": "service", "severity": "medium", "names": ("tftpd", "in.tftpd", "tftp"),
     "title": "TFTP server enabled at start-up",
     "detail": "A TFTP daemon starts at boot. TFTP has no authentication and no encryption.",
     "reference": "OWASP IoT Top 10 (2018) I2 Insecure Network Services; RFC 1350"},
    {"id": "CFG-NET-005", "kind": "service", "severity": "medium",
     "names": ("ftpd", "in.ftpd", "vsftpd", "proftpd", "pure-ftpd"),
     "title": "FTP server enabled at start-up",
     "detail": "An FTP daemon starts at boot. FTP sends logins and files in clear text.",
     "reference": "OWASP IoT Top 10 (2018) I2 Insecure Network Services; RFC 959"},
    {"id": "CFG-NET-006", "kind": "service", "severity": "medium", "names": ("miniupnpd", "upnpd"),
     "title": "UPnP daemon enabled at start-up",
     "detail": "A UPnP IGD daemon starts at boot. It lets LAN clients open port mappings through the router.",
     "reference": "OWASP IoT Top 10 (2018) I2 Insecure Network Services; UPnP IGD 1.0 (secure mode in miniupnpd)"},
    {"id": "CFG-NET-007", "kind": "file", "severity": "medium", "files": r"(?:^|/)etc/config/upnpd$",
     "check": "uci_enabled", "params": {"option": "enabled", "values": TRUE_WORDS},
     "title": "UPnP enabled in OpenWrt UCI configuration",
     "detail": "The OpenWrt upnpd configuration enables the UPnP daemon.",
     "reference": "OpenWrt UCI upnpd configuration; OWASP IoT Top 10 (2018) I2"},
    {"id": "CFG-NET-008", "kind": "file", "severity": "medium", "files": r"(?:^|/)etc/miniupnpd\.conf$",
     "check": "ini_value", "params": {"key": "secure_mode", "values": {"no", "0", "false"}},
     "title": "miniupnpd secure_mode disabled",
     "detail": "With secure_mode=no miniupnpd accepts port mappings from any LAN address, not only the requesting host.",
     "reference": "miniupnpd miniupnpd.conf(5) secure_mode"},
    {"id": "CFG-SSH-001", "kind": "file", "severity": "high", "files": r"(?:^|/)etc/ssh/sshd_config$",
     "check": "sshd_value", "params": {"key": "permitrootlogin", "values": {"yes"}},
     "title": "SSH permits root login",
     "detail": "PermitRootLogin yes lets root log in over SSH with a password or key.",
     "reference": "OpenSSH sshd_config(5) PermitRootLogin; CIS Linux benchmark: ensure SSH root login is disabled"},
    {"id": "CFG-SSH-002", "kind": "file", "severity": "high", "files": r"(?:^|/)etc/ssh/sshd_config$",
     "check": "sshd_value", "params": {"key": "permitemptypasswords", "values": {"yes"}},
     "title": "SSH permits empty passwords",
     "detail": "PermitEmptyPasswords yes lets accounts with no password log in over SSH.",
     "reference": "OpenSSH sshd_config(5) PermitEmptyPasswords; CIS Linux benchmark: ensure SSH PermitEmptyPasswords is disabled"},
    {"id": "CFG-SSH-003", "kind": "file", "severity": "high", "files": r"(?:^|/)etc/ssh/sshd_config$",
     "check": "sshd_value", "params": {"key": "protocol", "values": {"1"}, "tokens": True},
     "title": "SSH protocol version 1 allowed",
     "detail": "Protocol 1 has known cryptographic weaknesses. Only protocol 2 should be offered.",
     "reference": "OpenSSH sshd_config(5) Protocol; CIS Linux benchmark: ensure SSH uses protocol 2"},
    {"id": "CFG-SSH-004", "kind": "file", "severity": "medium", "files": r"(?:^|/)etc/config/dropbear$",
     "check": "dropbear_password", "params": {},
     "title": "Dropbear allows password logins, including root",
     "detail": "PasswordAuth and RootPasswordAuth are both on: a guessable root password opens a shell.",
     "reference": "Dropbear dropbear(8) (-s and -g disable password logins); OpenWrt UCI dropbear options; OWASP IoT Top 10 (2018) I1"},
    {"id": "CFG-PKG-001", "kind": "file", "severity": "medium", "files": r"(?:^|/)etc/opkg\.conf$",
     "check": "opkg_signature", "params": {},
     "title": "opkg does not verify package signatures",
     "detail": "opkg.conf has no check_signature option (or turns it off), so downloaded packages are installed unverified.",
     "reference": "opkg.conf(5) check_signature; OpenWrt advisory for CVE-2020-7982 (signature checks); OWASP IoT Top 10 (2018) I4"},
    {"id": "CFG-PKG-002", "kind": "file", "severity": "high",
     "files": r"(?:^|/)etc/apt/(?:sources\.list|sources\.list\.d/[^/]+)$",
     "check": "apt_trusted", "params": {},
     "title": "APT repository marked trusted without signature check",
     "detail": "[trusted=yes] (or Trusted: yes) makes apt install packages from this source without verifying its signature.",
     "reference": "apt sources.list(5) trusted option; OWASP IoT Top 10 (2018) I4 Lack of Secure Update Mechanism"},
    {"id": "CFG-PKG-003", "kind": "file", "severity": "high", "files": r"(?:^|/)etc/apt/apt\.conf(?:\.d/[^/]+)?$",
     "check": "line_re", "params": {"pattern": r"^\s*APT::Get::AllowUnauthenticated\s+\"?true\"?\s*;"},
     "title": "APT allows unauthenticated packages",
     "detail": "APT::Get::AllowUnauthenticated lets apt install packages that have no valid signature.",
     "reference": "apt.conf(5) APT::Get::AllowUnauthenticated; OWASP IoT Top 10 (2018) I4"},
    {"id": "CFG-PKG-004", "kind": "file", "severity": "high",
     "files": r"(?:^|/)etc/(?:yum\.conf|dnf/dnf\.conf|yum\.repos\.d/[^/]+\.repo|dnf/[^/]+\.repo)$",
     "check": "ini_value", "params": {"key": "gpgcheck", "values": {"0", "no", "false"}},
     "title": "yum/dnf package signature check disabled",
     "detail": "gpgcheck=0 installs packages without verifying their GPG signature.",
     "reference": "yum.conf(5) and dnf.conf(5) gpgcheck; OWASP IoT Top 10 (2018) I4"},
    {"id": "CFG-WIFI-001", "kind": "file", "severity": "high", "files": r"(?:^|/)etc/config/wireless$",
     "check": "uci_wifi", "params": {"values": {"none"}},
     "title": "Wireless interface without encryption",
     "detail": "An enabled OpenWrt wifi-iface has encryption none: traffic and the network are open to anyone in range.",
     "reference": "OpenWrt UCI wireless configuration (encryption); OWASP IoT Top 10 (2018) I7 Insecure Data Transfer"},
    {"id": "CFG-WIFI-002", "kind": "file", "severity": "high", "files": r"(?:^|/)etc/config/wireless$",
     "check": "uci_wifi", "params": {"prefix": "wep"},
     "title": "Wireless interface uses WEP",
     "detail": "An enabled OpenWrt wifi-iface uses WEP, which is broken and can be cracked from captured traffic.",
     "reference": "IEEE 802.11-2007 (WEP withdrawn); OpenWrt UCI wireless configuration (encryption); OWASP IoT Top 10 (2018) I7"},
    {"id": "CFG-WIFI-003", "kind": "file", "severity": "high",
     "files": r"(?:^|/)etc/hostapd[^/]*\.conf$|(?:^|/)etc/hostapd/[^/]+\.conf$",
     "check": "hostapd", "params": {"mode": "open"},
     "title": "hostapd access point without WPA",
     "detail": "hostapd.conf sets wpa=0 on an access point: the network is open.",
     "reference": "hostapd.conf(5) wpa; OWASP IoT Top 10 (2018) I7"},
    {"id": "CFG-WIFI-004", "kind": "file", "severity": "high",
     "files": r"(?:^|/)etc/hostapd[^/]*\.conf$|(?:^|/)etc/hostapd/[^/]+\.conf$",
     "check": "hostapd", "params": {"mode": "wep"},
     "title": "hostapd access point with static WEP keys",
     "detail": "hostapd.conf defines wep_key entries: the access point uses WEP. The key value is not shown.",
     "reference": "hostapd.conf(5) wep_key0..3; OWASP IoT Top 10 (2018) I7"},
    {"id": "CWE-78-LUA-FORMVALUE", "kind": "file", "severity": "high", "files": r"\.lua$", "check": "lua_exec",
     "params": {}, "cwe": "CWE-78",
     "title": "Lua web handler passes a request parameter to a shell command",
     "detail": "A value read with formvalue() reaches luci.sys.exec, luci.sys.call, util.exec, io.popen or os.execute in the same function.",
     "reference": "CWE-78 OS command injection; OWASP Top 10 A03:2021 Injection; OWASP IoT Top 10 (2018) I3"},
    {"id": "CWE-78-PHP-SUPERGLOBAL", "kind": "file", "severity": "high", "files": r"\.php[0-9]?$",
     "check": "php_exec", "params": {}, "cwe": "CWE-78",
     "title": "PHP handler passes a request parameter to a shell command",
     "detail": "A $_GET, $_POST, $_REQUEST or $_COOKIE value reaches system, exec, shell_exec, passthru, popen or proc_open in the same function.",
     "reference": "CWE-78 OS command injection; OWASP Top 10 A03:2021 Injection; OWASP IoT Top 10 (2018) I3"},
    {"id": "CWE-78-CGI-QUERYSTRING", "kind": "file", "severity": "high",
     "files": r"\.cgi$|(?:^|/)cgi-bin/[^/]+$", "check": "cgi_eval", "params": {}, "cwe": "CWE-78",
     "title": "CGI script evaluates the query string",
     "detail": "A shell CGI script passes QUERY_STRING (directly or through a variable) to eval.",
     "reference": "CWE-78 OS command injection; CGI/1.1 (RFC 3875) QUERY_STRING; OWASP IoT Top 10 (2018) I3"},
]

SERVICE_RULE = {name: r for r in RULES if r["kind"] == "service" for name in r["names"]}
CHECK_RULES = [r for r in RULES if r["kind"] != "service"]
for _r in CHECK_RULES:
    _r["_rx"] = re.compile(_r["files"])

RC_LINK = re.compile(r"(?:^|/)etc/(?:rc\.d/|(?:[^/]+/)?rc[0-9A-Za-z]*\.d/)S[0-9]{2}([A-Za-z0-9_.+-]+)$")
SYSTEMD_WANTS = re.compile(r"(?:^|/)etc/systemd/system/[^/]+\.wants/([\w@.-]+?)\.(?:service|socket)$")
XINETD = re.compile(r"(?:^|/)etc/xinetd\.d/[A-Za-z0-9_.-]+$")
INETD = re.compile(r"(?:^|/)etc/inetd\.conf$")
INITTAB = re.compile(r"(?:^|/)etc/inittab$")

UCI_CONFIG = re.compile(r"^config\s+(\S+)(?:\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+)))?\s*$")
UCI_OPTION = re.compile(r"^option\s+(\S+)\s+(?:'([^']*)'|\"([^\"]*)\"|(\S+))\s*$")

LUA_FUNC = re.compile(r"^(?:local\s+)?function\b|=\s*function\s*\(")
LUA_END = re.compile(r"^end\b")
LUA_TAINT = re.compile(r"^\s*(?:local\s+)?([A-Za-z_]\w*)\s*=(?!=).*\bformvalue\s*\(")
LUA_SINK = re.compile(r"\b(?:sys\.(?:exec|call)|util\.exec|io\.popen|os\.execute)\s*\(")
LUA_FORMVALUE = re.compile(r"\bformvalue\s*\(")
LUA_SANITIZE = re.compile(r"shellquote|tonumber\s*\(|escape\s*\(")

PHP_FUNC = re.compile(r"\bfunction\b")
PHP_TAINT = re.compile(r"\$(\w+)\s*=(?!=)[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b")
PHP_SUPER = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b")
PHP_SINK = re.compile(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(")
PHP_SANITIZE = re.compile(r"escapeshell(?:arg|cmd)|intval\s*\(|\(\s*int\s*\)|is_numeric\s*\(|ctype_digit\s*\(|filter_var\s*\(")

SH_TAINT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_]\w*)=.*\$\{?QUERY_STRING\b")
SH_EVAL = re.compile(r"(?:^|[;&|(\s])eval\b")
SH_SANITIZE = re.compile(r"\bcase\b|\bexpr\b|\bgrep\b|\bcut\b")


def _rel(node) -> str:
    return node.rel or node.path


def _text(view, node, cache: dict[str, str | None]) -> str | None:
    if node.path in cache:
        return cache[node.path]
    text: str | None = None
    if node.kind == "file":
        try:
            data = view.read(node, MAX_READ)
        except OSError:
            data = b""
        if data and b"\x00" not in data[:8192]:
            text = data.decode("latin-1")
    cache[node.path] = text
    return text


def _evidence(line: str) -> str:
    s = " ".join(line.strip().split())
    return s[:EVIDENCE_MAX]


def _lines(text: str) -> list[str]:
    return text.split("\n")


def _uci_sections(text: str) -> list[dict[str, Any]]:
    """OpenWrt UCI sections: {"type", "line", "opts": {lower key: (value, line, raw line)}}; last option wins."""
    sections: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for ln, raw in enumerate(_lines(text), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = UCI_CONFIG.match(s)
        if m:
            cur = {"type": m.group(1), "line": ln, "opts": {}}
            sections.append(cur)
            continue
        m = UCI_OPTION.match(s)
        if m and cur is not None:
            value = next(g for g in m.groups()[1:] if g is not None)
            cur["opts"][m.group(1).lower()] = (value, ln, s)
    return sections


def _kv_lines(text: str) -> dict[str, tuple[str, int, str]]:
    """key=value settings (hostapd style): key lower -> (value, line, raw); last occurrence wins."""
    out: dict[str, tuple[str, int, str]] = {}
    for ln, raw in enumerate(_lines(text), 1):
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, _, v = s.partition("=")
        out[k.strip().lower()] = (v.strip(), ln, s)
    return out


# --- file checks: each returns [(line, evidence)], line 0 meaning the file as a whole ----------------------------

def _check_sshd_value(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    key = p["key"]
    for ln, raw in enumerate(_lines(text), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split(None, 1)
        if parts[0].lower() == "match":
            break  # conditional blocks are not the global setting
        if parts[0].lower() != key:
            continue
        value = parts[1].strip() if len(parts) > 1 else ""
        if p.get("tokens"):  # Protocol takes a comma list: "2,1" still offers version 1
            hit = bool(set(re.split(r"[,\s]+", value)) & p["values"])
        else:
            hit = value.split()[0].lower() in p["values"] if value else False
        return [(ln, _evidence(s))] if hit else []
    return []  # first occurrence decides in sshd; none stated means not judged here


def _check_dropbear_password(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    out = []
    for sec in _uci_sections(text):
        if sec["type"] != "dropbear":
            continue
        pw = sec["opts"].get("passwordauth")
        rpw = sec["opts"].get("rootpasswordauth")
        if pw and rpw and pw[0].lower() in TRUE_WORDS and rpw[0].lower() in TRUE_WORDS:
            out.append((rpw[1], _evidence(f"{pw[2]}; {rpw[2]}")))
    return out


def _check_uci_enabled(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    out = []
    for sec in _uci_sections(text):
        opt = sec["opts"].get(p["option"].lower())
        if opt and opt[0].lower() in p["values"]:
            out.append((opt[1], _evidence(opt[2])))
    return out


def _check_uci_wifi(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    out = []
    for sec in _uci_sections(text):
        if sec["type"] != "wifi-iface":
            continue
        dis = sec["opts"].get("disabled")
        if dis and dis[0].lower() in TRUE_WORDS:
            continue
        enc = sec["opts"].get("encryption")
        if not enc:
            continue
        v = enc[0].lower()
        if (v in p.get("values", ())) or (p.get("prefix") and v.startswith(p["prefix"])):
            out.append((enc[1], _evidence(enc[2])))
    return out


def _check_hostapd(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    kv = _kv_lines(text)
    if "interface" not in kv:  # an access point configuration
        return []
    if p["mode"] == "open":
        wpa = kv.get("wpa")
        if wpa and wpa[0] == "0":
            return [(wpa[1], _evidence(wpa[2]))]
        return []
    for i in range(4):
        key = kv.get(f"wep_key{i}")
        if key and key[0]:
            return [(key[1], f"wep_key{i}=<redacted>")]  # the key itself is never printed
    return []


def _check_ini_value(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    out = []
    rx = re.compile(r"^\s*" + re.escape(p["key"]) + r"\s*=\s*(\S*)\s*$", re.I)
    for ln, raw in enumerate(_lines(text), 1):
        s = raw.strip()
        if not s or s[0] in "#;":
            continue
        m = rx.match(s)
        if m and m.group(1).lower() in p["values"]:
            out.append((ln, _evidence(s)))
    return out


def _check_opkg_signature(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    content = [(ln, raw.strip()) for ln, raw in enumerate(_lines(text), 1)
               if raw.strip() and not raw.strip().startswith("#")]
    if not content:
        return []  # an empty file is not a package manager configuration
    rx = re.compile(r"^(?:option\s+)?check_signature(?:\s+(\S+))?$")
    last = None
    for ln, s in content:
        m = rx.match(s)
        if m:
            last = (ln, s, m.group(1))
    if last is None:
        return [(0, "no check_signature option")]
    ln, s, val = last
    if val is not None and val.lower() in ("0", "no", "false", "off"):
        return [(ln, _evidence(s))]
    return []


def _check_apt_trusted(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    one_line = re.compile(r"^\s*(?:deb|deb-src)\s+\[[^\]]*\btrusted\s*=\s*yes\b[^\]]*\]", re.I)
    deb822 = re.compile(r"^\s*Trusted\s*:\s*yes\s*$", re.I)
    out = []
    for ln, raw in enumerate(_lines(text), 1):
        if one_line.search(raw) or deb822.match(raw):
            out.append((ln, _evidence(raw)))
    return out


def _check_line_re(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    rx = re.compile(p["pattern"], re.I)
    return [(ln, _evidence(raw)) for ln, raw in enumerate(_lines(text), 1) if rx.search(raw)]


# --- web command execution: same statement, or same function ----------------------------------------------------

def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _lua_scopes(lines: list[str]) -> list[list[int]]:
    """Function bodies (header to its matching 'end' at the same or lower indentation) and the top level."""
    scopes: list[list[int]] = []
    covered: set[int] = set()
    for i, line in enumerate(lines):
        s = line.strip()
        if not LUA_FUNC.search(s):
            continue
        ind = _indent(line)
        j = i + 1
        if re.search(r"\bend\s*$", s):  # a one-line function: its body is this line
            j = i
        while j < len(lines) and j > i and not (LUA_END.match(lines[j].strip()) and _indent(lines[j]) <= ind):
            j += 1
        body = list(range(i, min(j, len(lines) - 1) + 1))
        scopes.append(body)
        covered.update(body)
    top = [k for k in range(len(lines)) if k not in covered]
    if top:
        scopes.append(top)
    return scopes


def _brace_scopes(lines: list[str]) -> list[list[int]]:
    """PHP-style scopes: a function's lines from its header to the brace that closes it, and the top level."""
    scopes: list[list[int]] = []
    covered: set[int] = set()
    for i, line in enumerate(lines):
        if i in covered or not PHP_FUNC.search(line):
            continue
        depth, started, j = 0, False, i
        while j < len(lines):
            for ch in lines[j]:
                if ch == "{":
                    depth += 1
                    started = True
                elif ch == "}":
                    depth -= 1
            if started and depth <= 0:
                break
            j += 1
        body = list(range(i, min(j, len(lines) - 1) + 1))
        scopes.append(body)
        covered.update(body)
    top = [k for k in range(len(lines)) if k not in covered]
    if top:
        scopes.append(top)
    return scopes


def _tainted_sink_lines(lines: list[str], scope: list[int], taint: re.Pattern, sink: re.Pattern,
                        sanitize: re.Pattern, source: re.Pattern, name_fmt: str) -> list[tuple[int, str]]:
    names = set()
    for k in scope:
        m = taint.search(lines[k][:4096])  # (PHP_TAINT is quadratic on an endless line of assignments)
        if m:
            names.add(m.group(1))
    out = []
    for k in scope:
        line = lines[k]
        if not sink.search(line) or sanitize.search(line):
            continue
        hit = bool(source.search(line)) or any(re.search(name_fmt.format(re.escape(n)), line) for n in names)
        if hit:
            out.append((k + 1, _evidence(line)))
    return out


def _check_lua_exec(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    lines = _lines(text)
    found: dict[int, str] = {}
    for scope in _lua_scopes(lines):
        for ln, ev in _tainted_sink_lines(lines, scope, LUA_TAINT, LUA_SINK, LUA_SANITIZE, LUA_FORMVALUE,
                                          r"(?<![\w.:]){}\b"):
            found.setdefault(ln, ev)
    return sorted(found.items())


def _check_php_exec(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    lines = _lines(text)
    found: dict[int, str] = {}
    for scope in _brace_scopes(lines):
        for ln, ev in _tainted_sink_lines(lines, scope, PHP_TAINT, PHP_SINK, PHP_SANITIZE, PHP_SUPER,
                                          r"\${}\b"):
            found.setdefault(ln, ev)
    return sorted(found.items())


def _check_cgi_eval(text: str, p: dict[str, Any]) -> list[tuple[int, str]]:
    lines = _lines(text)
    names = set()
    for line in lines:
        m = SH_TAINT.match(line)
        if m:
            names.add(m.group(1))
    out = []
    for ln, line in enumerate(lines, 1):
        s = line.strip()
        if s.startswith("#") or not SH_EVAL.search(s) or SH_SANITIZE.search(s):
            continue
        if "QUERY_STRING" in s or any(re.search(r"\$\{?" + re.escape(n) + r"\b", s) for n in names):
            out.append((ln, _evidence(line)))
    return out


CHECKS: dict[str, Callable[[str, dict[str, Any]], list[tuple[int, str]]]] = {
    "sshd_value": _check_sshd_value,
    "dropbear_password": _check_dropbear_password,
    "uci_enabled": _check_uci_enabled,
    "uci_wifi": _check_uci_wifi,
    "hostapd": _check_hostapd,
    "ini_value": _check_ini_value,
    "opkg_signature": _check_opkg_signature,
    "apt_trusted": _check_apt_trusted,
    "line_re": _check_line_re,
    "lua_exec": _check_lua_exec,
    "php_exec": _check_php_exec,
    "cgi_eval": _check_cgi_eval,
}


# --- start-up entries -----------------------------------------------------------------------------------------

def _service_hits(view, node, rel: str, cache: dict[str, str | None]) -> list[tuple[str, int, str]]:
    """(program name, line, evidence) for each start-up entry on this node that enables a program."""
    out: list[tuple[str, int, str]] = []
    m = RC_LINK.search(rel)
    if m:
        target = node.link_target or posixpath.basename(rel)
        out.append((m.group(1).lower(), 0, _evidence(f"{posixpath.basename(rel)} -> {target}")))
    m = SYSTEMD_WANTS.search(rel)
    if m:
        out.append((m.group(1).lower(), 0, _evidence(f"{posixpath.basename(rel)} (enabled unit)")))
    if node.kind != "file":
        return out
    if XINETD.search(rel):
        text = _text(view, node, cache)
        if text:
            svc = re.search(r"^\s*service\s+(\S+)", text, re.M)
            dis = list(re.finditer(r"^\s*disable\s*=\s*(\S+)", text, re.M))
            if svc and dis and dis[-1].group(1).lower() == "no":
                name = svc.group(1).lower()
                ln = text.count("\n", 0, dis[-1].start()) + 1
                out.append((INETD_ALIASES.get(name, name), ln, _evidence(dis[-1].group(0))))
    elif INETD.search(rel) or INITTAB.search(rel):
        text = _text(view, node, cache)
        for ln, raw in enumerate((text or "").split("\n"), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            if INETD.search(rel):
                fields = s.split()
                if len(fields) >= 6:
                    name = fields[0].lower()
                    out.append((INETD_ALIASES.get(name, name), ln, _evidence(s)))
            else:
                parts = s.split(":", 3)
                if len(parts) == 4 and parts[3].strip():
                    proc = posixpath.basename(parts[3].split()[0]).lower()
                    out.append((proc, ln, _evidence(s)))
    return out


def _finding(rule: dict[str, Any], path: str, ln: int, ev: str) -> dict[str, Any]:
    detail = rule["detail"] if not ln else f"line {ln}: {rule['detail']}"
    return {"rule": rule["id"], "path": path, "severity": rule["severity"], "title": rule["title"],
            "detail": detail, "evidence": ev, "reference": rule["reference"]}


def audit(view) -> dict[str, dict[str, Any]]:
    """Run every rule over the image. Returns {"configuration": {...}, "weaknesses": {...}}."""
    cache: dict[str, str | None] = {}
    found: list[tuple[str, str, int, dict[str, Any]]] = []
    weak: list[dict[str, Any]] = []
    nodes = sorted(((n.path, n) for n in view.nodes if n.kind in ("file", "symlink")), key=lambda x: x[0])
    for path, node in nodes:
        rel = _rel(node)
        for name, ln, ev in _service_hits(view, node, rel, cache):
            rule = SERVICE_RULE.get(name)
            if rule is not None:
                found.append((path, rule["id"], ln, _finding(rule, path, ln, ev)))
        for rule in CHECK_RULES:
            if node.kind != "file" or not rule["_rx"].search(rel):
                continue
            text = _text(view, node, cache)
            if text is None:
                continue
            for ln, ev in CHECKS[rule["check"]](text, rule["params"]):
                found.append((path, rule["id"], ln, _finding(rule, path, ln, ev)))
                if rule.get("cwe"):
                    weak.append({"path": path, "cwe": rule["cwe"], "rule": rule["id"], "line": ln,
                                 "title": rule["title"]})
    found.sort(key=lambda x: (x[0], x[1], x[2], x[3]["evidence"]))
    weak.sort(key=lambda w: (w["path"], w["rule"], w["line"]))
    seen: set[tuple[str, str, int, str]] = set()
    configuration = []
    for path, rid, ln, f in found:
        key = (path, rid, ln, f["evidence"])
        if key in seen:
            continue
        seen.add(key)
        configuration.append(f)
    # binary weaknesses (W2-W4): ELF call sites of dangerous APIs, with the per-binary inventory alongside
    from ..weakness.rules import analyze_view
    bin_findings, inventory, analysis = analyze_view(view)
    weak.extend(bin_findings)
    weak.sort(key=lambda w: (w["path"], w["rule"], w["line"], str(w.get("address", ""))))
    return {"configuration": {"rules": len(RULES), "findings": configuration},
            "weaknesses": {"findings": weak, "unsafe_api": inventory, "analysis": analysis}}
