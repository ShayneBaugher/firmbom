"""What the image starts: services of its init systems, for the reachability signals (firmbom.applic.signals).

Read from each filesystem in the image, never run:

  procd / SysV   /etc/init.d/<name>: the daemon the script starts (``procd_set_param command``,
                 ``start-stop-daemon --exec``, ``PROG=``/``DAEMON=`` and their uses); enabled when a start link
                 exists (/etc/rc.d/S??<name>, /etc/rc<N>.d/S??<name>, /etc/rcS.d/...)
  systemd        *.service ``ExecStart=``; enabled when a ``*.wants``/``*.requires`` directory links the unit;
                 *.socket ``ListenStream=``/``ListenDatagram=`` give the ports of the service they start
  inetd          /etc/inetd.conf: the program behind each port
  inittab        /etc/inittab: programs it runs (BusyBox and SysV forms)

This detector names no component. It records, sorted:

    facts.applicability["services"] = [{"name", "kind", "unit", "enabled": true|false|null,
                                        "files": [virtual paths of the programs], "listen": ["tcp/22", ...]}]

``enabled`` is null when the image has no start links to tell (the init system decides at run time).
"""

from __future__ import annotations

import posixpath
import re

from ._util import item

MAX_SCRIPT = 256 << 10
MAX_UNITS = 4000
_PATH = r"/(?:usr/(?:local/)?)?(?:s?bin|libexec|lib(?:exec)?/[\w.+-]+)/[\w.+-]+|/opt/[\w./+-]+"
# (indentation is [^\S\n]*, not \s*: from every line of a run of blank lines \s* reaches its end again)
_ASSIGN = re.compile(r"^[^\S\n]*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=[\"']?(" + _PATH
                     + r")[\"']?[^\S\n]*(?:#.*)?$", re.M)
_DAEMON_LINES = re.compile(
    r"procd_set_param\s+command\s+(?P<a>[^\n]+)|"
    r"start-stop-daemon\b(?:(?!start-stop-daemon)[^\n])*?(?:--exec|-x)\s+(?P<b>\S+)|"
    r"service_start\s+(?P<c>\S+)|^[^\S\n]*(?:daemon|startproc)\s+(?:-\S+\s+)*(?P<d>\S+)", re.M)
_SYSTEMD_DIRS = ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
_EXEC = re.compile(r"^[^\S\n]*ExecStart[^\S\n]*=[^\S\n]*(?:[-@+!:]+[^\S\n]*)?(\S+)", re.M)
_LISTEN = re.compile(r"^[^\S\n]*Listen(Stream|Datagram|SequentialPacket)\s*=\s*(\S+)", re.M)
_OPTION = re.compile(r"(?<![\w-])--[a-z][a-z0-9-]{1,40}")
MAX_OPTIONS = 200


def options(text: str) -> list[str]:
    """The long command-line options a unit, script or command line mentions (for the configuration check)."""
    return sorted(set(_OPTION.findall(text)))[:MAX_OPTIONS]


_SOCK_SERVICE = re.compile(r"^[^\S\n]*Service\s*=\s*(\S+)", re.M)
MAX_TOKEN = 4096  # a path; "$a$a$a..." with a long value would otherwise grow without bound


def _subst(token: str, env: dict[str, str]) -> str:
    token = token.strip().strip("\"'")
    return re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: env.get(m.group(1), m.group(0)), token)


def script_daemons(text: str) -> list[str]:
    """Paths of the programs an init script starts as daemons."""
    env = {m.group(1): m.group(2) for m in _ASSIGN.finditer(text) if len(m.group(2)) <= 256}
    out: dict[str, None] = {}
    for m in _DAEMON_LINES.finditer(text):
        raw = next(g for g in m.groups() if g)
        first = next(iter(raw.split(None, 1)), "")
        if len(first) > MAX_TOKEN:
            continue
        p = _subst(first, env)
        if len(p) <= MAX_TOKEN and re.fullmatch(_PATH, p):
            out[p] = None
    for var in ("PROG", "DAEMON", "BIN", "EXEC", "PROGRAM", "DAEMON_BIN"):
        if var in env and env[var] not in out and re.search(r"\$\{?" + var + r"\b", text):
            out[env[var]] = None
    return list(out)


def _port(value: str, proto: str) -> str | None:
    m = re.search(r"(?:^|:)(\d{1,5})$", value)
    return f"{proto}/{int(m.group(1))}" if m and 0 < int(m.group(1)) < 65536 else None


def inetd_entries(text: str) -> list[tuple[str, str, str]]:
    """(service or port, protocol, program) of an inetd.conf."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        f = line.split()
        if len(f) >= 6 and f[1] in ("stream", "dgram") and f[5].startswith("/"):
            out.append((f[0].rsplit(":", 1)[-1], re.sub(r"\d$", "", f[2]), f[5]))
    return out


def inittab_programs(text: str) -> list[str]:
    out: dict[str, None] = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        f = line.split(":", 3)
        if len(f) == 4 and f[2] in ("respawn", "askfirst", "once", "wait", "boot", "bootwait", "sysinit"):
            cmd = f[3].strip().lstrip("-").split()
            if cmd and cmd[0].startswith("/"):
                out[cmd[0]] = None
    return list(out)


def _files(root, paths: list[str]) -> list[str]:
    out = []
    for p in paths:
        try:
            n = root.get(p)
        except Exception:  # noqa: BLE001 - a damaged link loop is not this detector's problem
            n = None
        if n is not None and n.kind == "file" and n.path not in out:
            out.append(n.path)
    return out


def _listdir(root, path: str) -> list[str]:
    try:
        return sorted(root.listdir(path))
    except Exception:  # noqa: BLE001
        return []


def _text(root, path: str) -> str:
    try:
        return root.text(path, MAX_SCRIPT) or ""
    except Exception:  # noqa: BLE001
        return ""


def _lines_with(text: str):
    """word -> the lines of ``text`` that mention it, looked up once per word."""
    lines = text.splitlines()
    seen: dict[str, str] = {}

    def of(word: str) -> str:
        if word not in seen:
            seen[word] = "\n".join(l for l in lines if word in l)
        return seen[word]
    return of


def root_services(root) -> list[dict]:
    out: list[dict] = []
    # ---- init scripts ----
    names = _listdir(root, "/etc/init.d")
    starts: set[str] | None = None
    for d in ["/etc/rc.d", "/etc/rcS.d"] + [f"/etc/rc{i}.d" for i in "0123456"] + ["/etc/rc.d/rc3.d", "/etc/rc.d/rc5.d"]:
        ls = _listdir(root, d)
        if ls:
            starts = (starts or set()) | {re.sub(r"^S\d+", "", x) for x in ls if re.match(r"^S\d+", x)}
    for name in names[:MAX_UNITS]:
        text = _text(root, f"/etc/init.d/{name}")
        if not text.startswith("#!"):
            continue
        files = _files(root, script_daemons(text))
        if files:
            kind = "procd" if "USE_PROCD" in text or "/etc/rc.common" in text[:200] else "sysv"
            out.append({"name": name, "kind": kind, "unit": f"/etc/init.d/{name}",
                        "enabled": None if starts is None else name in starts, "files": files, "listen": [],
                        "options": options(text)})
    # ---- systemd ----
    wanted: set[str] = set()
    units: dict[str, str] = {}
    for d in _SYSTEMD_DIRS:
        for name in _listdir(root, d):
            if name.endswith((".wants", ".requires")):
                wanted.update(_listdir(root, f"{d}/{name}"))
            elif name.endswith((".service", ".socket")) and name not in units:
                units[name] = f"{d}/{name}"
    sockets: dict[str, list[str]] = {}
    for name in sorted(units):
        if name.endswith(".socket"):
            text = _text(root, units[name])
            svc = _SOCK_SERVICE.search(text)
            ports = sorted({p for kind, val in _LISTEN.findall(text)
                            for p in [_port(val, "udp" if kind == "Datagram" else "tcp")] if p})
            if ports:
                sockets.setdefault(svc.group(1) if svc else name[:-7] + ".service", []).extend(ports)
                if name in wanted:
                    wanted.add(svc.group(1) if svc else name[:-7] + ".service")
    for name in sorted(units)[:MAX_UNITS]:
        if not name.endswith(".service"):
            continue
        utext = _text(root, units[name])
        files = _files(root, [m for m in _EXEC.findall(utext) if m.startswith("/")])
        if files:
            base = name.split("@", 1)[0] + ("@.service" if "@" in name else "")
            out.append({"name": name[:-8], "kind": "systemd", "unit": units[name],
                        "enabled": name in wanted or base in wanted or any(w.split("@", 1)[0] + "@.service" == name
                                                                          for w in wanted if "@" in w),
                        "files": files, "listen": sorted(set(sockets.get(name, []))),
                        "options": options("\n".join(l for l in utext.splitlines() if l.lstrip().startswith("Exec")))})
    # ---- inetd ----
    inetd = _text(root, "/etc/inetd.conf")
    mentions = _lines_with(inetd)
    for svc, proto, prog in inetd_entries(inetd)[:MAX_UNITS]:
        files = _files(root, [prog])
        if files:
            port = f"{proto}/{svc}"
            out.append({"name": posixpath.basename(prog), "kind": "inetd", "unit": "/etc/inetd.conf", "enabled": True,
                        "files": files, "listen": [port], "options": options(mentions(prog))})
    # ---- inittab ----
    inittab = _text(root, "/etc/inittab")
    mentions = _lines_with(inittab)
    for prog in inittab_programs(inittab)[:MAX_UNITS]:
        files = _files(root, [prog])
        if files:
            out.append({"name": posixpath.basename(prog), "kind": "inittab", "unit": "/etc/inittab", "enabled": True,
                        "files": files, "listen": [], "options": options(mentions(prog))})
    return out


def detect_services(view, facts) -> list:
    store = getattr(facts, "applicability", None)
    if store is None:
        return []
    found: list[dict] = []
    roots = list(view.fs_roots)
    for root in roots:
        with item(facts, f"{root.label} (services)"):
            found.extend(root_services(root))
    if found:
        seen = set()
        out = []
        for s in sorted(found, key=lambda s: (s["kind"], s["name"], s["unit"], s["files"])):
            key = (s["kind"], s["name"], tuple(s["files"]), tuple(s["listen"]), s["enabled"])
            if key not in seen:
                seen.add(key)
                out.append(s)
        store["services"] = out
    return []


DETECTORS = [detect_services]
