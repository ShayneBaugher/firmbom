"""Erlang/OTP releases (Nerves firmware, RabbitMQ, EMQX, VerneMQ, CouchDB, Elixir apps).

A release keeps every application as ``lib/<app>-<vsn>/`` with an application resource file
``ebin/<app>.app``: ``{application, cowboy, [{description, "..."}, {vsn, "2.10.0"}, {applications, [kernel,
stdlib, cowlib, ranch]}, ...]}.`` The runtime is ``erts-<vsn>/``; ``releases/start_erl.data`` holds
"<erts vsn> <release vsn>". OTP's own applications (kernel, stdlib, crypto, ssl ...) belong to Erlang/OTP;
everything else is a Hex package. ``applications`` become dependency edges within the release.
"""

from __future__ import annotations

import logging
import posixpath
import re

from ...model import ORIGIN_OSS, Candidate, Evidence, Node
from ._util import declared_relations

log = logging.getLogger("firmbom.detect.erlang")

MAX_APP = 1 << 20
_APP_FILE = re.compile(r"^(?P<lib>.*/lib)/(?P<dir>[^/]+)/ebin/(?P<app>[^/]+)\.app$")
_APP_HEAD = re.compile(r"\{\s*application\s*,\s*'?(?P<name>[a-z][\w@]*)'?\s*,", re.S)
_VSN = re.compile(r"\{\s*vsn\s*,\s*\"(?P<v>[^\"]+)\"\s*\}")
_DESC = re.compile(r"\{\s*description\s*,\s*\"(?P<d>(?:[^\"\\]|\\.)*)\"\s*\}")
_APPS = re.compile(r"\{\s*applications\s*,\s*\[(?P<l>[^\]]*)\]\s*\}", re.S)
_ERTS = re.compile(r"^(?P<dir>.*/erts-(?P<v>\d+(?:\.\d+)*))/bin/[^/]+$")

# applications shipped with Erlang/OTP itself (OTP 21-27)
OTP_APPS = frozenset("""
asn1 common_test compiler crypto debugger dialyzer diameter edoc eldap erl_docgen erl_interface erts et eunit
ftp inets jinterface kernel megaco mnesia observer odbc os_mon parsetools public_key reltool runtime_tools sasl
snmp ssh ssl stdlib syntax_tools tftp tools wx xmerl
""".split())
# applications shipped with Elixir itself
ELIXIR_APPS = frozenset("elixir eex ex_unit iex logger mix".split())


def detect_erlang(view, facts) -> list[Candidate]:
    apps: list[tuple[re.Match, Node]] = []
    erts: dict[str, str] = {}
    paths: list[str] = []
    for n in view.tree.nodes:
        if n.kind != "file":
            continue
        p = n.path
        if "/lib/" not in p and "/erts-" not in p:
            continue
        paths.append(p)
        m = _APP_FILE.match(p)
        if m:
            apps.append((m, n))
        e = _ERTS.match(p)
        if e:
            erts[e.group("dir")] = e.group("v")
    if not apps and not erts:
        return []
    dirs = {f"{m.group('lib')}/{m.group('dir')}" for m, _ in apps} | set(erts)
    by_dir: dict[str, list[str]] = {}
    for p in paths:
        # the application directory is the deepest known <lib>/<app>-<vsn> (or erts-<vsn>) prefix
        best = None
        i = p.find("/", 1)
        while i > 0:
            if p[:i] in dirs:
                best = p[:i]
            i = p.find("/", i + 1)
        if best is not None:
            by_dir.setdefault(best, []).append(p)
    out: list[Candidate] = []
    for m, node in sorted(apps, key=lambda x: x[1].path):
        try:
            c = _app(view, m, node, by_dir)
        except Exception:  # noqa: BLE001
            log.debug("skipping %s", node.path, exc_info=True)
            continue
        if c is not None:
            out.append(c)
    for d, v in sorted(erts.items()):
        files = sorted(f for f in by_dir.get(d, []))
        out.append(Candidate(
            name="erts", version=v, type="framework", supplier="Ericsson", origin=ORIGIN_OSS,
            licenses=["Apache-2.0"], purl_type="generic", namespace="erlang-otp", cpe="erlang:erlang\\/otp",
            files=files, owns_files=bool(files), group_key="pkg:erlang:erts",
            evidence=[Evidence("package-metadata:erlang", f"Erlang runtime system erts-{v}", d, f"erts-{v}", 0.9)]))
    return out


def _app(view, m: re.Match, node: Node, by_dir: dict[str, list[str]]) -> Candidate | None:
    if (node.size or 0) > MAX_APP:
        return None
    text = view.read(node, MAX_APP).decode("utf-8", "replace")
    head = _APP_HEAD.search(text)
    if head is None or head.group("name") != m.group("app"):
        return None
    name = head.group("name")
    vm = _VSN.search(text)
    version = vm.group("v") if vm else None
    d = m.group("dir")
    if version is None and d.startswith(name + "-"):
        version = d[len(name) + 1:] or None
    desc = _DESC.search(text)
    deps = [[a.strip().strip("'")] for a in (_APPS.search(text).group("l").split(",") if _APPS.search(text) else [])
            if a.strip()]
    app_dir = f"{m.group('lib')}/{d}"
    files = sorted(by_dir.get(app_dir, []))
    if name in OTP_APPS:
        purl_type, ns, supplier, lic, cpe = "generic", "erlang-otp", "Ericsson", ["Apache-2.0"], "erlang:erlang\\/otp"
    elif name in ELIXIR_APPS:
        purl_type, ns, supplier, lic, cpe = "generic", "elixir", "The Elixir Team", ["Apache-2.0"], "elixir-lang:elixir"
    else:
        purl_type, ns, supplier, lic, cpe = "hex", None, None, [], None
    c = Candidate(
        name=name, version=version, type="library", supplier=supplier,
        origin=ORIGIN_OSS if lic else "unknown", licenses=lic, purl_type=purl_type, namespace=ns, cpe=cpe,
        files=files or [node.path], owns_files=True, group_key=f"pkg:{purl_type}:{ns + '/' if ns else ''}{name}",
        description=desc.group("d")[:300] if desc else None,
        evidence=[Evidence("package-metadata:erlang", f"{name} {version or ''} application resource file".replace("  ", " "),
                           node.path, f"{{application, {name}, [{{vsn, \"{version}\"}}]}}", 0.9)])
    declared_relations(c.properties, f"erlang:{m.group('lib')}", deps, [name])
    return c


DETECTORS = [detect_erlang]
