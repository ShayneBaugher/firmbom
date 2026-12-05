"""Reachability signals: how exposed the component of a finding looks. They rank findings; they never decide one.

A static call graph does not rule out vulnerabilities on real firmware (indirect calls make everything look
reachable), so none is built. These coarse facts are cheap, checkable, and say where to look first:

  service                 the service that runs a program of the component
  starts_at_boot          that service is enabled (false: present but not enabled)
  listens                 ports the service is configured to listen on (systemd sockets, inetd)
  linked_by               how many other components depend on this one
  used_by_boot_service    a component started at boot depends on it, directly or through other libraries
  probably_not_built      an applicability check suggests the code is not built, without showing it

A signal is only given when the scan recorded the facts for it: no services found means no service signals,
not "does not start at boot".
"""

from __future__ import annotations

from typing import Any

from .model import Facts


def attach(findings: list, facts: Facts) -> int:
    """Set ``signals`` on the findings the facts say something about. Returns how many got any."""
    # a file may be listed by several components (its package, and an algorithm seen inside it)
    owners: dict[str, list[str]] = {}
    for ref, files in facts.component_files.items():
        for p in files:
            owners.setdefault(p, []).append(ref)
    by_comp: dict[str, list[dict]] = {}
    for s in facts.services:
        for p in s.get("files") or []:
            for ref in owners.get(p, ()):
                if s not in by_comp.setdefault(ref, []):
                    by_comp[ref].append(s)
    deps = {str(k): [str(x) for x in v] for k, v in (facts.dependencies or {}).items() if isinstance(v, list)}
    users: dict[str, set[str]] = {}
    for a, bs in deps.items():
        for b in bs:
            if a != b:
                users.setdefault(b, set()).add(a)
    # everything a component started at boot depends on, through any number of libraries
    boot = {ref for ref, ss in by_comp.items() if any(s.get("enabled") for s in ss)}
    reached: set[str] = set()
    todo = list(boot)
    while todo:
        for b in deps.get(todo.pop(), ()):
            if b not in reached and b not in boot:
                reached.add(b)
                todo.append(b)
    n = 0
    for f in findings:
        sig: dict[str, Any] = {}
        refs = [f.component] + [r for r in (f.affects or []) if r != f.component]
        if facts.services:
            ss = sorted((s for r in refs for s in by_comp.get(r, ())), key=lambda s: (not s.get("enabled"), s["name"]))
            if ss:
                sig["service"] = ss[0]["name"]
                states = [s.get("enabled") for s in ss]
                if any(states):
                    sig["starts_at_boot"] = True
                elif all(x is False for x in states):
                    sig["starts_at_boot"] = False
                ports = sorted({p for s in ss for p in s.get("listen") or []})
                if ports:
                    sig["listens"] = ports
            if any(r in reached for r in refs):
                sig["used_by_boot_service"] = True
        if deps:
            k = len(set().union(*(users.get(r, set()) for r in refs)) - set(refs))
            if k or any(r in deps for r in refs):
                sig["linked_by"] = k
        if any(e[:1] == ["hint"] for s in f.applicability for e in s.get("evidence") or []) and not f.analysis:
            sig["probably_not_built"] = True
        if sig:
            f.signals = sig
            n += 1
    return n
