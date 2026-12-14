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

The helpers below are shared with the identification coverage (firmbom.sbomtools.identification): the component
exposure properties and the ranked list of unidentified binaries read the same service and dependency facts
the findings do, through these functions and no copy of them.
"""

from __future__ import annotations

from typing import Any

from .model import Facts


def component_services(services: list[dict], component_files: dict[str, list[str]]) -> dict[str, list[dict]]:
    """The services that run a program of each component, by bom-ref (a file may be listed by several components:
    its package, and an algorithm seen inside it)."""
    owners: dict[str, list[str]] = {}
    for ref, files in component_files.items():
        for p in files:
            owners.setdefault(p, []).append(ref)
    by_comp: dict[str, list[dict]] = {}
    for s in services:
        for p in s.get("files") or []:
            for ref in owners.get(p, ()):
                if s not in by_comp.setdefault(ref, []):
                    by_comp[ref].append(s)
    return by_comp


def service_state(ss: list[dict]) -> bool | None:
    """True when one of the services is enabled, False when all of them are present and not enabled, None when the
    image does not tell (no start links)."""
    states = [s.get("enabled") for s in ss]
    if any(states):
        return True
    if all(x is False for x in states):
        return False
    return None


def service_facts(ss: list[dict]) -> dict[str, Any]:
    """The facts of the services that run one thing: ``service`` (the enabled one first, then by name),
    ``starts_at_boot`` when the image tells, and ``listens`` (the ports, sorted) when any is configured."""
    ss = sorted(ss, key=lambda s: (not s.get("enabled"), s["name"]))
    out: dict[str, Any] = {"service": ss[0]["name"]}
    state = service_state(ss)
    if state is not None:
        out["starts_at_boot"] = state
    ports = sorted({p for s in ss for p in s.get("listen") or []})
    if ports:
        out["listens"] = ports
    return out


def dependency_users(dependencies: dict | None) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    """(component -> the components it depends on, component -> the components that depend on it)."""
    deps = {str(k): [str(x) for x in v] for k, v in (dependencies or {}).items() if isinstance(v, list)}
    users: dict[str, set[str]] = {}
    for a, bs in deps.items():
        for b in bs:
            if a != b:
                users.setdefault(b, set()).add(a)
    return deps, users


def boot_reached(by_comp: dict[str, list[dict]], deps: dict[str, list[str]]) -> set[str]:
    """Components a component started at boot depends on, through any number of libraries (the started ones
    themselves are not in the set)."""
    boot = {ref for ref, ss in by_comp.items() if service_state(ss) is True}
    reached: set[str] = set()
    todo = list(boot)
    while todo:
        for b in deps.get(todo.pop(), ()):
            if b not in reached and b not in boot:
                reached.add(b)
                todo.append(b)
    return reached


def linked_by(refs: list[str], users: dict[str, set[str]], deps: dict[str, list[str]]) -> int | None:
    """How many other components depend on these (one component, or a finding's component and the ones it affects).
    None when the dependency facts do not mention them."""
    if not deps:
        return None
    k = len(set().union(*(users.get(r, set()) for r in refs)) - set(refs))
    return k if k or any(r in deps for r in refs) else None


def attach(findings: list, facts: Facts) -> int:
    """Set ``signals`` on the findings the facts say something about. Returns how many got any."""
    by_comp = component_services(facts.services, facts.component_files)
    deps, users = dependency_users(facts.dependencies)
    # everything a component started at boot depends on, through any number of libraries
    reached = boot_reached(by_comp, deps)
    n = 0
    for f in findings:
        sig: dict[str, Any] = {}
        refs = [f.component] + [r for r in (f.affects or []) if r != f.component]
        if facts.services:
            ss = sorted((s for r in refs for s in by_comp.get(r, ())), key=lambda s: (not s.get("enabled"), s["name"]))
            if ss:
                sig.update(service_facts(ss))
            if any(r in reached for r in refs):
                sig["used_by_boot_service"] = True
        k = linked_by(refs, users, deps)
        if k is not None:
            sig["linked_by"] = k
        if any(e[:1] == ["hint"] for s in f.applicability for e in s.get("evidence") or []) and not f.analysis:
            sig["probably_not_built"] = True
        if sig:
            f.signals = sig
            n += 1
    return n
