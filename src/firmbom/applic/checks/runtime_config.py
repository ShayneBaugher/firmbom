"""Configured layer: the shipped configuration leaves the vulnerable feature switched off.

Rules are reviewed data (``data/config_rules.json``): the setting that switches the feature on, where it can
be given, and its default. Facts are the configuration files the scan read (``applicability_facts.configs``).

A verdict of this layer is of a different kind from the others: a device owner can change configuration after
release. So "does not apply" here means *not affected as configured*; ``decide`` counts it only on request
(``--trust-configured``).

The feature is on when any place it can be set says so. It is off only when every such place found in the image
says off (or is silent with an off default) and at least one was found. Preconditions, else "unknown":
  * a configuration of the family is in the image;
  * the setting is not inside a conditional block, and no unread file could set it (sshd Include that could
    not be read, dnsmasq conf-dir);
  * no service of the component is started with a command-line option that switches the feature on. An init
    script that mentions the option decides nothing by itself, unless the image's own configuration system
    (UCI) is one of the places the rule names: then the script only passes that setting on.
"""

from __future__ import annotations

import json
import sqlite3
from functools import lru_cache
from pathlib import Path

from ..model import Facts, Step

NAME = "runtime-config"
_DATA = Path(__file__).resolve().parents[2] / "data" / "config_rules.json"


@lru_cache(maxsize=1)
def load() -> dict:
    try:
        d = json.loads(_DATA.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d.get("rules") if isinstance(d.get("rules"), dict) else {}


def _state(src: dict, cfg: dict) -> tuple[str, str]:
    """("on" | "off" | "unknown", what the file says) for one source in one configuration file."""
    key = str(src["key"])
    where = cfg.get("file") or cfg.get("path") or "?"
    if key in (cfg.get("conditional") or ()):
        return "unknown", f"{where} sets {key} inside a conditional block"
    vals = (cfg.get("values") or {}).get(key)
    if vals is None:
        if cfg.get("open"):
            return "unknown", f"{where} does not set {key}, but includes files that were not read"
        if src.get("default", None) is None and "on" in src:
            return "off", f"{where} does not set {key}"
        vals, said = [src.get("default")], f"{where} does not set {key} (default {src.get('default')})"
    else:
        said = f"{where} sets {key}" + (f" {vals[0]}" if vals[0] != "" else "")
    low = [str(v).strip().lower() for v in vals]
    if "on" in src:
        on = "*" in src["on"] or any(v in [str(x).lower() for x in src["on"]] for v in low)
    else:
        on = any(v not in [str(x).lower() for x in src.get("off") or []] for v in low)
    return ("on" if on else "off"), said


def check(con: sqlite3.Connection, findings: list, facts: Facts) -> dict[int, Step]:
    out: dict[int, Step] = {}
    rules = load()
    if not findings or not rules:
        return out
    by_family: dict[str, list[dict]] = {}
    for c in facts.configs:
        by_family.setdefault(str(c.get("family")), []).append(c)
    owners: dict[str, list[str]] = {}
    for ref, files in facts.component_files.items():
        for p in files:
            owners.setdefault(p, []).append(ref)
    for i, f in enumerate(findings):
        rule = rules.get(f.id)
        if not isinstance(rule, dict):
            continue
        names = {str(f.project or "").lower(), str(f.name or "").lower()}
        if not any(n == p or n.startswith(p + "-") for n in names for p in rule.get("products") or []):
            continue
        feature = str(rule.get("feature") or "the feature")
        basis = str(rule.get("basis") or "reviewed rule")
        states: list[tuple[str, str, str]] = []
        for src in rule.get("sources") or []:
            for cfg in by_family.get(str(src.get("family")), ()):
                # a UCI setting lives in the one file its key names (dhcp.dnsmasq.dnssec: /etc/config/dhcp)
                if src.get("family") == "uci" and \
                        str(cfg.get("file") or "").rsplit("/", 1)[-1] != str(src["key"]).split(".", 1)[0]:
                    continue
                st, said = _state(src, cfg)
                states.append((st, said, str(cfg.get("path") or "")))
        ev = tuple(("config", p) for _, _, p in states if p)
        if not states:
            out[i] = Step("configured", NAME, "unknown",
                          f"this needs {feature} ({basis}); no configuration that sets it was found in the image")
            continue
        said = "; ".join(s for _, s, _ in states)
        if any(st == "on" for st, _, _ in states):
            out[i] = Step("configured", NAME, "applies", f"this needs {feature} ({basis}); {said}", evidence=ev)
            continue
        if any(st == "unknown" for st, _, _ in states):
            out[i] = Step("configured", NAME, "unknown", f"this needs {feature} ({basis}); {said}", evidence=ev)
            continue
        # command lines can switch it on too
        flags = {str(x) for x in rule.get("flags") or []}
        refs = set([f.component] + list(f.affects or []))
        uci = any(str(s.get("family")) == "uci" and by_family.get("uci") for s in rule.get("sources") or [])
        verdict = None
        for s in facts.services:
            if not flags & set(s.get("options") or ()):
                continue
            if not any(r in refs for p in s.get("files") or [] for r in owners.get(p, ())):
                continue
            hit = sorted(flags & set(s["options"]))[0]
            if s.get("kind") in ("systemd", "inetd", "inittab"):
                verdict = ("applies", f"{s.get('unit')} starts it with {hit}")
                break
            if not uci:
                verdict = ("unknown", f"the init script {s.get('unit')} mentions {hit}; whether it passes it is not known")
        if verdict:
            out[i] = Step("configured", NAME, verdict[0], f"this needs {feature} ({basis}); {said}; {verdict[1]}", evidence=ev)
            continue
        out[i] = Step("configured", NAME, "does_not_apply",
                      f"this needs {feature} ({basis}); as shipped it is off: {said}", "requires_configuration", ev)
    return out
