"""W2 unsafe-API inventory and W4 CWE rules over the Capstone call records (see absint.py).

Each rule is a small function over one call record: the callee name, the abstract value of each argument register
at the call, and the classification of that value. A rule abstains when the value is unknown; it reports only when
the value is known to come from a non-literal source. Nothing here looks at function names of a test suite, and
nothing depends on a binary being a test case: the same rules run on any stripped ELF.

Classification of an argument value:

* ``literal``   a constant in a read-only section (a string literal in .rodata)
* ``dynamic``   a frame buffer that input may have written, a return value of an input or allocation API, a
                non-constant arithmetic result, or the address of a writable object
* ``None``      unknown: the rule abstains

Enabling: only the rules in ``DEFAULT_RULES`` run by default. Every other rule runs only when its id is passed in
``enabled`` (``analyze_view(view, enabled=...)``). A rule is enabled by default only when, on the Juliet tuning
split, it has nonzero recall and a good-binary false-positive rate within the scorer's bar, and on real distro
binaries it stays within the false-positive budget (see bench/fp_real_images.py).

Budget: ``analyze_view`` runs under an image-wide instruction cap. Binaries are examined only when they import a
wanted API; identical binaries (same sha256) are analysed once. Binaries that the cap stops are counted and listed
in the weaknesses section, never dropped silently.
"""

from __future__ import annotations

from typing import Any

from .absint import (ALLOC_ARGS, COPY_APIS, EXEC_APIS, FORMAT_APIS, INPUT_SOURCES, TEMP_APIS, analyze)
from ..core.elf import Elf, parse

# names the analysis looks at: rule APIs, the input and copy APIs that the taint and return summaries need, and
# the inventory-only names a reviewer looks at (reported with call counts, not classified)
INVENTORY_ONLY = frozenset({"memcpy", "memmove", "strncpy", "strncat", "scanf", "sscanf", "fscanf", "getenv",
                            "fgets", "read", "recv", "recvfrom", "rand", "srand", "random", "srandom", "mkstemp",
                            "tmpfile"})
HEAP_ALLOCATORS = frozenset({"malloc", "calloc", "realloc"})
RULE_APIS = frozenset(FORMAT_APIS) | frozenset(EXEC_APIS) | TEMP_APIS | COPY_APIS | frozenset(ALLOC_ARGS)
WANTED = frozenset(FORMAT_APIS) | frozenset(EXEC_APIS) | TEMP_APIS | COPY_APIS | frozenset(ALLOC_ARGS) | \
    INVENTORY_ONLY
MAX_BINARY_BYTES = 64 << 20
# image-wide cap on decoded plus simulated instructions (deterministic; no wall-clock input)
IMAGE_INSTRUCTION_CAP = 3_500_000
PER_BINARY_INSTRUCTIONS = 300_000
EXAMPLES = 20

RULES: dict[str, dict[str, Any]] = {
    "W4.CWE134.format": {"cwe": 134, "title": "format argument is not a literal"},
    "W4.CWE78.command": {"cwe": 78, "title": "command argument built at runtime"},
    "W4.CWE377.temp-name": {"cwe": 377, "title": "insecure temporary file name API"},
    "W4.CWE121.stack-copy": {"cwe": 121, "title": "unbounded copy into a stack buffer"},
    "W4.CWE122.heap-copy": {"cwe": 122, "title": "unbounded copy into a heap buffer"},
    "W4.CWE190.alloc-size": {"cwe": 190, "title": "arithmetic result used as an allocation size without a check"},
}
DEFAULT_RULES = frozenset({"W4.CWE134.format", "W4.CWE377.temp-name"})
# the APIs each rule looks at: a binary importing none of the enabled rules' APIs is not disassembled
_RULE_SINKS: dict[str, frozenset[str]] = {
    "W4.CWE134.format": frozenset(FORMAT_APIS),
    "W4.CWE78.command": frozenset(EXEC_APIS),
    "W4.CWE377.temp-name": TEMP_APIS,
    "W4.CWE121.stack-copy": COPY_APIS,
    "W4.CWE122.heap-copy": COPY_APIS,
    "W4.CWE190.alloc-size": frozenset(ALLOC_ARGS),
}


def rule_apis(enabled: frozenset[str]) -> frozenset[str]:
    """The APIs the enabled rules look at."""
    return frozenset().union(*(_RULE_SINKS.get(r, frozenset()) for r in enabled))


def _arg(args: tuple, i: int):
    """Argument ``i`` of a call record, None (unknown) when the arch passes it where the analysis does not look."""
    return args[i] if i < len(args) else None


def classify(elf: Elf, v, frame_tainted: frozenset = frozenset()) -> str | None:
    """literal / dynamic / None for one argument value. A frame address is dynamic only when input may have
    written that buffer (the call record's ``frame_tainted``); otherwise its content is unknown and the rule
    abstains, because a local buffer can equally hold a copied literal."""
    if v is None:
        return None
    kind = v[0]
    if kind == "c":
        s = elf.section_at(v[1])
        if s is None:
            return None
        return "dynamic" if s.writable else "literal"
    if kind == "frame":
        return "dynamic" if v[1] in frame_tainted else None
    if kind == "arith":
        return "dynamic"
    if kind == "ret":
        return "dynamic" if v[1] in INPUT_SOURCES else None
    return None


def _rules_for(elf: Elf, call: dict[str, Any], enabled: frozenset[str]) -> list[str]:
    name = call["callee"]
    args = call["args"]
    hits: list[str] = []
    tainted = call.get("frame_tainted", frozenset())
    if name in FORMAT_APIS and classify(elf, _arg(args, FORMAT_APIS[name]), tainted) == "dynamic":
        hits.append("W4.CWE134.format")
    if name in EXEC_APIS and classify(elf, _arg(args, EXEC_APIS[name]), tainted) == "dynamic":
        hits.append("W4.CWE78.command")
    if name in TEMP_APIS:
        hits.append("W4.CWE377.temp-name")
    if name in COPY_APIS:
        dest = _arg(args, 0)
        if dest is not None and dest[0] == "frame":
            hits.append("W4.CWE121.stack-copy")
        elif dest is not None and dest[0] == "ret" and dest[1] in HEAP_ALLOCATORS:
            hits.append("W4.CWE122.heap-copy")
    if name in ALLOC_ARGS:
        for i in ALLOC_ARGS[name]:
            if _arg(args, i) is not None and args[i][0] == "arith":
                hits.append("W4.CWE190.alloc-size")
                break
    return [h for h in hits if h in enabled]


def _imports(elf: Elf) -> set[str]:
    return {n for n in elf.dynsyms if n}


def analyze_binary(data: bytes, path: str, enabled: frozenset[str] = DEFAULT_RULES,
                   budget: int = PER_BINARY_INSTRUCTIONS) -> dict[str, Any] | None:
    """Findings and the inventory record for one ELF file, or None when it is not an ELF file. The inventory and
    the instruction use come back with the record; ``path`` only labels the findings."""
    elf = parse(data)
    if elf is None:
        return None
    imports = _imports(elf) & WANTED
    if not imports:
        return {"path": path, "arch": None, "findings": [], "inventory": None, "analysis": "no interesting import",
                "instructions": 0, "examined": False}
    if not imports & rule_apis(enabled):
        # no enabled rule can report here: the imports are listed, the code is not disassembled (call counts unknown)
        return {"path": path, "arch": None, "findings": [], "inventory": {"apis": {n: {"imported": True}
                                                                                   for n in sorted(imports)}},
                "analysis": "not disassembled: imports no API an enabled rule checks", "instructions": 0,
                "examined": False}
    res = analyze(elf, WANTED, budget_insns=budget)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    counts: dict[str, dict[str, int]] = {}
    for call in res.calls:
        name = call["callee"]
        c = counts.setdefault(name, {"calls": 0, "nonliteral": 0})
        c["calls"] += 1
        if name in FORMAT_APIS or name in EXEC_APIS:
            idx = FORMAT_APIS.get(name, EXEC_APIS.get(name))
            if classify(elf, _arg(call["args"], idx), call.get("frame_tainted", frozenset())) == "dynamic":
                c["nonliteral"] += 1
        for rule in _rules_for(elf, call, enabled):
            key = (rule, call["addr"])
            if key in seen:
                continue
            seen.add(key)
            meta = RULES[rule]
            finding = {"cwe": meta["cwe"], "path": path, "rule": rule, "title": meta["title"],
                       "api": name, "address": f"0x{call['addr']:x}", "line": 0}
            if call.get("via") is not None:
                finding["via"] = f"0x{call['via']:x}"  # the helper whose one-level summary carried the value
            findings.append(finding)
    apis = {n: {"imported": n in imports, **counts.get(n, {"calls": 0, "nonliteral": 0})}
            for n in sorted(imports)}
    status = "complete"
    if res.budget_exceeded:
        status = "partial: instruction budget reached"
    elif res.skipped:
        status = f"skipped: {res.skipped}"
    findings.sort(key=lambda f: (f["cwe"], f["address"]))
    return {"path": path, "arch": res.arch, "findings": findings,
            "inventory": {"apis": apis}, "analysis": status, "examined": True,
            "instructions": res.decoded_insns + res.simulated_insns,
            "decoded_insns": res.decoded_insns, "simulated_insns": res.simulated_insns,
            "blocks_simulated": res.blocks_simulated, "errors": []}


def analyze_view(view, enabled: frozenset[str] = DEFAULT_RULES,
                 cap: int = IMAGE_INSTRUCTION_CAP) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Run the analysis over the ELF files of a scan view. Returns (weakness findings, per-binary inventory, the
    image-level analysis summary). Identical files (same sha256) are analysed once; a binary that starts after the
    image cap is reached is counted as skipped for budget and listed in the summary."""
    findings: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] = []
    summary: dict[str, Any] = {"binaries_examined": 0, "binaries_deduplicated": 0, "binaries_skipped_budget": 0,
                               "binaries_partial": 0, "binaries_errors": 0, "binaries_not_disassembled": 0,
                               "instructions_used": 0,
                               "instruction_cap": cap, "rules_enabled": sorted(enabled),
                               "skipped_examples": []}
    cache: dict[str, dict[str, Any] | None] = {}
    # Under the image cap the order matters. Binaries that import a rule API go first (they are the ones a finding can
    # come from), then smaller files; ties by path, so the order is fixed.
    ranked = []
    needed = rule_apis(enabled)
    for n in view.nodes:
        if n.kind != "file" or n.fmt not in (None, "elf"):
            continue
        try:
            head = view.read(n, 4)
            if head != b"\x7fELF":
                continue
            elf_head = parse(view.read(n, MAX_BINARY_BYTES + 1))
            prio = 0 if elf_head is not None and (_imports(elf_head) & needed) else 1
        except Exception:  # noqa: BLE001 - ranking only; the analysis loop records its own errors
            prio = 1
        ranked.append((prio, n.size, n.path, n))
    ranked.sort(key=lambda x: (x[0], x[1], x[2]))
    for _prio, _size, path, node in ranked:
        try:
            if view.read(node, 4) != b"\x7fELF":
                continue
            data = view.read(node, MAX_BINARY_BYTES + 1)
            if len(data) > MAX_BINARY_BYTES:
                inventory.append({"path": path, "analysis": "skipped: larger than the analysis limit"})
                continue
            sha = getattr(node, "sha256", None)
            if sha and sha in cache:
                rec = cache[sha]
                summary["binaries_deduplicated"] += 1
            else:
                elf_ok = parse(data)
                if elf_ok is None or not (_imports(elf_ok) & WANTED):
                    rec = None
                else:
                    remaining = cap - summary["instructions_used"]
                    if remaining <= 0:
                        summary["binaries_skipped_budget"] += 1
                        if len(summary["skipped_examples"]) < EXAMPLES:
                            summary["skipped_examples"].append(path)
                        continue
                    rec = analyze_binary(data, path, enabled, min(PER_BINARY_INSTRUCTIONS, remaining))
                    summary["instructions_used"] += rec["instructions"]
                    if not rec["examined"]:
                        summary["binaries_not_disassembled"] += 1
                    else:
                        summary["binaries_examined"] += 1
                    if rec["analysis"].startswith("partial"):
                        summary["binaries_partial"] += 1
                if sha:
                    cache[sha] = rec
        except Exception as e:  # noqa: BLE001 - one binary never stops the scan; the loss is recorded
            summary["binaries_errors"] += 1
            inventory.append({"path": path, "analysis": f"error: {type(e).__name__}"})
            continue
        if rec is None:
            continue
        findings.extend(dict(f, path=path) for f in rec["findings"])
        if rec.get("inventory"):
            inventory.append({"path": path, "arch": rec["arch"], "analysis": rec["analysis"],
                              "apis": rec["inventory"]["apis"]})
    findings.sort(key=lambda f: (f["path"], f["cwe"], f["address"]))
    inventory.sort(key=lambda r: r["path"])
    summary["skipped_examples"].sort()
    return findings, inventory, summary
