"""W2 unsafe-API inventory and W4 CWE rules over the Capstone call records (see absint.py).

Each rule is a small function over one call record: the callee name, the abstract value of each argument register
at the call, and the classification of that value. A rule abstains when the value is unknown; it reports only when
the value is known to come from a non-literal source. Nothing here looks at function names of a test suite, and
nothing depends on a binary being a test case: the same rules run on any stripped ELF.

Classification of an argument value:

* ``literal``   a constant in a read-only section (a string literal in .rodata)
* ``dynamic``   a frame address (a local buffer), a return value of an input or allocation API, a non-constant
                arithmetic result, or the address of a writable object
* ``None``      unknown: the rule abstains
"""

from __future__ import annotations

from typing import Any, Callable

from .absint import analyze
from .elfmap import Elf, parse

FORMAT_APIS = {"printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "dprintf": 1, "syslog": 1,
               "asprintf": 1, "vprintf": 0, "vfprintf": 1, "vsprintf": 1, "vsnprintf": 2,
               "wprintf": 0, "fwprintf": 1, "swprintf": 2, "vwprintf": 0, "vfwprintf": 1, "vswprintf": 2}
EXEC_APIS = {"system": 0, "popen": 0, "execl": 0, "execlp": 0, "execle": 0, "execv": 0, "execvp": 0,
             "execve": 0}
TEMP_APIS = frozenset({"tmpnam", "tempnam", "mktemp"})
COPY_APIS = frozenset({"gets", "strcpy", "strcat"})
ALLOC_ARGS = {"malloc": (0,), "calloc": (0, 1), "realloc": (1,)}
# inventory-only names: the APIs a reviewer looks at, reported with call counts and not classified
INVENTORY_ONLY = frozenset({"memcpy", "memmove", "strncpy", "strncat", "scanf", "sscanf", "fscanf", "getenv",
                            "fgets", "read", "recv", "recvfrom", "fopen", "open", "bcopy", "memset", "rand", "srand",
                            "random", "srandom", "mkstemp", "tmpfile", "strdup", "free"})
INPUT_SOURCES = frozenset({"getenv", "fgets", "gets", "read", "recv", "recvfrom", "fread", "getline", "malloc",
                           "calloc", "realloc", "strdup"})
HEAP_ALLOCATORS = frozenset({"malloc", "calloc", "realloc"})
WANTED = frozenset(FORMAT_APIS) | frozenset(EXEC_APIS) | TEMP_APIS | COPY_APIS | frozenset(ALLOC_ARGS) | \
    INVENTORY_ONLY | frozenset({"fopen", "open"})
MAX_BINARY_BYTES = 64 << 20

RULES: dict[str, dict[str, Any]] = {
    "W4.CWE134.format": {"cwe": 134, "title": "format argument is not a literal"},
    "W4.CWE78.command": {"cwe": 78, "title": "command argument built at runtime"},
    "W4.CWE377.temp-name": {"cwe": 377, "title": "insecure temporary file name API or predictable /tmp path"},
    "W4.CWE121.stack-copy": {"cwe": 121, "title": "unbounded copy into a stack buffer"},
    "W4.CWE122.heap-copy": {"cwe": 122, "title": "unbounded copy into a heap buffer"},
    "W4.CWE190.alloc-size": {"cwe": 190, "title": "arithmetic result used as an allocation size without a check"},
}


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


def _rules_for(elf: Elf, call: dict[str, Any]) -> list[str]:
    name = call["callee"]
    args = call["args"]
    hits: list[str] = []
    tainted = call.get("frame_tainted", frozenset())
    if name in FORMAT_APIS and classify(elf, args[FORMAT_APIS[name]], tainted) == "dynamic":
        hits.append("W4.CWE134.format")
    if name in EXEC_APIS and classify(elf, args[EXEC_APIS[name]], tainted) == "dynamic":
        hits.append("W4.CWE78.command")
    if name in TEMP_APIS:
        hits.append("W4.CWE377.temp-name")
    if name in COPY_APIS:
        dest = args[0]
        if dest is not None and dest[0] == "frame":
            hits.append("W4.CWE121.stack-copy")
        elif dest is not None and dest[0] == "ret" and dest[1] in HEAP_ALLOCATORS:
            hits.append("W4.CWE122.heap-copy")
    if name in ALLOC_ARGS:
        for i in ALLOC_ARGS[name]:
            if args[i] is not None and args[i][0] == "arith":
                hits.append("W4.CWE190.alloc-size")
                break
    return hits


def _imports(elf: Elf) -> set[str]:
    return {n for n in elf.dynsyms if n}


def analyze_binary(data: bytes, path: str) -> dict[str, Any] | None:
    """Findings and the inventory record for one ELF file, or None when it is not an ELF file."""
    elf = parse(data)
    if elf is None:
        return None
    imports = _imports(elf) & WANTED
    if not imports:
        return {"path": path, "arch": None, "findings": [], "inventory": None, "analysis": "no interesting import"}
    res = analyze(elf, WANTED)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    counts: dict[str, dict[str, int]] = {}
    for call in res.calls:
        name = call["callee"]
        c = counts.setdefault(name, {"calls": 0, "nonliteral": 0})
        c["calls"] += 1
        if name in FORMAT_APIS or name in EXEC_APIS:
            idx = FORMAT_APIS.get(name, EXEC_APIS.get(name))
            if classify(elf, call["args"][idx], call.get("frame_tainted", frozenset())) == "dynamic":
                c["nonliteral"] += 1
        for rule in _rules_for(elf, call):
            key = (rule, call["addr"])
            if key in seen:
                continue
            seen.add(key)
            meta = RULES[rule]
            findings.append({"cwe": meta["cwe"], "path": path, "rule": rule, "title": meta["title"],
                             "api": name, "address": f"0x{call['addr']:x}", "line": 0})
    apis = {n: {"imported": n in imports, **counts.get(n, {"calls": 0, "nonliteral": 0})}
            for n in sorted(imports)}
    status = "complete"
    if res.budget_exceeded:
        status = "budget exceeded"
    elif res.skipped:
        status = f"skipped: {res.skipped}"
    findings.sort(key=lambda f: (f["cwe"], f["address"]))
    return {"path": path, "arch": res.arch, "findings": findings,
            "inventory": {"apis": apis}, "analysis": status,
            "decoded_insns": res.decoded_insns, "simulated_insns": res.simulated_insns,
            "blocks_simulated": res.blocks_simulated, "errors": []}


def analyze_view(view) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run the analysis over every ELF file of a scan view. Returns (weakness findings, per-binary inventory)."""
    findings: list[dict[str, Any]] = []
    inventory: list[dict[str, Any]] = []
    nodes = sorted(((n.path, n) for n in view.nodes if n.kind == "file"), key=lambda x: x[0])
    for path, node in nodes:
        try:
            if view.read(node, 4) != b"\x7fELF":
                continue
            data = view.read(node, MAX_BINARY_BYTES + 1)
            if len(data) > MAX_BINARY_BYTES:
                inventory.append({"path": path, "analysis": "skipped: larger than the analysis limit"})
                continue
            rec = analyze_binary(data, path)
        except Exception as e:  # noqa: BLE001 - one binary never stops the scan; the loss is recorded
            inventory.append({"path": path, "analysis": f"error: {type(e).__name__}"})
            continue
        if rec is None:
            continue
        findings.extend(rec["findings"])
        if rec.get("inventory"):
            inventory.append({"path": path, "arch": rec["arch"], "analysis": rec["analysis"],
                              "apis": rec["inventory"]["apis"]})
    findings.sort(key=lambda f: (f["path"], f["cwe"], f["address"]))
    return findings, inventory
