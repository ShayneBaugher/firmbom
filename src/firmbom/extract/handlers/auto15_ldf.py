"""LIN description file (LDF) sections beyond signals and frames: ``Schedule_tables``, ``Sporadic_frames``,
``Event_triggered_frames``, ``Diagnostic_frames``, ``Signal_encoding_types`` and ``Signal_representation``.

Layout: the LIN 2.2A specification and ISO 17987-2 description-file grammar as implemented by the open ``ldfparser``
(<https://github.com/c4deszes/ldfparser>), read for the grammar only; the section and entry names are the specification's.

Output (added to the LDF handler's ``frames.txt`` / ``signals.txt``):

* ``schedules.txt``: ``table<TAB>index<TAB>entry<TAB>arguments<TAB>delay_ms`` (``entry`` is a frame name or a command such as
  ``AssignNAD``; ``arguments`` is the text inside its braces, if any).
* ``frames_other.txt``: ``kind<TAB>name<TAB>id<TAB>detail`` for sporadic (member frames), event-triggered (id, collision
  schedule table, member frames) and diagnostic frames (id).
* ``encodings.txt``: ``encoding<TAB>logical=N physical=N bcd=N ascii=N<TAB>signals`` (signals taken from
  ``Signal_representation``).

Nothing here decodes a signal value; it lists what the description declares.
"""

from __future__ import annotations

import re

from ..base import ExtractContext

MAX_ROWS = 100_000
_TOP = re.compile(r"([A-Za-z_]\w*)\s*\{")
_ENTRY = re.compile(r"([A-Za-z_]\w*)\s*(\{[^{}]{0,2000}\})?\s*delay\s+([0-9]+(?:\.[0-9]+)?)\s*ms\s*;")
_NAME = r"([A-Za-z_]\w*)"
_ID = r"(0[xX][0-9A-Fa-f]{1,4}|\d{1,3})"


def top_sections(text: str) -> dict[str, str]:
    """Bodies of the sections that open at brace depth 0 (``Name { ... }``); a later duplicate is ignored."""
    out: dict[str, str] = {}
    i, n = 0, len(text)
    while i < n:
        m = _TOP.search(text, i)
        if m is None:
            break
        depth, j = 1, m.end()
        while j < n and depth:
            c = text[j]
            depth += (c == "{") - (c == "}")
            j += 1
        out.setdefault(m.group(1), text[m.end():j - 1])
        i = j
    return out


def _blocks(body: str):
    """``(name, header, inner)`` of every ``name header { inner }`` at depth 0 of ``body`` (header = text before ``{``)."""
    i, n = 0, len(body)
    while i < n:
        b = body.find("{", i)
        if b < 0:
            return
        start = max(body.rfind(";", 0, b), body.rfind("}", 0, b)) + 1
        depth, j = 1, b + 1
        while j < n and depth:
            c = body[j]
            depth += (c == "{") - (c == "}")
            j += 1
        yield body[start:b].strip(), body[b + 1:j - 1]
        i = j


def _id(v: str) -> str:
    return f"{int(v, 0):#x}"


def describe(text: str, ctx: ExtractContext) -> dict[str, int]:
    """Add the listings for the sections found in the comment-stripped LDF ``text``; the counts go to the format info."""
    sec = top_sections(re.sub(r'"[^"\n]{0,500}"', '""', text))
    counts: dict[str, int] = {}
    rows: list[str] = []
    for tname, body in _blocks(sec.get("Schedule_tables", "")):
        ctx.check()
        if not re.fullmatch(_NAME, tname):
            continue
        for k, em in enumerate(_ENTRY.finditer(body)):
            args = " ".join((em.group(2) or "")[1:-1].split())
            rows.append("\t".join((tname, str(k), em.group(1), args, em.group(3))))
            if len(rows) >= MAX_ROWS:
                break
        counts["schedule_tables"] = counts.get("schedule_tables", 0) + 1
    if rows:
        counts["schedule_entries"] = len(rows)
        ctx.add_file("schedules.txt", ("\n".join(rows) + "\n").encode("utf-8", "replace"))
    other: list[str] = []
    for m in re.finditer(_NAME + r"\s*:\s*([^;{}]{1,2000});", sec.get("Sporadic_frames", "")):
        other.append("\t".join(("sporadic", m.group(1), "", "frames=" + ",".join(p.strip() for p in m.group(2).split(",") if p.strip()))))
    for m in re.finditer(_NAME + r"\s*:\s*([^;{}]{1,2000});", sec.get("Event_triggered_frames", "")):
        parts = [p.strip() for p in m.group(2).split(",") if p.strip()]
        table = ""
        if parts and re.fullmatch(_NAME, parts[0]):
            table = parts.pop(0)
        fid = _id(parts.pop(0)) if parts and re.fullmatch(_ID, parts[0]) else ""
        other.append("\t".join(("event", m.group(1), fid, f"collision_table={table} frames={','.join(parts)}")))
    for m in re.finditer(_NAME + r"\s*:\s*" + _ID + r"\s*\{", sec.get("Diagnostic_frames", "")):
        other.append("\t".join(("diagnostic", m.group(1), _id(m.group(2)), "")))
    other = other[:MAX_ROWS]
    if other:
        for kind in ("sporadic", "event", "diagnostic"):
            c = sum(1 for r in other if r.startswith(kind + "\t"))
            if c:
                counts[kind + "_frames"] = c
        ctx.add_file("frames_other.txt", ("\n".join(other) + "\n").encode("utf-8", "replace"))
    reps: dict[str, list[str]] = {}
    for m in re.finditer(_NAME + r"\s*:\s*([^;{}]{1,4000});", sec.get("Signal_representation", "")):
        reps[m.group(1)] = [s.strip() for s in m.group(2).split(",") if s.strip()]
    enc: list[str] = []
    for ename, inner in _blocks(sec.get("Signal_encoding_types", "")):
        ctx.check()
        c = {k: len(re.findall(rf"\b{k}_value\b", inner)) for k in ("logical", "physical", "bcd", "ascii")}
        enc.append("\t".join((ename, " ".join(f"{k}={v}" for k, v in c.items()), ",".join(reps.get(ename, [])))))
        if len(enc) >= MAX_ROWS:
            break
    if enc:
        counts["encoding_types"] = len(enc)
        ctx.add_file("encodings.txt", ("\n".join(enc) + "\n").encode("utf-8", "replace"))
    return counts
