"""Apply a reviewed change to a truth file and log it.

    python bench/closed-source/adjudicate.py IMAGE COMPONENT --set key=value ... --reason "..." [--truth DIR]
    python bench/closed-source/adjudicate.py IMAGE COMPONENT --add-json '{...}' --reason "..."
    python bench/closed-source/adjudicate.py IMAGE COMPONENT --remove --reason "..."
    python bench/closed-source/adjudicate.py --batch CHANGES.json   (a list of the same, see batch())

``key`` is ``name``, ``version`` (empty value removes it), ``cpe``, ``purl``, ``type`` or a property
(``truth:aliases``, ``truth:detectable``, ...). Every change is appended to ADJUDICATION.md next to the truth
directory with the reason: the truth is only changed on evidence, and the log says what the evidence was.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

TOP = {"name", "version", "cpe", "purl", "type"}


def _walk(cs):
    for c in cs or []:
        yield c
        yield from _walk(c.get("components"))


def main(argv=None) -> int:
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser()
    ap.add_argument("image")
    ap.add_argument("component", help="the component's current name (or name@version)")
    ap.add_argument("--set", nargs="*", default=[])
    ap.add_argument("--add-json")
    ap.add_argument("--remove", action="store_true")
    ap.add_argument("--reason", required=True)
    ap.add_argument("--truth", type=Path, default=here / "truth")
    a = ap.parse_args(argv)
    path = a.truth / f"{a.image}.cdx.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    name, _, ver = a.component.partition("@")
    changes = []
    if a.add_json:
        c = json.loads(a.add_json)
        doc.setdefault("components", []).append(c)
        changes.append(f"added `{c.get('name')}@{c.get('version') or '-'}`")
    else:
        # name@version picks one build; name@- picks the build without a version
        hits = [c for c in _walk(doc.get("components")) if c.get("name") == name
                and (not ver or c.get("version") == ver or (ver == "-" and not c.get("version")))]
        if len(hits) != 1:
            raise SystemExit(f"{len(hits)} components named {a.component} in {path.name}")
        c = hits[0]
        if a.remove:
            def drop(cs):
                return [x for x in cs if x is not c] if cs else cs
            doc["components"] = drop(doc["components"])
            for x in _walk(doc["components"]):
                if x.get("components"):
                    x["components"] = drop(x["components"])
            changes.append(f"removed `{a.component}`")
        for kv in a.set:
            k, _, v = kv.partition("=")
            if k in TOP:
                old = c.get(k)
                if v:
                    c[k] = v
                else:
                    c.pop(k, None)
            else:
                props = c.setdefault("properties", [])
                p = next((p for p in props if p.get("name") == k), None)
                old = p.get("value") if p else None
                if p is None:
                    props.append({"name": k, "value": v})
                else:
                    p["value"] = v
            changes.append(f"`{a.component}` {k}: `{old}` -> `{v}`")
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    log = a.truth.parent / "ADJUDICATION.md"
    with log.open("a", encoding="utf-8") as f:
        for ch in changes:
            f.write(f"- **{a.image}**: {ch}. {a.reason}\n")
    print("\n".join(changes))
    return 0


def batch(path: str) -> int:
    """Apply a list of changes: [{"image", "component", "set": {k: v}, "add": {...}, "remove": true, "reason"}]."""
    for ch in json.loads(Path(path).read_text(encoding="utf-8-sig")):
        argv = [ch["image"], ch.get("component") or (ch.get("add") or {}).get("name", "-"), "--reason", ch["reason"]]
        if ch.get("add"):
            argv += ["--add-json", json.dumps(ch["add"], ensure_ascii=False)]
        elif ch.get("remove"):
            argv += ["--remove"]
        else:
            argv += ["--set"] + [f"{k}={v}" for k, v in ch["set"].items()]
        main(argv)
    return 0


if __name__ == "__main__":
    import sys
    if len(sys.argv) == 3 and sys.argv[1] == "--batch":
        raise SystemExit(batch(sys.argv[2]))
    raise SystemExit(main())
