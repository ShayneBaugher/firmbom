"""Validate firmbom's VEX documents with the official validators.

For every tuning item (a firmbom scan.json under the bench runs) that has vulnerability findings, writes the OpenVEX,
CSAF 2.0 and CycloneDX VEX documents with the same code the scan and vulns commands use, then checks them:

- OpenVEX 0.2.0: the bundled JSON schema (src/firmbom/data/schemas), and `vexctl merge` (parses and merges the
  document with itself);
- CSAF 2.0: the BSI secvisogram csaf-validator-lib (mandatory, optional and informative tests), run with node;
- CycloneDX VEX: `cyclonedx validate` (JSON, specification 1.6).

Prints a line per document and writes a JSON report. Exit status 1 when any mandatory check fails.

Usage:
  python bench/validate_vex.py [--runs D:\\firmbom-bench\\runs] [--tools D:\\firmbom-work\\tools]
                               [--work D:\\firmbom-work\\tmp-int\\vex-validate] [--report FILE] [--only SUBSTRING]

The tools are not part of the repository: download them into --tools (vexctl, cyclonedx-cli, the gocsaf release for
its csaf_validator, and `npm install @secvisogram/csaf-validator-lib` in --tools/csaf-npm with run-csaf.mjs beside it).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from firmbom.cli import _sbom_reference_time  # noqa: E402
from firmbom.output.docid import _input_key  # noqa: E402
from firmbom.output.vulns import cdx_vulnerabilities  # noqa: E402
from firmbom.vex_io import entries_from_findings, revise, write_document  # noqa: E402

SCHEMA = ROOT / "src" / "firmbom" / "data" / "schemas" / "openvex-0.2.0.schema.json"


def tuning_items(runs: Path, only: str | None, series: tuple[str, ...] = ("F", "B")):
    """The scan.json files of the tuning series (corpus F and B) under runs/<series>/firmbom."""
    seen = set()
    for s in series:
        for pattern in (f"{s}/firmbom/*/scan.json", f"{s}/firmbom/*/*/scan.json"):
            yield from _items(runs, pattern, only, seen)


def _items(runs: Path, pattern: str, only: str | None, seen: set):
    for scan in sorted(runs.glob(pattern)):
        if only and only not in str(scan):
            continue
        key = str(scan.parent)
        if key in seen:
            continue
        seen.add(key)
        yield scan


def make_documents(scan: Path, out: Path) -> dict[str, Path] | None:
    doc = json.loads(scan.read_text(encoding="utf-8"))
    vulns = doc.get("vulnerabilities") or {}
    findings = vulns.get("findings") or []
    if not findings:
        return None
    comps = {c["bom_ref"]: c for c in doc.get("components") or [] if c.get("bom_ref")}
    seed = _input_key_of(doc["root"])
    now = _sbom_reference_time(scan)
    entries, meta = revise(entries_from_findings(findings, comps), None, None, now, seed)
    out.mkdir(parents=True, exist_ok=True)
    paths = {}
    for fmt, name in (("openvex", "vex.openvex.json"), ("csaf", "vex.csaf.json")):
        paths[fmt] = out / name
        paths[fmt].write_text(write_document(fmt, entries, meta), encoding="utf-8", newline="\n")
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": meta["version"],
           "vulnerabilities": cdx_vulnerabilities(findings)}
    paths["cdx"] = out / "vex.cdx.json"
    paths["cdx"].write_text(json.dumps(cdx, indent=1), encoding="utf-8")
    return paths


def _input_key_of(root: dict) -> str:
    return (root.get("hashes") or {}).get("SHA-256") or root.get("name") or ""


def _openvex_errors(doc: dict) -> list:
    """The OpenVEX schema, checked per statement: jsonschema's uniqueItems over every statement is quadratic.
    Statement uniqueness is checked by hashing the canonical form of each statement instead."""
    import hashlib
    from jsonschema import Draft202012Validator
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    statements = doc.get("statements")
    top = {k: v for k, v in doc.items() if k != "statements"}
    top_schema = json.loads(json.dumps(schema))
    top_schema["properties"]["statements"] = {"type": "array", "minItems": 1}
    top_schema["required"] = [r for r in top_schema.get("required", []) if r != "statements"]
    top_schema["required"].append("statements")
    errors = list(Draft202012Validator(top_schema).iter_errors({**top, "statements": statements or []}))
    item_schema = {"$schema": schema["$schema"], "$defs": schema["$defs"], "type": "object",
                   "properties": {"s": schema["properties"]["statements"]["items"]}}
    validator = Draft202012Validator(item_schema)
    seen = set()
    for i, st in enumerate(statements or []):
        for err in validator.iter_errors({"s": st}):
            errors.append(err)
        digest = hashlib.sha256(json.dumps(st, sort_keys=True).encode("utf-8")).hexdigest()
        if digest in seen:
            errors.append(f"statement {i} duplicates an earlier one")
        seen.add(digest)
    return errors


def check_openvex(path: Path, tools: Path) -> list[dict]:
    results = []
    errors = _openvex_errors(json.loads(path.read_text(encoding="utf-8")))
    results.append({"check": "openvex-0.2.0 schema", "mandatory": True, "pass": not errors,
                    "detail": "; ".join(str(getattr(e, "message", e)) for e in errors[:3])})
    proc = subprocess.run([str(tools / "vexctl.exe"), "merge", str(path), str(path)], capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=120)
    merged_ok = proc.returncode == 0
    if merged_ok:
        try:
            json.loads(proc.stdout)
        except ValueError:
            merged_ok = False
    results.append({"check": "vexctl merge", "mandatory": True, "pass": merged_ok,
                    "detail": (proc.stderr or "").strip()[-300:]})
    return results


def check_csaf(path: Path, tools: Path) -> list[dict]:
    proc = subprocess.run(["node", str(tools / "csaf-npm" / "run-csaf.mjs"), str(path)], capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=900, cwd=str(tools / "csaf-npm"))
    if proc.returncode != 0:
        return [{"check": "csaf validator run", "mandatory": True, "pass": False,
                 "detail": (proc.stderr or proc.stdout)[-400:]}]
    data = json.loads(proc.stdout)
    results = []
    for label, mandatory in (("mandatory", True), ("optional", False), ("informative", False)):
        for t in data.get(label, []):
            failed = not t.get("isValid", False)
            results.append({"check": f"csaf {label} {t['name']}", "mandatory": mandatory, "pass": not failed,
                            "detail": "; ".join(t.get("errors") or [])[:300]})
    return results


def check_cdx(path: Path, tools: Path) -> list[dict]:
    proc = subprocess.run([str(tools / "cyclonedx.exe"), "validate", "--input-file", str(path),
                           "--input-format", "json", "--input-version", "v1_6", "--fail-on-errors"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300)
    return [{"check": "cyclonedx-cli validate 1.6", "mandatory": True, "pass": proc.returncode == 0,
             "detail": ((proc.stdout or "") + (proc.stderr or "")).strip()[-400:]}]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runs", type=Path, default=Path(r"D:\firmbom-bench\runs"))
    ap.add_argument("--tools", type=Path, default=Path(r"D:\firmbom-work\tools"))
    ap.add_argument("--work", type=Path, default=Path(r"D:\firmbom-work\tmp-int\vex-validate"))
    ap.add_argument("--report", type=Path, default=None)
    ap.add_argument("--only", default=None, help="only tuning items whose path contains this text")
    a = ap.parse_args()

    report = []
    for scan in tuning_items(a.runs, a.only):
        item = str(scan.parent.relative_to(a.runs))
        docs = make_documents(scan, a.work / item.replace("\\", "_").replace("/", "_"))
        if docs is None:
            continue
        checks = {"openvex": check_openvex(docs["openvex"], a.tools), "csaf": check_csaf(docs["csaf"], a.tools),
                  "cdx": check_cdx(docs["cdx"], a.tools)}
        for fmt, rows in checks.items():
            ok = all(r["pass"] for r in rows if r["mandatory"])
            failed = [r["check"] for r in rows if not r["pass"]]
            print(f"{'PASS' if ok else 'FAIL'} {item} {fmt}" + (f"  failed: {', '.join(failed)}" if failed else ""))
            report.append({"item": item, "format": fmt, "pass": ok, "checks": rows,
                           "document": str(docs[fmt])})
    if a.report:
        a.report.write_text(json.dumps(report, indent=1), encoding="utf-8")
    return 0 if report and all(r["pass"] for r in report) else 1


if __name__ == "__main__":
    raise SystemExit(main())
