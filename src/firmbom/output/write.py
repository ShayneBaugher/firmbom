"""Writing a scan result's documents: CycloneDX, SPDX 2 and 3, scan.json, the vulnerability CSV, OpenVEX and
CSAF, tree.jsonl and the HTML report. Moved from scan.py unchanged."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..audit.compliance import license_compliance
from ..core.clean import json_text, no_surrogates
from .serialize import SUMMARY_LIST, component_dict as _comp_dict


def completeness_detail(res: Any) -> dict[str, Any]:
    """What the scan could not look at: components missing from an SBOM are only as trustworthy as this is empty."""
    st = res.tree.stats
    cov = res.coverage
    packed_data = max(cov.get("unexplained_high_entropy_bytes", 0), cov.get("opaque_high_entropy_bytes", 0))
    # an image that is mostly encrypted or packed data is not "complete" however cleanly its parts unpacked
    mostly_opaque = packed_data >= (1 << 20) or (st.input_bytes and packed_data * 20 >= st.input_bytes)
    reasons = completeness(res)
    return {
        # one record: the scan status, the CLI exit and every writer agree (completeness() states the reasons)
        "complete": not reasons,
        "reasons": reasons,
        "errors": len(res.errors),
        "mostly_opaque": bool(mostly_opaque),
        "packed_executables": len(res.packed),
        "unexplained_bytes": cov.get("unexplained_bytes", 0),
        "probably_encrypted_or_compressed_bytes": max(cov.get("unexplained_high_entropy_bytes", 0),
                                                      cov.get("opaque_high_entropy_bytes", 0)),
        "containers_not_extracted": len(st.unextracted_containers),
        "carved_containers_failed": len(st.carve_failures),
        "limits_hit": len(st.limits_hit),
    }


def completeness(res: Any) -> list[str]:
    """Why a scan is not complete (empty when it is): detector or parser errors, limits that stopped
    extraction, and images that are partial, unresolved, unprocessed or not extracted. A scan is "complete"
    only when this is empty; the CLI exits 4 otherwise, and every output states it."""
    out = []
    st = res.tree.stats
    if res.errors:
        out.append(f"{len(res.errors)} errors (scan.json 'errors')")
    if st.limits_hit:
        shown = "; ".join(str(x)[:240] for x in st.limits_hit[:3])
        out.append(f"{len(st.limits_hit)} limits reached (scan.json 'limits_hit'): {shown}")
    if st.unextracted_containers:
        out.append(f"{len(st.unextracted_containers)} containers not extracted")
    if st.carve_failures:
        out.append(f"{len(st.carve_failures)} carved containers failed to unpack")
    if res.packed:
        out.append(f"{len(res.packed)} packed executables not analysed")
    cov = res.coverage or {}
    opaque = max(cov.get("unexplained_high_entropy_bytes", 0), cov.get("opaque_high_entropy_bytes", 0))
    if opaque >= (1 << 20) or (st.input_bytes and opaque * 20 >= st.input_bytes):
        out.append(f"{opaque} bytes look encrypted or compressed with an unknown scheme")
    by: dict[str, int] = {}
    for img in res.images:
        if img.get("status") not in ("complete", None):
            by[img["status"]] = by.get(img["status"], 0) + 1
    for status in sorted(by):
        out.append(f"{by[status]} {status} image(s) (scan.json 'images')")
    return out


def _json(doc: Any, **kw: Any) -> str:
    """``json.dumps`` for a document that leaves firmbom: a file name that is not UTF-8 reaches it as a lone
    surrogate, which strict JSON readers refuse."""
    return json_text(json.dumps(doc, **kw))


def write_outputs(res: Any, outdir: Path, formats: list[str], timings: bool = False,
                  cdx_version: str = "1.6") -> dict[str, Path]:
    from .cyclonedx import to_cyclonedx
    from .report import to_html
    from .spdx import to_spdx
    from .spdx3 import to_spdx3

    outdir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    # results built elsewhere (an imported SBOM, a test's stand-in) may not carry the identification coverage
    ident = getattr(res, "coverage_identification", None) or {}
    unidentified = getattr(res, "unidentified", None) or []
    exposure = getattr(res, "exposure", None) or {}
    scan_info = {**{k: v for k, v in res.info.items() if not isinstance(v, dict)}, **{f"coverage.{k}": v for k, v in res.coverage.items()},
                 **{f"coverage_identification.{k}": v for k, v in ident.items()
                    if v is not None and not isinstance(v, (dict, list))}}
    if res.vulnerabilities and res.vulnerabilities.get("database"):
        scan_info["vulnerability_database"] = json.dumps(res.vulnerabilities["database"], sort_keys=True)
    if "cyclonedx" in formats:
        p = outdir / "sbom.cdx.json"
        vulns = res.vulnerabilities["findings"] if res.vulnerabilities else None
        not_assessed = {r["component"]: r["reason"] for r in (res.vulnerabilities or {}).get("not_assessed", [])}
        p.write_text(_json(to_cyclonedx(res.components, res.root, res.dependencies, scan_info, vulns,
                                             spec_version=cdx_version, exposure=exposure,
                                             not_assessed=not_assessed or None, packs=res.info.get("packs")),
                                   indent=1), encoding="utf-8", newline="\n")  # LF on every platform
        written["cyclonedx"] = p
    if "spdx" in formats:
        p = outdir / "sbom.spdx.json"
        p.write_text(_json(to_spdx(res.components, res.root, res.dependencies, res.root.name, res.info), indent=1),
                     encoding="utf-8", newline="\n")
        written["spdx"] = p
    if "spdx3" in formats:
        p = outdir / "sbom.spdx3.json"
        p.write_text(_json(to_spdx3(res.components, res.root, res.dependencies, res.root.name, res.info),
                                indent=1), encoding="utf-8", newline="\n")
        written["spdx3"] = p
    if "json" in formats:
        p = outdir / "scan.json"
        p.write_text(_json({
            "root": _comp_dict(res.root), "components": [_comp_dict(c) for c in res.components],
            "dependencies": res.dependencies, "images": res.images, "info": res.info, "coverage": res.coverage, "errors": res.errors[:2000],
            # the summary ("unidentified" is the count), and the first SUMMARY_LIST unidentified executables
            # (--unidentified writes all of them)
            **({"coverage_identification": {**ident, "unidentified_files": unidentified[:SUMMARY_LIST]}}
               if ident else {}),
            # firmbom:exposure:* by bom-ref (the properties the CycloneDX components carry); the components above
            # stay as they are
            **({"exposure": dict(sorted(exposure.items()))} if exposure else {}),
            "unextracted": res.tree.stats.unextracted_containers[:2000], "limits_hit": res.tree.stats.limits_hit[:500],
            "carve_failures": res.tree.stats.carve_failures[:500],
            "packed_executables": res.packed[:500],
            "completeness": completeness_detail(res),
            "license_compliance": license_compliance(res),
            **({"hardening": res.hardening} if res.hardening else {}),
            **({"credentials": res.credentials} if res.credentials else {}),
            # present whenever the secrets scan ran: an empty findings list is evidence that it found nothing
            **({"secrets": res.secrets} if res.secrets else {}),
            **({"configuration": res.configuration} if res.configuration else {}),
            # always present once the analysis ran: its budget record must not vanish when there are no findings
            **({"weaknesses": res.weaknesses} if res.weaknesses.get("findings") or res.weaknesses.get("analysis")
               else {}),
            **({"kernel_configs": res.kernel_configs} if res.kernel_configs else {}),
            **({"applicability_facts": res.applicability_facts} if res.applicability_facts else {}),
            # K5's shipped-version index, so `firmbom vulns` on this file assesses as the live scan did
            **({"distro_pack": res.distro_pack} if getattr(res, "distro_pack", None) else {}),
            **({"toolchain": res.toolchain} if res.toolchain else {}),
            **({"vulnerabilities": res.vulnerabilities} if res.vulnerabilities else {}),
            **({"timings": res.timings} if timings else {}),
        }, indent=1, default=str), encoding="utf-8", newline="\n")
        written["json"] = p
    if res.vulnerabilities:
        from .vulns import findings_csv
        p = outdir / "vulnerabilities.csv"
        p.write_text(no_surrogates(findings_csv(res.vulnerabilities["findings"])), encoding="utf-8", newline="")
        written["csv"] = p
    if res.vulnerabilities and ("openvex" in formats or "csaf" in formats):
        from .docid import document_time, input_key
        from ..vex_io import entries_from_findings, revise, write_document
        comps = {c.bom_ref: {"name": c.name, "version": c.version, "purl": c.purl, "cpe": c.cpe,
                             "hashes": c.hashes} for c in res.components}
        entries, vmeta = revise(entries_from_findings(res.vulnerabilities["findings"], comps), None, None,
                                document_time(res.root), input_key(res.root))
        for fmt, name in (("openvex", "vex.openvex.json"), ("csaf", "vex.csaf.json")):
            if fmt in formats:
                p = outdir / name
                p.write_text(json_text(write_document(fmt, entries, vmeta)), encoding="utf-8", newline="\n")
                written[fmt] = p
    if "tree" in formats:
        p = outdir / "tree.jsonl"
        with open(p, "w", encoding="utf-8", newline="\n") as f:
            for d in res.tree.to_jsonable():
                d["component"] = res.file_owner.get(d["path"])
                f.write(json.dumps(d, default=str) + "\n")
        written["tree"] = p
    if "html" in formats:
        p = outdir / "report.html"
        p.write_text(no_surrogates(to_html(res)), encoding="utf-8", newline="\n")
        written["html"] = p
    return written
