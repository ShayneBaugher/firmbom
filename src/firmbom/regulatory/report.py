"""Compliance reports: one framework's controls, their evidence, and three renderings (JSON, HTML, DOCX).

The layout is fixed for every framework: a summary, the per-control table, then the evidence appendix.
Output is deterministic. The report's time is the scan's own document time (SOURCE_DATE_EPOCH, else the
input's modification time, see output.docid); the wall clock is never read. File names inside the report are
the scan's file names, never absolute paths, so the same scan gives the same bytes on any machine. The DOCX
is built from the standard library with a fixed zip layout (sorted entries, fixed timestamps).
"""

from __future__ import annotations

import hashlib
import html
import io
import json
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

from .. import __version__
from ..output.docid import document_time
from .catalogue import load_all
from .evidence import STATUSES, Context, evaluate

DISCLAIMER = ("firmbom produces evidence from the scan. It does not decide that a framework is met: a person "
              "signs the report, and every control marked manual needs the evidence named in it.")
STATUS_LABEL = {"met": "Met", "not_met": "Not met", "manual": "Needs manual evidence", "not_applicable": "Not applicable"}
FORMATS = ("json", "html", "docx")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_context(scan_path: Path, sbom_path: Path | None = None, vex_paths: list[Path] | None = None) -> Context:
    """Read a scan.json, the SBOM beside it (or one given) and any VEX documents. Nothing is written."""
    scan_path = Path(scan_path)
    raw = scan_path.read_bytes()
    scan = json.loads(raw.decode("utf-8"))
    if sbom_path is None:
        cand = scan_path.parent / "sbom.cdx.json"
        sbom_path = cand if cand.exists() else None
    sbom_doc = sbom_raw = None
    if sbom_path is not None:
        sbom_raw = Path(sbom_path).read_bytes()
        sbom_doc = json.loads(sbom_raw.decode("utf-8"))
    vex_docs, vex_hashes = [], []
    for p in vex_paths or []:
        b = Path(p).read_bytes()
        vex_docs.append(json.loads(b.decode("utf-8")))
        vex_hashes.append(f"{Path(p).name} sha256={_sha256(b)}")
    return Context(scan=scan, scan_sha256=_sha256(raw), sbom=sbom_doc,
                   sbom_name=Path(sbom_path).name if sbom_path else "sbom.cdx.json",
                   sbom_sha256=_sha256(sbom_raw) if sbom_raw is not None else None,
                   vex=vex_docs, vex_sha256=vex_hashes)


def document_timestamp(scan: dict) -> str:
    """The scan's own timestamp, the same one the SBOM documents carry."""
    return document_time(SimpleNamespace(properties=(scan.get("root") or {}).get("properties") or {}))


def build_report(catalogue: dict, ctx: Context) -> dict[str, Any]:
    result = evaluate(catalogue, ctx)
    scan = ctx.scan
    appendix: dict[str, dict] = {}
    for c in result["controls"]:
        for r in c["rules"]:
            appendix.setdefault(r["id"], {"id": r["id"], "title": r["title"], "evidence": []})
            for e in r["evidence"]:
                if e["id"] not in {x["id"] for x in appendix[r["id"]]["evidence"]}:
                    appendix[r["id"]]["evidence"].append(e)
    return {
        "framework": catalogue["framework"],
        "title": catalogue["title"],
        "version": catalogue["version"],
        "catalogue_version": catalogue["catalogue_version"],
        "source": catalogue["source"],
        "review_status": catalogue["review_status"],
        "generated": document_timestamp(scan),
        "tool": {"name": "firmbom", "version": __version__},
        "inputs": {
            "scan": {"name": "scan.json", "sha256": ctx.scan_sha256},
            "sbom": {"name": ctx.sbom_name, "sha256": ctx.sbom_sha256} if ctx.sbom is not None else None,
            "vex": ctx.vex_sha256,
        },
        "scan_status": (scan.get("info") or {}).get("scan_status"),
        "summary": {"controls": len(result["controls"]), "counts": result["counts"],
                    "automated": result["automated"], "manual_only": result["manual_only"]},
        "disclaimer": DISCLAIMER,
        "controls": result["controls"],
        "appendix": [appendix[k] for k in sorted(appendix)],
    }


# --- JSON ---------------------------------------------------------------------------------------------------

def to_json(report: dict) -> str:
    return json.dumps(report, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


# --- HTML (self-contained: no scripts, fonts or images from elsewhere) --------------------------------------

_CSS = """
body{font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1d1f23;background:#fff;margin:0;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #d6d9de;padding-bottom:4px}
h3{font-size:14px;margin:14px 0 4px}.meta{color:#55595f;margin-bottom:14px}
table{border-collapse:collapse;width:100%;margin:6px 0 12px}th,td{border:1px solid #d6d9de;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f3f4f6}td.n{text-align:right;white-space:nowrap}code{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
.s-met{color:#17663a;font-weight:600}.s-not_met{color:#a4262c;font-weight:600}.s-manual{color:#7a5300;font-weight:600}
.s-not_applicable{color:#55595f}.note{background:#f7f7f8;border-left:3px solid #9aa0a6;padding:8px 10px;margin:10px 0}
@media (max-width:640px){body{padding:16px}table{display:block;overflow-x:auto}}
@media (prefers-color-scheme:dark){body{background:#16181c;color:#e8e9eb}th{background:#22252b}th,td,h2{border-color:#3a3e46}
.meta,.s-not_applicable{color:#a4a9b1}.note{background:#1d2026;border-color:#5c626b}.s-met{color:#6fd39a}.s-not_met{color:#ff8a8f}.s-manual{color:#f0c35a}}
"""


def _e(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _val(v: Any) -> str:
    if isinstance(v, (dict, list)):
        return json.dumps(v, sort_keys=True, ensure_ascii=False)
    return "" if v is None else str(v)


def to_html(report: dict) -> str:
    s = report["summary"]
    rows = []
    for c in report["controls"]:
        rows.append(
            f"<tr><td><code>{_e(c['id'])}</code></td><td>{_e(c['clause'])}</td><td>{_e(c['title'])}</td>"
            f"<td class=\"s-{c['status']}\">{_e(STATUS_LABEL[c['status']])}</td>"
            f"<td>{_e(c['judgement'])}</td><td>{'yes' if c['automated'] else 'no'}</td>"
            f"<td>{_e(c['manual_evidence'])}</td></tr>")
    details = []
    for c in report["controls"]:
        ev_rows = []
        for r in c["rules"]:
            ev_rows.append(f"<h3>{_e(r['id'])}: {_e(r['summary'])}</h3>")
            for e in r["evidence"]:
                ex = "".join(f"<li>{_e(x)}</li>" for x in e["examples"])
                ev_rows.append(f"<p><code>{_e(e['id'])}</code><br>field <code>{_e(e['field'])}</code>, value "
                               f"<code>{_e(_val(e['value']))}</code>" + (f"<ul>{ex}</ul>" if ex else "") + "</p>")
        details.append(f"<h3><code>{_e(c['id'])}</code> {_e(c['title'])}: "
                       f"<span class=\"s-{c['status']}\">{_e(STATUS_LABEL[c['status']])}</span></h3>"
                       f"<p>{_e(c['requirement'])}</p>"
                       + (f"<p class=\"note\">Manual evidence: {_e(c['manual_evidence'])}</p>"
                          if c["status"] != "not_applicable" else "")
                       + ("".join(ev_rows) if ev_rows else "<p>No automated rule applies to this control.</p>"))
    appendix = []
    for a in report["appendix"]:
        items = "".join(
            f"<tr><td><code>{_e(e['id'])}</code></td><td><code>{_e(e['field'])}</code></td>"
            f"<td><code>{_e(_val(e['value']))}</code></td><td>{_e('; '.join(e['examples']))}</td></tr>"
            for e in a["evidence"])
        appendix.append(f"<h3><code>{_e(a['id'])}</code> {_e(a['title'])}</h3><table><tr><th>Evidence</th>"
                        f"<th>Field in scan.json</th><th>Value</th><th>Examples</th></tr>{items}</table>")
    inputs = report["inputs"]
    sbom = f"{_e(inputs['sbom']['name'])} sha256 {_e(inputs['sbom']['sha256'])}" if inputs["sbom"] else "none"
    vex = "; ".join(_e(x) for x in inputs["vex"]) or "none"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(report['framework'])} compliance report</title><style>{_CSS}</style></head>
<body>
<h1>{_e(report['title'])}</h1>
<div class="meta">Framework {_e(report['framework'])} version {_e(report['version'])}, catalogue {_e(report['catalogue_version'])}.
Generated {_e(report['generated'])} by firmbom {_e(report['tool']['version'])}. Scan status: {_e(report['scan_status'])}.</div>
<div class="note">{_e(report['disclaimer'])} The clause texts are paraphrases: {_e(report['review_status'])}
Source: <a href="{_e(report['source']['url'])}">{_e(report['source']['title'])}</a></div>
<h2>Summary</h2>
<table><tr><th>Controls</th><th>Met</th><th>Not met</th><th>Needs manual evidence</th><th>Not applicable</th>
<th>Judged by scan</th><th>Manual only</th></tr>
<tr><td class="n">{s['controls']}</td><td class="n">{s['counts']['met']}</td><td class="n">{s['counts']['not_met']}</td>
<td class="n">{s['counts']['manual']}</td><td class="n">{s['counts']['not_applicable']}</td>
<td class="n">{s['automated']}</td><td class="n">{s['manual_only']}</td></tr></table>
<p>Inputs: scan.json sha256 <code>{_e(inputs['scan']['sha256'])}</code>; SBOM: {sbom}; VEX: {vex}.</p>
<h2>Controls</h2>
<table><tr><th>ID</th><th>Clause</th><th>Control</th><th>Status</th><th>Judgement</th><th>Scan evidence</th><th>Manual evidence needed</th></tr>
{''.join(rows)}</table>
<h2>Control detail</h2>
{''.join(details)}
<h2>Evidence appendix</h2>
{''.join(appendix) or '<p>No automated rule ran.</p>'}
</body></html>
"""


# --- DOCX (WordprocessingML written with the standard library) -------------------------------------------

_W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


def _run(text: str, bold: bool = False, size: int | None = None) -> str:
    rpr = ""
    if bold or size:
        rpr = "<w:rPr>" + ("<w:b/>" if bold else "") + (f'<w:sz w:val="{size}"/>' if size else "") + "</w:rPr>"
    return f'<w:r>{rpr}<w:t xml:space="preserve">{_xml_escape(text)}</w:t></w:r>'


def _para(text: str, bold: bool = False, size: int | None = None) -> str:
    return f"<w:p>{_run(text, bold, size)}</w:p>"


def _table(header: list[str], rows: list[list[str]]) -> str:
    def cell(t: str, bold: bool) -> str:
        return (f'<w:tc><w:tcPr><w:tcW w:w="0" w:type="auto"/></w:tcPr>'
                f'<w:p>{_run(t, bold, 16)}</w:p></w:tc>')
    borders = ("<w:tblBorders>" + "".join(f'<w:{b} w:val="single" w:sz="4" w:space="0" w:color="888888"/>'
                                          for b in ("top", "left", "bottom", "right", "insideH", "insideV"))
               + "</w:tblBorders>")
    out = [f'<w:tbl><w:tblPr><w:tblW w:w="5000" w:type="pct"/>{borders}</w:tblPr>']
    out.append("<w:tr>" + "".join(cell(h, True) for h in header) + "</w:tr>")
    for r in rows:
        out.append("<w:tr>" + "".join(cell(t, False) for t in r) + "</w:tr>")
    out.append("</w:tbl>")
    return "".join(out)


def to_docx(report: dict) -> bytes:
    s = report["summary"]
    body = [_para(report["title"], True, 32),
            _para(f"Framework {report['framework']} version {report['version']}, catalogue {report['catalogue_version']}."),
            _para(f"Generated {report['generated']} by firmbom {report['tool']['version']}. "
                  f"Scan status: {report['scan_status']}."),
            _para(report["disclaimer"]),
            _para(f"Clause texts are paraphrases: {report['review_status']}"),
            _para(f"Source: {report['source']['title']} ({report['source']['url']})"),
            _para("Summary", True, 26),
            _para(f"Controls {s['controls']}: met {s['counts']['met']}, not met {s['counts']['not_met']}, "
                  f"needs manual evidence {s['counts']['manual']}, not applicable {s['counts']['not_applicable']}. "
                  f"Judged by the scan: {s['automated']}; manual only: {s['manual_only']}."),
            _para(f"scan.json sha256 {report['inputs']['scan']['sha256']}"),
            _para("Controls", True, 26),
            _table(["ID", "Clause", "Control", "Status", "Judgement", "Manual evidence needed"],
                   [[c["id"], c["clause"], c["title"], STATUS_LABEL[c["status"]], c["judgement"], c["manual_evidence"]]
                    for c in report["controls"]]),
            _para("Evidence appendix", True, 26)]
    for a in report["appendix"]:
        body.append(_para(f"{a['id']}: {a['title']}", True))
        body.append(_table(["Evidence", "Field in scan.json", "Value", "Examples"],
                           [[e["id"], e["field"], _val(e["value"]), "; ".join(e["examples"])] for e in a["evidence"]]))
    document = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<w:document xmlns:w="{_W}"><w:body>{"".join(body)}'
                f'<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" '
                f'w:left="1134" w:header="708" w:footer="708" w:gutter="0"/></w:sectPr></w:body></w:document>')
    content_types = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                     '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                     '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                     '<Default Extension="xml" ContentType="application/xml"/>'
                     '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                     'wordprocessingml.document.main+xml"/>'
                     '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.'
                     'core-properties+xml"/></Types>')
    root_rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                 '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
                 'officeDocument" Target="word/document.xml"/>'
                 '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/'
                 'metadata/core-properties" Target="docProps/core.xml"/></Relationships>')
    created = report["generated"]
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<dc:title>{_xml_escape(report["title"])}</dc:title><dc:creator>firmbom</dc:creator>'
            f'<dcterms:created xsi:type="dcterms:W3CDTF">{_xml_escape(created)}</dcterms:created>'
            f'<dcterms:modified xsi:type="dcterms:W3CDTF">{_xml_escape(created)}</dcterms:modified>'
            '</cp:coreProperties>')
    parts = {"[Content_Types].xml": content_types, "_rels/.rels": root_rels,
             "docProps/core.xml": core, "word/document.xml": document}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name in sorted(parts):
            info = zipfile.ZipInfo(name, date_time=_ZIP_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, parts[name].encode("utf-8"))
    return buf.getvalue()


def write_reports(report: dict, outdir: Path, formats: tuple[str, ...] = FORMATS) -> dict[str, Path]:
    """Write one framework's report in each requested format; returns the paths written."""
    outdir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    base = f"compliance-{report['framework']}"
    if "json" in formats:
        p = outdir / f"{base}.json"
        p.write_text(to_json(report), encoding="utf-8", newline="\n")
        written["json"] = p
    if "html" in formats:
        p = outdir / f"{base}.html"
        p.write_text(to_html(report), encoding="utf-8", newline="\n")
        written["html"] = p
    if "docx" in formats:
        p = outdir / f"{base}.docx"
        p.write_bytes(to_docx(report))
        written["docx"] = p
    return written


def frameworks(ids: list[str] | None = None) -> list[dict]:
    cats = load_all()
    if ids:
        unknown = sorted(set(ids) - set(cats))
        if unknown:
            raise ValueError(f"unknown framework(s) {unknown}; known: {sorted(cats)}")
        return [cats[i] for i in ids]
    return list(cats.values())


__all__ = ["build_report", "load_context", "to_json", "to_html", "to_docx", "write_reports", "frameworks",
           "STATUSES", "FORMATS"]
