"""Self-contained HTML report (no external resources)."""

from __future__ import annotations

import html
import json
from typing import Any

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>firmbom report</title>
<style>
:root{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--card:#fff;--line:#e3e2dc;--oss:#1f7a4d;--prop:#8a4b0f;--unk:#5a5a8a;--acc:#2b59c3}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#ecebe6;--mut:#a3a29b;--card:#1f1f1d;--line:#34332f;--oss:#5cc28c;--prop:#e0a060;--unk:#a3a3e0;--acc:#7da2ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:1280px;margin:0 auto;padding:20px 16px 60px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 10px}
.mut{color:var(--mut)}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}.card b{display:block;font-size:20px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--mut);cursor:pointer;user-select:none}
tr.c:hover{background:color-mix(in srgb,var(--acc) 7%,transparent);cursor:pointer}.o{font-size:12px;padding:1px 6px;border-radius:10px;border:1px solid}
.o.open-source{color:var(--oss)}.o.proprietary{color:var(--prop)}.o.unknown{color:var(--unk)}
.det{display:none}.det.on{display:table-row}.det td{background:var(--bg);font-size:12.5px}.det pre{white-space:pre-wrap;word-break:break-all;margin:4px 0}
.bar{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}input,select{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit}
input{flex:1;min-width:200px}.wrap{overflow-x:auto}code{font-size:12px}
</style></head><body><main>
<h1>__TITLE__</h1><div class="mut">__SUB__</div>
<div class="cards" id="cards"></div>
<h2>Components</h2>
<div class="bar"><input id="q" placeholder="Filter by name, version, supplier, file…"><select id="origin"><option value="">All origins</option><option>open-source</option><option>proprietary</option><option>unknown</option></select></div>
<div class="wrap"><table id="t"><thead><tr><th data-k="name">Name</th><th data-k="version">Version</th><th data-k="origin">Origin</th><th data-k="type">Type</th><th data-k="supplier">Supplier</th><th data-k="lic">Licenses</th><th data-k="confidence">Conf.</th><th data-k="nf">Files</th></tr></thead><tbody></tbody></table></div>
<h2>Extraction</h2><div id="ext"></div>
</main>
<script id="data" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById('data').textContent);
const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const C=D.components.map(c=>({...c,lic:(c.licenses||[]).join(', '),nf:(c.file_count||c.files.length)}));
const cnt=o=>C.filter(c=>c.origin===o).length;
const cards=[["Components",C.length],["Open source",cnt('open-source')],["Proprietary",cnt('proprietary')],["Unknown origin",cnt('unknown')],
["Platforms",D.info.platforms],["Executables identified",D.coverage.executables_identified+" / "+D.coverage.executables],["Files",D.coverage.leaf_files],["Unextracted containers",D.coverage.unextracted_containers]];
document.getElementById('cards').innerHTML=cards.map(([k,v])=>`<div class="card"><span class="mut">${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
let sortK='name',dir=1;
function render(){const q=document.getElementById('q').value.toLowerCase(),o=document.getElementById('origin').value;
const rows=C.filter(c=>(!o||c.origin===o)&&(!q||[c.name,c.version,c.supplier,c.lic,c.purl,...(c.files||[])].join(' ').toLowerCase().includes(q)))
.sort((a,b)=>{const x=a[sortK]??'',y=b[sortK]??'';return (typeof x==='number'?x-y:String(x).localeCompare(String(y)))*dir});
document.querySelector('#t tbody').innerHTML=rows.map((c,i)=>`<tr class="c" data-i="${i}"><td>${esc(c.name)}</td><td>${esc(c.version)}${c.version_conflicts.length?' <span class="mut">≠ '+esc(c.version_conflicts.join(', '))+'</span>':''}</td><td><span class="o ${esc(c.origin)}">${esc(c.origin)}</span></td><td>${esc(c.type)}</td><td>${esc(c.supplier)}</td><td>${esc(c.lic)}</td><td>${c.confidence}</td><td>${c.nf}</td></tr>
<tr class="det"><td colspan="8"><div><b>purl</b> <code>${esc(c.purl)}</code> ${c.cpe?'<b>cpe</b> <code>'+esc(c.cpe)+'</code>':''}</div>
${Object.keys(c.properties||{}).length?'<div><b>properties</b><pre>'+esc(Object.entries(c.properties).map(([k,v])=>k+' = '+v).join('\n'))+'</pre></div>':''}
<div><b>evidence</b><pre>${esc(c.evidence.map(e=>`[${e.method}] ${e.detail}${e.quote?' — “'+e.quote+'”':''}${e.location?' @ '+e.location:''} (${e.confidence})`).join('\n'))}</pre></div>
<div><b>files</b><pre>${esc((c.files||[]).slice(0,200).join('\n'))}${c.nf>200?'\n…':''}</pre></div></td></tr>`).join('');
document.querySelectorAll('tr.c').forEach(r=>r.onclick=()=>r.nextElementSibling.classList.toggle('on'));}
document.querySelectorAll('th').forEach(th=>th.onclick=()=>{const k=th.dataset.k;dir=(sortK===k)?-dir:1;sortK=k;render()});
document.getElementById('q').oninput=render;document.getElementById('origin').onchange=render;render();
const ex=D.unextracted.map(u=>`<li><code>${esc(u.path)}</code> (${esc(u.format)}): ${esc(u.reason)}</li>`).join('');
const er=D.errors.slice(0,200).map(u=>`<li><code>${esc(u.where)}</code>: ${esc(u.error)}</li>`).join('');
document.getElementById('ext').innerHTML=`<p class="mut">${esc(D.info.nodes)} nodes, ${esc(D.info.containers_extracted)} containers extracted in ${esc(D.info.seconds_extract)} s; ${esc(D.coverage.unexplained_bytes)} bytes not explained by any format.</p>`+
(ex?`<h3>Not extracted</h3><ul>${ex}</ul>`:'')+(er?`<h3>Errors</h3><ul>${er}</ul>`:'');
</script></body></html>"""


def to_html(res: Any) -> str:
    from ..scan import _comp_dict

    data = {
        "components": [_comp_dict(c) for c in res.components],
        "info": {k: v for k, v in res.info.items() if not isinstance(v, dict)},
        "coverage": res.coverage,
        "unextracted": res.tree.stats.unextracted_containers[:500],
        "errors": res.errors[:500],
    }
    for c in data["components"]:
        c["files"] = c["files"][:200]
    blob = json.dumps(data, default=str).replace("</", "<\\/")
    sub = f"{res.root.properties.get('firmbom:platforms', '')} · sha256 {res.root.hashes.get('SHA-256', '')[:16]}…"
    return (PAGE.replace("__TITLE__", html.escape(f"{res.root.name} {res.root.version or ''}".strip()))
            .replace("__SUB__", html.escape(sub)).replace("__DATA__", blob))
