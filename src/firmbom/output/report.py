"""Self-contained HTML report (no external resources)."""

from __future__ import annotations

import html
import json
import re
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
.sev{font-size:12px;padding:1px 6px;border-radius:10px;border:1px solid;white-space:nowrap}.sev.critical{color:#b3261e}.sev.high{color:#c2410c}
.sev.medium{color:#a16207}.sev.low{color:var(--oss)}.sev.unknown,.sev.none{color:var(--mut)}.kev{color:#b3261e;font-weight:600;font-size:12px}
a{color:var(--acc)}
</style></head><body><main>
<h1>__TITLE__</h1><div class="mut">__SUB__</div>
<div class="cards" id="cards"></div>
<div id="vsec" style="display:none"><h2>Vulnerabilities</h2><div class="cards" id="vcards"></div><p class="mut" id="vnote"></p>
<div class="bar"><input id="vq" placeholder="Filter by CVE, component, CWE…"><select id="vsev"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>unknown</option></select>
<select id="vkev"><option value="">All</option><option value="1">Known exploited only</option></select>
<select id="vst"><option value="a">Affected</option><option value="n">Not affected (VEX)</option><option value="">All findings</option></select></div>
<div class="wrap"><table id="vt"><thead><tr><th data-k="severity">Severity</th><th data-k="id">ID</th><th data-k="name">Component</th><th data-k="version">Version</th><th data-k="score">CVSS</th><th data-k="epss">EPSS</th><th data-k="fixed">Fixed in</th><th data-k="n">Affects</th><th data-k="priority">Priority</th><th>Public exploit</th><th>Release</th></tr></thead><tbody></tbody></table></div><p class="mut" id="vmore"></p><div id="vrem"></div></div>
<div id="lsec" style="display:none"><h2>Licences</h2><div class="cards" id="lcards"></div><div id="lbody"></div></div>
<div id="hsec" style="display:none"><h2>Binary hardening</h2><div class="cards" id="hcards"></div><div id="hbody"></div></div>
<div id="csec" style="display:none"><h2>Accounts and credentials</h2><div class="cards" id="ccards"></div><div id="cbody"></div></div>
<div id="cfgsec" style="display:none"><h2>Insecure configuration</h2><div class="cards" id="cfgcards"></div><div id="cfgbody"></div></div>
<div id="isec" style="display:none"><h2>Not identified</h2><p class="mut" id="ishare"></p>
<div class="wrap"><table id="itab"><thead><tr><th>File</th><th>Size</th><th>Possible name</th><th>Exposure</th></tr></thead><tbody></tbody></table></div><p class="mut" id="imore"></p></div>
<h2>Components</h2>
<div class="bar"><input id="q" placeholder="Filter by name, version, supplier, file…"><select id="origin"><option value="">All origins</option><option>open-source</option><option>proprietary</option><option>unknown</option></select></div>
<div class="wrap"><table id="t"><thead><tr><th data-k="name">Name</th><th data-k="version">Version</th><th data-k="origin">Origin</th><th data-k="type">Type</th><th data-k="supplier">Supplier</th><th data-k="lic">Licenses</th><th data-k="confidence">Conf.</th><th data-k="nf">Files</th></tr></thead><tbody></tbody></table></div>
<h2>Leads</h2>
<p class="mut" id="lead-note">Names suggested by a file name, a bare version literal, a grouping of unattributed files, or a single weak match. A lead is not counted above, gets no vulnerability findings, and needs a look before it is relied on.</p>
<div class="wrap"><table id="lead"><thead><tr><th>Name</th><th>Version</th><th>Origin</th><th>Evidence</th><th>Conf.</th><th>Files</th></tr></thead><tbody></tbody></table></div>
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
let sortK='name',dir=1,imageRefs=null;
function render(){const q=document.getElementById('q').value.toLowerCase(),o=document.getElementById('origin').value;
const rows=C.filter(c=>(!imageRefs||imageRefs.has(c.bom_ref))&&(!o||c.origin===o)&&(!q||[c.name,c.version,c.supplier,c.lic,c.purl,...(c.files||[])].join(' ').toLowerCase().includes(q)))
.sort((a,b)=>{const x=a[sortK]??'',y=b[sortK]??'';return (typeof x==='number'?x-y:String(x).localeCompare(String(y)))*dir});
document.querySelector('#t tbody').innerHTML=rows.map((c,i)=>`<tr class="c" data-i="${i}"><td>${esc(c.name)}</td><td>${esc(c.version)}${c.version_conflicts.length?' <span class="mut">≠ '+esc(c.version_conflicts.join(', '))+'</span>':''}</td><td><span class="o ${esc(c.origin)}">${esc(c.origin)}</span></td><td>${esc(c.type)}</td><td>${esc(c.supplier)}</td><td>${esc(c.lic)}</td><td>${c.confidence}</td><td>${c.nf}</td></tr>
<tr class="det"><td colspan="8"><div><b>purl</b> <code>${esc(c.purl)}</code> ${c.cpe?'<b>cpe</b> <code>'+esc(c.cpe)+'</code>':''}</div>
${Object.keys(c.properties||{}).length?'<div><b>properties</b><pre>'+esc(Object.entries(c.properties).map(([k,v])=>k+' = '+v).join('\n'))+'</pre></div>':''}
<div><b>evidence</b><pre>${esc(c.evidence.map(e=>`[${e.method}] ${e.detail}${e.quote?' — “'+e.quote+'”':''}${e.location?' @ '+e.location:''} (${e.confidence})`).join('\n'))}</pre></div>
<div><b>files</b><pre>${esc((c.files||[]).slice(0,200).join('\n'))}${c.nf>200?'\n…':''}</pre></div></td></tr>`).join('');
document.querySelectorAll('tr.c').forEach(r=>r.onclick=()=>r.nextElementSibling.classList.toggle('on'));}
document.querySelectorAll('th').forEach(th=>th.onclick=()=>{const k=th.dataset.k;dir=(sortK===k)?-dir:1;sortK=k;render()});
document.getElementById('q').oninput=render;document.getElementById('origin').onchange=render;render();
document.querySelector('#lead tbody').innerHTML=(D.leads||[]).map(c=>`<tr><td>${esc(c.name)}</td><td>${esc(c.version)}</td><td><span class="o ${esc(c.origin)}">${esc(c.origin)}</span></td><td>${esc([...new Set(c.evidence.map(e=>e.method))].join(', '))}</td><td>${c.confidence}</td><td>${c.file_count||(c.files||[]).length}</td></tr>`).join('')||'<tr><td colspan="6" class="mut">No leads.</td></tr>';
const images=D.images.map((i,index)=>`<li><code>${esc(i.path)}</code> (${esc(i.format || 'directory')}, ${esc(i.status)})
    ${i.reason ? ' — ' + esc(i.reason) : ''}${i.components.length ? ` <button type="button" data-image="${index}">${i.components.length} components</button>` : ''}
    ${i.extraction_tool ? ` <span class="mut">Recovered by ${esc(i.extraction_tool)} at 0x${Number(i.offset).toString(16)}</span>` : ''}
    ${i.unexplained_bytes ? ` <span class="mut">${esc(i.unexplained_bytes)} unexplained bytes</span>` : ''}
    ${i.deep_extraction ? '<ul>' + i.deep_extraction.map(a=>`<li>${esc(a.tool)} ${esc(a.version)} at 0x${Number(a.offset).toString(16)} (${esc(a.size)} bytes): ${esc(a.status)}${a.reason ? ' — ' + esc(a.reason) : ''}
    ${a.observations && a.observations.length ? '<ul>' + a.observations.map(h=>`<li>0x${Number(h.offset).toString(16)} ${esc(h.signature)} (${esc(h.status)})</li>`).join('') + '</ul>' : ''}</li>`).join('') + '</ul>' : ''}
    ${i.warnings.length ? '<ul>' + i.warnings.map(w=>'<li>' + esc(w) + '</li>').join('') + '</ul>' : ''}</li>`).join('');
const deep=D.info.deep_extraction;
const ex=D.unextracted.map(u=>`<li><code>${esc(u.path)}</code> (${esc(u.format)}): ${esc(u.reason)}</li>`).join('');
const er=D.errors.slice(0,200).map(u=>`<li><code>${esc(u.where)}</code>: ${esc(u.error)}</li>`).join('');
document.getElementById('ext').innerHTML=(D.info.scan_status==='partial'?`<p><b>Partial scan:</b> ${esc(D.info.scan_status_reasons)}</p>`:'')+`<p class="mut">${esc(D.info.nodes)} nodes, ${esc(D.info.containers_extracted)} containers extracted;${esc(D.coverage.unexplained_bytes)} bytes not explained by any format.</p>`+
  (deep ? `<p>Deep extraction recovered ${esc(deep.payloads_recovered)} payloads, ${esc(deep.filesystems_recovered)} system filesystems, and ${esc(deep.package_versions_recovered)} package versions from package databases. ${esc(deep.unverified_signatures)} unverified signatures.</p>` +
    Object.entries(deep.unavailable).map(([name,reason])=>`<p class="mut">${esc(name)} unavailable (${esc(reason)})</p>`).join('') : '') +
  (images ? '<h3>Images and containers</h3><button type="button" id="all-images">Show all components</button><ul>' + images + '</ul>' : '') +
(ex?`<h3>Not extracted</h3><ul>${ex}</ul>`:'')+(er?`<h3>Errors</h3><ul>${er}</ul>`:'');
document.querySelectorAll('[data-image]').forEach(button=>button.onclick=()=>{
  imageRefs=new Set(D.images[Number(button.dataset.image)].components);render();
  document.getElementById('q').scrollIntoView();
});
const allImages=document.getElementById('all-images');
if(allImages)allImages.onclick=()=>{imageRefs=null;render();document.getElementById('q').scrollIntoView();};
if(D.vulns){const V=D.vulns.findings.map(f=>({...f,severity:f.severity||'unknown',n:(f.affects||[f.component]).length}));const S=D.vulns.summary;
document.getElementById('vsec').style.display='';
const sv=k=>S.by_severity[k]||0;
document.getElementById('vcards').innerHTML=[["Vulnerabilities",S.vulnerabilities],["Critical",sv('critical')],["High",sv('high')],["Medium",sv('medium')],["Low",sv('low')],["Known exploited (KEV)",S.known_exploited],["Not affected (VEX)",S.not_affected||0],["Components assessed",S.matched_osv+S.matched_nvd],["Not assessed: no version",S.unversioned]].map(([k,v])=>`<div class="card"><span class="mut">${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
document.getElementById('vnote').textContent=(S.distribution_tracker?`Distribution packages matched against the ${S.distribution_tracker} security tracker (backported fixes included); `:'')+'other components against NVD CPE ranges by their upstream version. Database: '+Object.entries(D.vulns.database||{}).map(([k,v])=>k+' '+v).join(', ');
let vk='score',vd=-1;const R=1500;
function vrender(){const q=document.getElementById('vq').value.toLowerCase(),s=document.getElementById('vsev').value,k=document.getElementById('vkev').value,st=document.getElementById('vst').value;
const off=f=>!!f.analysis&&['not_affected','false_positive','resolved','resolved_with_pedigree'].includes(f.analysis.state);
const rows=V.filter(f=>(!st||(st==='n')===off(f))&&(!s||f.severity===s)&&(!k||f.kev)&&(!q||[f.id,f.name,f.version,(f.cwes||[]).join(' '),f.description,(f.advisories||[]).join(' ')].join(' ').toLowerCase().includes(q)))
.sort((a,b)=>{const x=a[vk]??'',y=b[vk]??'';return (typeof x==='number'||typeof y==='number'?(Number(x)||0)-(Number(y)||0):String(x).localeCompare(String(y)))*vd});
const url=id=>id.startsWith('CVE-')?'https://nvd.nist.gov/vuln/detail/'+id:'https://osv.dev/vulnerability/'+id;
document.querySelector('#vt tbody').innerHTML=rows.slice(0,R).map(f=>`<tr class="c"><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>${f.kev?' <span class="kev">KEV</span>':''}</td><td><a href="${esc(url(f.id))}" target="_blank" rel="noopener">${esc(f.id)}</a></td><td>${esc(f.name)}</td><td>${esc(f.version)}</td><td>${esc(f.score)}</td><td>${f.epss!=null?esc((f.epss*100).toFixed(1))+'%':''}</td><td>${esc(f.fixed)}</td><td>${f.n}</td><td>${f.priority!=null?f.priority:''}</td><td>${esc((f.exploits||[]).join(', '))}</td><td>${f.eol?esc(f.eol.cycle)+(f.eol.eol?' <span class="kev">EOL</span>':''):''}</td></tr>
<tr class="det"><td colspan="8">${f.analysis?'<div><b>'+esc(f.analysis.state)+'</b>'+(f.analysis.justification?' ('+esc(f.analysis.justification)+')':'')+': '+esc(f.analysis.detail||'')+(f.analysis.source?' · '+esc(f.analysis.source):'')+'</div>':''}<div>${esc(f.description)}</div><div class="mut">${esc(f.basis)}${(f.cwes||[]).length?' · '+esc(f.cwes.join(', ')):''}${f.vector?' · '+esc(f.vector):''}${(f.advisories||[]).length?' · '+esc(f.advisories.join(', ')):''}</div></td></tr>`).join('');
document.getElementById('vmore').textContent=rows.length>R?`${rows.length-R} more not shown: narrow the filter.`:'';
document.querySelectorAll('#vt tr.c').forEach(r=>r.onclick=()=>r.nextElementSibling.classList.toggle('on'));}
document.querySelectorAll('#vt th').forEach(th=>th.onclick=()=>{const k=th.dataset.k;vd=(vk===k)?-vd:-1;vk=k;vrender()});
['vq','vsev','vkev','vst'].forEach(i=>{const e=document.getElementById(i);e.oninput=vrender;e.onchange=vrender});vrender();
const RM=(D.vulns.remediation||[]).slice(0,200);if(RM.length)document.getElementById('vrem').innerHTML=`<h3>Remediation by component</h3><div class="wrap"><table><thead><tr><th>Component</th><th>Version</th><th>Vulnerabilities</th><th>Critical</th><th>High</th><th>KEV</th><th>Upgrade to</th><th>No fix yet</th></tr></thead><tbody>${RM.map(r=>`<tr><td>${esc(r.label||r.name)}</td><td>${esc(r.version)}</td><td>${esc(r.vulnerabilities)}</td><td>${esc(r.critical||'')}</td><td>${esc(r.high||'')}</td><td>${esc(r.known_exploited||'')}</td><td>${esc(r.upgrade_to||'')}${r.upgrade_to?' <span class="mut">(update to '+esc(r.upgrade_to)+' clears '+esc(r.clears||0)+(r.fix_kind==='distribution_update'?'; distribution update':'; upstream release')+')</span>':''}${r.newer_branch_only?' <span class="mut">('+esc(r.newer_branch_only)+' only on a newer branch)</span>':''}</td><td>${esc(r.without_fix||'')}</td></tr>`).join('')}</tbody></table></div>`;const NA=(D.vulns.not_assessed||[]);if(NA.length){const cnt={};NA.forEach(r=>{cnt[r.reason]=(cnt[r.reason]||0)+1});document.getElementById('vrem').insertAdjacentHTML('beforeend',`<h3>Not assessed</h3><p class="mut">${Object.entries(cnt).map(([k,v])=>esc(k)+': '+v).join(', ')}</p><div class="wrap"><table><thead><tr><th>Component</th><th>Version</th><th>Reason</th></tr></thead><tbody>${NA.slice(0,500).map(r=>`<tr><td>${esc(r.name)}</td><td>${esc(r.version||'')}</td><td>${esc(r.reason)}</td></tr>`).join('')}</tbody></table></div>`);}
const NV=(D.vulns.needs_version||[]).slice(0,500);if(NV.length)document.getElementById('vrem').insertAdjacentHTML('beforeend',`<h3>Needs a version</h3><p class="mut">No release is established for these components, so they get no affected findings. Candidate releases are shown where the fingerprint allows some.</p><div class="wrap"><table><thead><tr><th>Component</th><th>Candidate versions</th><th>What would decide it</th></tr></thead><tbody>${NV.map(r=>`<tr><td>${esc(r.name)}</td><td>${esc((r.candidate_versions||[]).join(', '))}</td><td>${esc(r.decided_by)}</td></tr>`).join('')}</tbody></table></div>`);}
if(D.ident){const I=D.ident,S=I.summary;document.getElementById('isec').style.display='';
const pct=S.explained_share==null?'':(S.explained_share*100).toFixed(1)+'%';
document.getElementById('ishare').textContent=S.executables?`Named components explain ${pct} of the executable bytes (${S.explained_files} of ${S.executables} binaries). ${S.unidentified} ${S.unidentified===1?'executable is':'executables are'} not identified${S.unidentified_starting_at_boot?`, ${S.unidentified_starting_at_boot} of them start at boot`:''}.`:'The image has no executables.';
const ex=r=>[r.service?'service '+r.service:'',r.starts_at_boot===true?'starts at boot':r.starts_at_boot===false?'service not enabled':'',r.listens?'listens on '+r.listens.join(', '):'',r.setuid?'setuid':'',r.setgid?'setgid':''].filter(Boolean).join('; ')||'none recorded';
document.querySelector('#itab tbody').innerHTML=I.top.map(r=>`<tr><td><code>${esc(r.path)}</code></td><td>${esc(r.size)} bytes</td><td>${r.lead?esc(r.lead):'<span class="mut">none</span>'}</td><td>${esc(ex(r))}</td></tr>`).join('');
document.getElementById('imore').textContent=I.total>I.top.length?`The first ${I.top.length} of ${I.total}. scan.json holds the first 200; the --unidentified option writes all of them.`:'';}
if(D.lic){const L=D.lic,S=L.summary;document.getElementById('lsec').style.display='';
document.getElementById('lcards').innerHTML=[["Permissive",S.permissive],["Weak copyleft",S['weak-copyleft']],["Strong copyleft",S['strong-copyleft']],["Network copyleft",S['network-copyleft']],["Proprietary",S.proprietary],["Unknown / not stated",S.unknown],["Potential conflicts",S.potential_conflicts]].map(([k,v])=>`<div class="card"><span class="mut">${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
const ob=Object.entries(L.obligations).filter(([k])=>S[k]).map(([k,v])=>`<li><b>${esc(k)}</b> (${esc(S[k])}): ${esc(v)}</li>`).join('');
const cf=L.conflicts.map(c=>`<li><b>${esc(c.component)}</b> (${esc(c.license)}) → <b>${esc(c.library)}</b> (${esc(c.library_license)}): ${esc(c.reason)}</li>`).join('');
const fl=L.flagged.map(c=>`<li><b>${esc(c.name)}</b> ${esc(c.version)} (${esc(c.license)}): ${esc(c.flags.join('; '))}</li>`).join('');
const rv=L.review.map(c=>`<li><b>${esc(c.name)}</b> ${esc(c.version)}: ${esc(c.license||'not stated')} (${esc(c.category)})</li>`).join('');
const bl=Object.entries(L.by_license).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('');
document.getElementById('lbody').innerHTML=`<h3>Obligations</h3><ul>${ob}</ul>`+(cf?`<h3>Potential conflicts</h3><ul>${cf}</ul>`:'')+(fl?`<h3>Flagged</h3><ul>${fl}</ul>`:'')+(rv?`<h3>Needs review</h3><ul>${rv}</ul>`:'')+`<h3>By licence</h3><div class="wrap"><table><thead><tr><th>Licence</th><th>Components</th></tr></thead><tbody>${bl}</tbody></table></div>`;}

if(D.hard&&D.hard.programs){const H=D.hard,P=H.programs,pc=(n,t)=>`${n}/${t}`;document.getElementById('hsec').style.display='';
document.getElementById('hcards').innerHTML=[["Programs",P.total],["NX",pc(P.nx,P.total)],["PIE",pc(P.pie,P.total)],["Full RELRO",pc(P.relro_full,P.total)],["Stack canary",pc(P.canary,P.total)],["FORTIFY",pc(P.fortify,P.total)],["Weak programs",H.weak_programs]].concat(Object.entries(P.unknown||{}).map(([k,v])=>[`${k==='nx'?'NX':k==='fortify'?'FORTIFY':'Canary'} unknown`,v])).map(([k,v])=>`<div class="card"><span class="mut">${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
const L=H.libraries;document.getElementById('hbody').innerHTML=(L?`<p class="mut">Libraries: ${L.total}; NX ${L.nx}, full RELRO ${L.relro_full}, canary ${L.canary}, FORTIFY ${L.fortify}${L.textrel?', TEXTREL '+L.textrel:''}.</p>`:'')+
(H.weakest_programs.length?`<h3>Programs missing mitigations</h3><div class="wrap"><table><thead><tr><th>File</th><th>Component</th><th>Missing</th></tr></thead><tbody>${H.weakest_programs.map(w=>`<tr><td><code>${esc(w.path)}</code></td><td>${esc(w.component)}</td><td>${esc(w.missing.join(', '))}</td></tr>`).join('')}</tbody></table></div>`:'');}
if(D.cred&&D.cred.summary){const K=D.cred,S=K.summary;document.getElementById('csec').style.display='';
document.getElementById('ccards').innerHTML=[["Root filesystems",S.filesystems],["Login accounts",S.login_accounts],["High",S.high],["Medium",S.medium],["Authorized-key files",K.authorized_keys.length]].map(([k,v])=>`<div class="card"><span class="mut">${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
const fr=K.findings.map(f=>`<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td><td><code>${esc(f.root)}</code></td><td>${esc(f.user)}</td><td>${esc(f.issue)}</td><td>${esc(f.cwe)}</td></tr>`).join('');
const ac=K.filesystems.map(r=>`<h3><code>${esc(r.root)}</code></h3><div class="wrap"><table><thead><tr><th>User</th><th>UID</th><th>Shell</th><th>Password</th></tr></thead><tbody>${r.accounts.filter(a=>a.login||a.uid===0).map(a=>`<tr><td>${esc(a.user)}</td><td>${esc(a.uid)}</td><td>${esc(a.shell)}</td><td>${esc(a.password)}</td></tr>`).join('')}</tbody></table></div>`).join('');
document.getElementById('cbody').innerHTML=(fr?`<h3>Findings</h3><div class="wrap"><table><thead><tr><th>Severity</th><th>Where</th><th>User</th><th>Issue</th><th>CWE</th></tr></thead><tbody>${fr}</tbody></table></div>`:'<p class="mut">No preset passwords or keys found.</p>')+`<h3>Login and UID-0 accounts</h3>`+ac;}
if(D.cfg&&D.cfg.findings){const C=D.cfg;document.getElementById('cfgsec').style.display='';
document.getElementById('cfgcards').innerHTML=[["Rules evaluated",C.rules],["Findings",C.total],["High",C.findings.filter(f=>f.severity==='high').length],["Web command flows (CWE-78)",D.weak?D.weak.total:0]].map(([k,v])=>`<div class="card"><span class="mut">${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
document.getElementById('cfgbody').innerHTML=`<div class="wrap"><table><thead><tr><th>Severity</th><th>Rule</th><th>File</th><th>Issue</th><th>Evidence</th></tr></thead><tbody>${C.findings.map(f=>`<tr><td><span class="sev ${esc(f.severity)}">${esc(f.severity)}</span></td><td><code>${esc(f.rule)}</code></td><td><code>${esc(f.path)}</code></td><td>${esc(f.title)}</td><td><code>${esc(f.evidence)}</code></td></tr>`).join('')}</tbody></table></div>`+(C.total>C.findings.length?`<p class="mut">First ${C.findings.length} of ${C.total}; the rest are in scan.json.</p>`:'');}
</script></body></html>"""


REPORT_TOP = 25  # unidentified entries in the HTML report


def to_html(res: Any) -> str:
    from ..tiers import is_lead
    from .serialize import component_dict as _comp_dict

    # leads (tiers.py) are listed in their own section, not in the default component table
    data = {
        "components": [_comp_dict(c) for c in res.components if not is_lead(c)],
        "leads": [_comp_dict(c) for c in res.components if is_lead(c)],
        "info": {k: v for k, v in res.info.items() if not isinstance(v, dict) or k == "deep_extraction"},
        "coverage": res.coverage,
        "images": res.images,
        "unextracted": res.tree.stats.unextracted_containers[:500],
        "errors": res.errors[:500],
        "vulns": getattr(res, "vulnerabilities", None),
    }
    hard = getattr(res, "hardening", None)
    if hard:
        # the per-binary list lives in scan.json; the report shows the counts and the weakest programs
        data["hard"] = {**{k: v for k, v in hard.items() if k != "binaries"},
                        "weakest_programs": hard.get("weakest_programs", [])[:300]}
    cred = getattr(res, "credentials", None)
    if cred:
        data["cred"] = {**cred, "findings": cred["findings"][:500]}
    cfg = getattr(res, "configuration", None) or {}
    if cfg.get("findings"):
        data["cfg"] = {"rules": cfg["rules"], "total": len(cfg["findings"]), "findings": cfg["findings"][:500]}
    weak = (getattr(res, "weaknesses", None) or {}).get("findings") or []
    if weak:
        data["weak"] = {"total": len(weak)}
    try:
        from ..audit.compliance import license_compliance
        lic = license_compliance(res)
        data["lic"] = {k: lic[k] for k in ("summary", "by_license", "obligations", "conflicts")}
        data["lic"]["flagged"] = [{"name": c["name"], "version": c["version"], "license": c["license"],
                                   "flags": c["flags"]} for c in lic["components"] if c.get("flags")]
        data["lic"]["review"] = [{"name": c["name"], "version": c["version"], "license": c["license"],
                                  "category": c["category"]} for c in lic["components"]
                                 if c["category"] in ("unknown", "proprietary", "network-copyleft")]
    except Exception:  # noqa: BLE001 - the report never fails over the licence summary
        pass
    ident = getattr(res, "coverage_identification", None)
    if ident:
        # the top of the ranked list; the full list is scan.json's (first 200) or --unidentified's (all)
        data["ident"] = {"summary": ident, "top": (getattr(res, "unidentified", None) or [])[:REPORT_TOP],
                         "total": len(getattr(res, "unidentified", None) or [])}
    for c in data["components"] + data["leads"]:
        c["files"] = c["files"][:200]
    blob = json.dumps(data, default=str).replace("</", "<\\/")
    sub = f"{res.root.properties.get('firmbom:platforms', '')} · sha256 {res.root.hashes.get('SHA-256', '')[:16]}…"
    # one pass over the template: a value that itself contains a placeholder (an image named "fw__DATA__.bin")
    # is never substituted again, so the JSON can only land inside its <script> element
    values = {"__TITLE__": html.escape(f"{res.root.name} {res.root.version or ''}".strip()),
              "__SUB__": html.escape(sub), "__DATA__": blob}
    return re.sub(r"__(?:TITLE|SUB|DATA)__", lambda m: values[m.group(0)], PAGE)
