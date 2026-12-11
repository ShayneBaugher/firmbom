"""Check the CPEs of firmbom SBOMs against what NVD actually files CVEs under.

For every component of each SBOM:
  * with a CPE:  (a) does vendor:product exist in NVD (the vulndb's cpe table, see tools/build_nvd_products.py)?
                 (b) is it the vendor:product NVD uses for that project's CVEs?  Decided by the reviewed table
                 (bench/cpe/reviewed_cpes.json, settled by hand) when the component's identity is in it, otherwise by
                 a heuristic: the product name is the component's name (modulo lib prefix / - _ ) and the vendor
                 is a main vendor of that product (>= 25% of the top vendor's CVE count).
  * without one: does NVD have a product for the project?  (reviewed table, else name-matching candidates.)

Verdicts for a component with a CPE:  ok | wrong (reviewed, not in the allowed list) | not-in-nvd | suspect
(unreviewed and the heuristic cannot confirm).  Without a CPE: none-ok | missing (reviewed) | candidate
(unreviewed, NVD has a product of that name) | none.
"correct" counts ok; "incorrect" counts wrong + not-in-nvd + suspect-with-a-vendor-that-is-wrong; suspect is
reported separately so it can be reviewed and moved into the table.

Usage:
    python tools/build_nvd_products.py <vulndb.sqlite> nvd_products.tsv        (once per vulndb)
    python tools/check_cpes.py SBOM [SBOM ...] --nvd nvd_products.tsv [--reviewed bench/cpe/reviewed_cpes.json]
        [--dict-cache bench/cpe/dictionary_probes.json] [--list verdict,...] [--json out.json]
    python tools/check_cpes.py --nvd nvd_products.tsv --find TERM [TERM ...]  (NVD vendor:product lookup)
    (an SBOM argument may be label=path; put the SBOMs before --dict-cache, which takes several files)

Verdicts are judged against NVD, never against a vendor SBOM: the CVE configurations in the vulndb (what NVD files
the project's CVEs under), plus NVD's CPE dictionary (bench/cpe/dictionary_probes.json, from the public CPE API) for
products that exist there but have no CVE.  A vendor:product NVD lists nowhere ("not-in-nvd") is reported, not
counted correct.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_REVIEWED = HERE.parent / "bench" / "cpe" / "reviewed_cpes.json"
DEFAULT_DICT = HERE.parent / "bench" / "cpe" / "dictionary_probes.json"  # tools/nvd_dictionary_probe.py results


def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def load_nvd(path: Path):
    prods: dict[str, list[tuple[int, str, str]]] = collections.defaultdict(list)  # product -> [(cves, part, vendor)]
    pairs: dict[tuple[str, str], int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        part, vendor, product, n = line.split("\t")
        prods[product].append((int(n), part, vendor))
        key = (vendor, product)
        pairs[key] = pairs.get(key, 0) + int(n)
    byn: dict[str, list[str]] = collections.defaultdict(list)
    for p in prods:
        byn[norm(p)].append(p)
    return prods, pairs, byn


_ALIASES = None
_DICT: dict[str, int] = {}  # vendor:product -> entries in NVD's CPE dictionary (probe results; > 0 only)


def _aliases():
    global _ALIASES
    if _ALIASES is None:
        raw = json.loads((HERE.parent / "src" / "firmbom" / "data" / "cpe_vendor_aliases.json").read_text(encoding="utf-8"))
        _ALIASES = {tuple(k.split(":", 1)): [tuple(a.split(":", 1)) for a in v] for k, v in raw.items() if not k.startswith("_")}
    return _ALIASES


def _cov(vp, pairs) -> int:
    return sum(pairs.get(x, 0) for x in [vp, *_aliases().get(vp, [])])


def _related(pn: str, n: str) -> bool:
    """product name and component/package name refer to each other (modulo lib prefix, version suffixes)."""
    if not pn or not n:
        return False
    a, b = pn.removeprefix("lib"), n.removeprefix("lib")
    return a == b or (len(a) >= 3 and a in n) or (len(b) >= 3 and b in pn)


def cpe_vp(cpe: str):
    p =cpe.split(":")
    if cpe.startswith("cpe:2.3:") and len(p) > 4:
        return p[3].replace("\\", "").lower(), p[4].replace("\\", "").lower()
    if cpe.startswith("cpe:/") and len(p) > 3:
        return p[2].lower(), p[3].lower()
    return None


def identities(c: dict) -> list[str]:
    ids = [c.get("name") or ""]
    purl = c.get("purl") or ""
    m = re.match(r"pkg:[^/]+/(?:[^/@]+/)*([^/@?]+)", purl)
    if m:
        ids.append(m.group(1))
    out = []
    for i in ids:
        i = i.lower().strip()
        if i and i not in out:
            out.append(i)
    return out


def candidates(ident: str, byn) -> list[str]:
    n = norm(ident)
    keys = {n}
    for pre in ("lib",):
        if n.startswith(pre) and len(n) > len(pre) + 1:
            keys.add(n[len(pre):])
    if not n.startswith("lib"):
        keys.add("lib" + n)
    out = []
    for k in keys:
        out += byn.get(k, [])
    return sorted(set(out))


_PUBLIC = None
# ecosystems whose vulnerability data is keyed on the purl, not a CPE (as in firmbom.compose.compose)
_PURL_KEYED = frozenset({"npm", "pypi", "gem", "cargo", "golang", "nuget", "maven", "composer", "luarocks", "hex",
                         "pub", "cocoapods", "swift", "conan", "cpan", "hackage"})


def _public_pairs() -> set[str]:
    """vendor:product pairs of the reviewed public name->CPE mappings firmbom ships (Debian tracker / Yocto
    CVE_PRODUCT agreement in cpe_map.json.xz, hand-reviewed cpe_products.json): independent evidence that a package
    whose own name does not resemble the product (a Debian binary package of some source) maps to it."""
    global _PUBLIC
    if _PUBLIC is None:
        import lzma
        data = HERE.parent / "src" / "firmbom" / "data"
        _PUBLIC = set()
        with lzma.open(data / "cpe_map.json.xz", "rt", encoding="utf-8") as f:
            _PUBLIC |= {e["cpe"].lower() for e in json.load(f)["products"].values()}
        _PUBLIC |= {v.lower() for k, v in json.loads((data / "cpe_products.json").read_text(encoding="utf-8")).items()
                    if v and not k.startswith("_")}
        rw = json.loads((data / "cpe_map_rewrites.json").read_text(encoding="utf-8"))
        _PUBLIC = {rw.get(p, p).lower() for p in _PUBLIC}
    return _PUBLIC


def _review(ids, reviewed):
    for i in ids:
        if i in reviewed:
            return reviewed[i]
    best = None
    for i in ids:
        for k, v in reviewed.items():
            if k.endswith("*") and i.startswith(k[:-1]) and (best is None or len(k) > len(best[0])):
                best = (k, v)
    return best[1] if best else None


def check(comp: dict, nvd, reviewed: dict):
    prods, pairs, byn = nvd
    ids = identities(comp)
    cpe = comp.get("cpe")
    rev = _review(ids, reviewed)
    if cpe:
        vp = cpe_vp(cpe)
        if not vp or vp[0] in ("*", "-", "") or vp[1] in ("*", "-", ""):
            return "wrong", "no vendor:product in cpe"
        key = f"{vp[0]}:{vp[1]}"
        if rev is not None:
            if key in rev.get("unlisted", ()):
                return "not-in-nvd", "reviewed: the right name, but NVD lists no such product"
            if "ok" in rev:
                if key in rev["ok"]:
                    return "ok", "reviewed"
                return "wrong", f"reviewed: {', '.join(rev['ok'])}"
            return "wrong", "reviewed: no NVD product (%s)" % rev.get("none", "")
        if vp not in pairs:
            # NVD files no CVE under this vendor:product.  Is there one NVD does file the project's CVEs under?
            pn = norm(vp[1])
            alts = []
            for k in {pn, pn.removeprefix("lib"), "lib" + pn} | {norm(i) for i in ids}:
                for p in byn.get(k, []):
                    alts += [(_cov((v, p), pairs), v, p) for _, _, v in prods[p]]
            alts = sorted(set(a for a in alts if a[1:] != vp), reverse=True)
            if alts:
                return "wrong", "NVD files its CVEs under " + ", ".join(f"{v}:{p}({n})" for n, v, p in alts[:3])
            if key in _DICT:
                return "ok", "in the NVD CPE dictionary, no CVEs"
            return "not-in-nvd", ""
        # the vendor:product (with the aliases the matcher follows) covers at least half the CVEs of the best
        # vendor:product of that product name, and the name relates to the product (or a public map agrees)
        pn = norm(vp[1])
        related = any(_related(pn, norm(i)) for i in ids) or key in _public_pairs()
        mine = _cov(vp, pairs)
        top = max((_cov((v, vp[1]), pairs) for _, _, v in prods[vp[1]]), default=0)
        if related and mine * 2 >= top:
            return "ok", "auto"
        if related:
            return "suspect", f"vendor: {key} covers {mine} cves, best vendor for product has {top}"
        return "suspect", f"name unrelated to {key} ({mine} cves)"
    # no CPE
    if (comp.get("purl") or "").startswith("pkg:") and (comp["purl"][4:].split("/", 1)[0] in _PURL_KEYED):
        return "none", "ecosystem identified by purl"
    if rev is not None:
        if rev.get("optional"):
            return "none-ok", rev.get("why", "no CPE is right for this component")
        if "ok" in rev:
            return "missing", f"reviewed: {', '.join(rev['ok'])}"
        return "none-ok", rev.get("none", "")
    cands = []
    for i in ids:
        cands += candidates(i, byn)
    cands = sorted(set(cands))
    best = []
    for p in cands:
        for n, part, v in sorted(prods[p], reverse=True)[:2]:
            best.append(f"{v}:{p}({n})")
    if best and any(n >= 2 for p in cands for n, _, _ in prods[p]):
        return "candidate", "; ".join(best[:4])
    return "none", ""


def load_components(path: Path):
    d = json.loads(path.read_text(encoding="utf-8"))
    out = []

    def walk(comps):
        for c in comps:  # CycloneDX nests a component's children under it
            props = {p["name"]: p["value"] for p in c.get("properties", [])}
            out.append({"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl"),
                        "cpe": c.get("cpe"), "type": c.get("type"), "basis": props.get("firmbom:cpe_basis"),
                        "origin": props.get("firmbom:origin")})
            walk(c.get("components", []))

    walk(d.get("components", []))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("sboms", nargs="*")
    ap.add_argument("--find", nargs="+", metavar="TERM", help="list NVD vendor:product pairs whose vendor or "
                    "product contains each term (normalised), by CVE count")
    ap.add_argument("--dict-cache", type=Path, nargs="*", default=[], help="nvd_dictionary_probe.py caches: a "
                    "vendor:product with no CVEs that the dictionary has counts as existing (ok-nocve)")
    ap.add_argument("--nvd", required=True, type=Path)
    ap.add_argument("--reviewed", type=Path, default=DEFAULT_REVIEWED)
    ap.add_argument("--list", default="", help="comma list of verdicts to print per component")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args(argv)
    nvd = load_nvd(a.nvd)
    if a.find:
        prods = nvd[0]
        for term in a.find:
            t = norm(term)
            hits = sorted(((n, v, p) for p, L in prods.items() for n, _, v in L if t in norm(p) or t in norm(v)),
                          reverse=True)
            print(f"{term}: " + "  ".join(f"{v}:{p}({n})" for n, v, p in hits[:8]))
        return 0
    global _DICT
    for p in a.dict_cache or ([DEFAULT_DICT] if DEFAULT_DICT.exists() else []):
        _DICT.update({k: v for k, v in json.loads(p.read_text(encoding="utf-8")).items() if v})
    reviewed = {}
    if a.reviewed.exists():
        reviewed = {k.lower(): v for k, v in json.loads(a.reviewed.read_text(encoding="utf-8-sig")).items()
                    if not k.startswith("_")}
    show = set(filter(None, a.list.split(",")))
    pooled = collections.Counter()
    rows = []
    for spec in a.sboms:
        label, _, p = spec.partition("=") if "=" in spec else (Path(spec).parent.name, "", spec)
        path = Path(p or spec)
        cnt = collections.Counter()
        for c in load_components(path):
            v, why = check(c, nvd, reviewed)
            cnt[v] += 1
            cnt["total"] += 1
            if c["cpe"]:
                cnt["with_cpe"] += 1
            rows.append({"image": label, "name": c["name"], "version": c["version"], "cpe": c["cpe"],
                         "basis": c["basis"], "verdict": v, "why": why})
            if v in show:
                print(f"  [{label}] {v:10} {c['name']} {c['version'] or ''}  {c['cpe'] or '-'}  {why}")
        pooled.update(cnt)
        print(_line(label, cnt))
    if len(a.sboms) > 1:
        print(_line("POOLED", pooled))
    if a.json:
        a.json.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return 0


def _line(label, c):
    wc = c["with_cpe"]
    good = c["ok"]
    return (f"{label:22} comps={c['total']:4} with_cpe={wc:4} ok={good:4} wrong={c['wrong']:3} "
            f"not-in-nvd={c['not-in-nvd']:3} suspect={c['suspect']:3} | no-cpe: missing={c['missing']:3} "
            f"candidate={c['candidate']:3} none-ok={c['none-ok']:3}  correct={good / wc if wc else 0:.3f}")


if __name__ == "__main__":
    sys.exit(main())

