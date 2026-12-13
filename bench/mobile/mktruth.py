"""Build truth/<app>.cdx.json from specs/<app>.json (the assessor's hand-written part) and, for an APK, the
``META-INF/*.version`` files the build tools wrote into it (androidx, material, dagger, kotlinx-coroutines ...).

    python bench/mobile/mktruth.py SAMPLES_DIR [--only app ...]

A spec is JSON::

    {"app": "tusky", "sample": "tusky/com.keylesspalace.tusky_145.apk", "kind": "android",
     "primary": {"name": "com.keylesspalace.tusky", "version": "33.1", "basis": "..."},
     "source": "codeberg.org/tusky/Tusky tag v33.1, gradle/libs.versions.toml",
     "meta_inf": true,                       # add one row per META-INF/<group>_<artifact>.version in the APK
     "components": [ {"name": "okhttp", "version": "5.3.2", "group": "com.squareup.okhttp3",
                      "basis": "libs.versions.toml okhttp = 5.3.2", "detectable": false,
                      "note": "R8-minified; no version text, no META-INF file"} ]}

The META-INF rows are evidence read from the binary (not from firmbom). An explicit ``components`` entry of the
same name overrides the generated one. Everything a reviewer cannot establish from the binary is written with
``detectable: false`` so the scorer reports it separately instead of demanding it.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _prop(name: str, value) -> dict:
    return {"name": name, "value": str(value)}


def _component(app: str, i: int, row: dict, cls: str, apk_name: str) -> dict:
    group = row.get("group")
    purl_type = row.get("purl_type", "maven" if group else "generic")
    version = row.get("version")
    purl = row.get("purl")
    if purl is None:
        purl = (f"pkg:maven/{group}/{row['name']}" if group else f"pkg:{purl_type}/{row['name']}") + \
               (f"@{version}" if version else "")
    props = [_prop("truth:class", cls), _prop("truth:linkage", row.get("linkage", "bundled")),
             _prop("truth:files", ",".join(row.get("files") or [apk_name])),
             _prop("truth:version_basis", row.get("basis", "")),
             _prop("truth:confidence", row.get("confidence", "high"))]
    if row.get("aliases"):
        props.append(_prop("truth:aliases", ",".join(row["aliases"])))
    if row.get("detectable") is False:
        props.append(_prop("truth:detectable", "false"))
    if row.get("version_detectable") is False:
        props.append(_prop("truth:version_detectable", "false"))
    if row.get("version_alternatives"):
        props.append(_prop("truth:version_alternatives", ",".join(row["version_alternatives"])))
    if row.get("note"):
        props.append(_prop("truth:note", row["note"]))
    c = {"type": row.get("type", "application" if cls == "vendor" else "library"),
         "bom-ref": f"{app}:{i}:{row['name']}", "name": row["name"], "purl": purl, "properties": props}
    if version:
        c["version"] = version
    return c


def meta_inf_rows(apk: Path) -> list[dict]:
    rows = []
    with zipfile.ZipFile(apk) as z:
        for n in sorted(z.namelist()):
            m = re.fullmatch(r"META-INF/([\w.\-]+?)_([\w.\-]+)\.version", n)
            if not m:
                continue
            ver = z.read(n)[:64].decode("utf-8", "replace").strip()
            if not re.fullmatch(r"\d[\w.\-+]*", ver):
                continue
            group, art = m.group(1), m.group(2).replace("_", "-") if m.group(1).startswith("kotlinx") else m.group(2)
            if group == "kotlinx":
                group, art = "org.jetbrains.kotlinx", "kotlinx-" + m.group(2).replace("_", "-")
            rows.append({"name": art, "version": ver, "group": group, "files": [f"{apk.name}!/{n}"],
                         "basis": f"{n} = {ver}"})
    return rows


def verify_evidence(z: zipfile.ZipFile, row: dict) -> None:
    """Every ``check`` of a detectable row must hold in the sample, or the truth file is not written:
    ``{"dex": "okhttp3/"}`` (a class in a package), ``{"member": "regex"}`` (an archive member),
    ``{"bytes": ["member regex", "pattern"]}`` (a byte pattern in a member)."""
    names = z.namelist()
    for chk in row.get("checks") or []:
        if "dex" in chk:
            pat = re.compile(b"L" + re.escape(chk["dex"].encode()))
            ok = any(pat.search(z.read(n)) for n in names if re.fullmatch(r"classes\d*\.dex", n))
        elif "member" in chk:
            ok = any(re.search(chk["member"], n) for n in names)
        else:
            mem, pat = chk["bytes"]
            rx = re.compile(pat.encode(), re.S)
            ok = any(rx.search(z.read(n)) for n in names if re.search(mem, n))
        if not ok and row.get("detectable") is not False:
            raise SystemExit(f"{row['name']}: evidence check {chk} fails in {z.filename}")


def rust_crate_rows(apk: Path, member_re: str) -> list[dict]:
    """One row per cargo registry source path (``registry/src/<index>/<crate>-<version>/``) in the native libraries."""
    rows: dict[tuple[str, str], dict] = {}
    rx = re.compile(rb"registry/src/[\w.\-]+/([A-Za-z0-9_\-]+?)-(\d+\.\d+\.\d+[\w.+\-]*?)/")
    with zipfile.ZipFile(apk) as z:
        for n in sorted(z.namelist()):
            if not re.search(member_re, n):
                continue
            for m in rx.finditer(z.read(n)):
                name, ver = m.group(1).decode(), m.group(2).decode()
                r = rows.setdefault((name, ver), {"name": name, "version": ver, "purl_type": "cargo", "files": [],
                                                  "basis": f"cargo registry source path .../{name}-{ver}/ in {n}"})
                if f"{apk.name}!/{n}" not in r["files"]:
                    r["files"].append(f"{apk.name}!/{n}")
    return list(rows.values())


def dart_package_rows(apk: Path, member: str, versions: dict[str, str]) -> list[dict]:
    """A row per ``package:<name>/`` URI in the Dart AOT snapshot that the app's pubspec.lock (at the release tag)
    resolves; the versions come from the lock, never from the binary (version_detectable=false)."""
    with zipfile.ZipFile(apk) as z:
        d = z.read(member)
    names = sorted({m.group(1).decode() for m in re.finditer(rb"package:([a-z0-9_]+)/", d)})
    return [{"name": n, "version": versions[n], "purl_type": "pub", "version_detectable": False,
             "files": [f"{apk.name}!/{member}"],
             "basis": f"'package:{n}/' URIs in {member}; version {versions[n]} from pubspec.lock at the tag"}
            for n in names if n in versions]


def build(spec: dict, samples: Path) -> dict:
    app = spec["app"]
    apk = samples / spec["sample"]
    rows: dict[str, dict] = {}
    if apk.suffix in (".apk", ".ipa") and any(r.get("checks") for r in spec.get("components", [])):
        with zipfile.ZipFile(apk) as z:
            for r in spec["components"]:
                verify_evidence(z, r)
    if spec.get("meta_inf"):
        for r in meta_inf_rows(apk):
            rows[f"{r['group']}:{r['name']}".lower()] = r
    for r in spec.get("components", []):
        mk = f"{r.get('group')}:{r['name']}".lower()
        key = mk if mk in rows else r["name"].lower() + ("@" + str(r.get("version")) if r.get("keep_both") else "")
        rows[key] = {**rows.get(key, {}), **r}
    for g in spec.get("generators", []):
        if g["type"] == "rust-crates":
            for r in rust_crate_rows(apk, g["members"]):
                rows.setdefault(r["name"].lower() + "@" + r["version"], r)
        elif g["type"] == "dart-packages":
            vers = json.loads((HERE / g["versions"]).read_text(encoding="utf-8-sig"))
            for r in dart_package_rows(apk, g["member"], vers):
                rows.setdefault(r["name"].lower(), r)
    primary = spec["primary"]
    comps = [_component(app, 0, {**primary, "files": primary.get("files") or [apk.name],
                                 "type": "application", "linkage": "image"}, "vendor", apk.name)]
    for r in spec.get("extra_vendor", []):  # the app's own extensions and helper bundles
        comps.append(_component(app, len(comps), {**r, "type": "application", "linkage": "image"}, "vendor", apk.name))
    for i, r in enumerate(sorted(rows.values(), key=lambda r: r["name"]), len(comps)):
        comps.append(_component(app, i, r, "third-party", apk.name))
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": {"type": "file", "name": apk.name},
                         "properties": [_prop("truth:kind", spec.get("kind", "")), _prop("truth:source", spec.get("source", ""))]},
            "components": comps}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("samples", type=Path)
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args(argv)
    out_dir = HERE / "truth"
    out_dir.mkdir(exist_ok=True)
    for sp in sorted((HERE / "specs").glob("*.json")):
        spec = json.loads(sp.read_text(encoding="utf-8-sig"))
        if a.only and spec["app"] not in a.only:
            continue
        doc = build(spec, a.samples)
        (out_dir / f"{spec['app']}.cdx.json").write_text(json.dumps(doc, indent=1), encoding="utf-8")
        print(f"{spec['app']}: {len(doc['components']) - 1} third-party rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())



