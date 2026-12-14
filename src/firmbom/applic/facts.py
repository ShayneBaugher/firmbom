"""Facts for the checks, from what a scan recorded (a ScanResult, or the scan.json it wrote).

The scan keeps them in two places: ``kernel_configs`` (since the kernel configuration check) and
``applicability_facts``, a dict the detectors of later checks fill. Nothing here opens the firmware.
"""

from __future__ import annotations

from typing import Any

from .model import Facts


def from_doc(doc: dict[str, Any] | None) -> Facts:
    """Facts of a scan.json document (or of nothing: an SBOM from elsewhere has no facts)."""
    doc = doc if isinstance(doc, dict) else {}
    af = doc.get("applicability_facts")
    af = af if isinstance(af, dict) else {}
    f = Facts(kernel_configs=[c for c in doc.get("kernel_configs") or [] if isinstance(c, dict)])
    f.kernel_symbols = [k for k in af.get("kernel_symbols") or [] if isinstance(k, dict)]
    km = af.get("kernel_modules")
    f.kernel_module_files = km if isinstance(km, dict) else {}
    plat = af.get("platform") if isinstance(af.get("platform"), dict) else {}
    f.platform = {k: {str(x).lower() for x in v} for k, v in plat.items() if isinstance(v, list)}
    if "os" not in f.platform:  # what the scan called the image: "linux, rtos", "android", "bare-metal", "unknown"
        root = doc.get("root") if isinstance(doc.get("root"), dict) else {}
        named = str((root.get("properties") or {}).get("firmbom:platforms") or "")
        kinds = {x.strip().lower() for x in named.split(",") if x.strip()}
        if kinds:
            f.platform["os"] = kinds
    f.elf = {str(k): v for k, v in (af.get("elf") or {}).items() if isinstance(v, dict)}
    f.services = [s for s in af.get("services") or [] if isinstance(s, dict)]
    f.configs = [c for c in af.get("configs") or [] if isinstance(c, dict)]
    pres = af.get("patch_presence")
    f.patch_presence = pres if isinstance(pres, dict) else {}
    deps = doc.get("dependencies")
    f.dependencies = deps if isinstance(deps, dict) else {}
    from .checks.build_features import load as feature_families
    families = {fam: str(spec.get("property") or "") for fam, spec in feature_families().items()}
    for c in doc.get("components") or []:
        if not isinstance(c, dict) or not c.get("bom_ref"):
            continue
        if c.get("files"):
            f.component_files[str(c["bom_ref"])] = [str(p) for p in c["files"]]
        props = c.get("properties") if isinstance(c.get("properties"), dict) else {}
        for fam, prop in families.items():  # feature lists the detectors left on the component
            if prop and isinstance(props.get(prop), str):
                f.features.setdefault(str(c["bom_ref"]), {})[fam] = set(props[prop].split())
    # the owners of the files the checks have facts for: a stored component lists at most 500 of its files
    owners = af.get("file_owner")
    for path, ref in sorted((owners if isinstance(owners, dict) else {}).items()):
        files = f.component_files.setdefault(str(ref), [])
        if path not in files:
            files.append(str(path))
    return f
