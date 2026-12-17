"""One component once across the nested images of one system: a root file system and the initramfs images inside it
are composed apart, and each lists the packages they were both built with. Sibling images that nothing encloses are
independent systems and keep their own components."""

from __future__ import annotations

from typing import Any, Callable

from ..model import Component

_MAX_EVIDENCE = 50


def _families(images: set[str]) -> dict[str, str]:
    """Each image -> the outermost image that encloses it (itself when none does). "." is no system image."""
    out = {}
    for image in images:
        above = [a for a in images if image.startswith(a + "/")]
        out[image] = min(above, key=len) if above else image
    return out


def fold_nested_images(components: list[Component], extra: dict[str, Any],
                       sha256_of: Callable[[str], str | None]) -> list[Component]:
    """Fold the entries of nested images that are the same component: same name, version and package URL, or an
    unversioned one whose files are byte for byte files of the one versioned entry of its name. The kept entry (the
    outermost image's) takes the files and evidence; ``extra`` (dependencies, file owners) follows it."""
    images = {c.properties.get("firmbom:image") for c in components} - {None, "."}
    family = _families(images)
    if len(set(family.values())) == len(family):
        return components  # no image encloses another
    outer = {family[i] for i in images if family[i] != i}
    with_os = {c.properties.get("firmbom:image") for c in components if c.type == "operating-system"}

    def order(c: Component) -> tuple:
        image = c.properties.get("firmbom:image") or ""
        return image not in with_os, image.count("/"), image, c.bom_ref

    mine = sorted((c for c in components if family.get(c.properties.get("firmbom:image") or "") in outer
                   and c.type != "cryptographic-asset"), key=order)
    moved: dict[str, str] = {}
    kept: dict[tuple, Component] = {}
    hashes: dict[str, set[str | None]] = {}
    for c in mine:
        # a part and a whole component stay apart, except a package's record: it is one package in both images
        part = "firmbom:part_of" in c.properties and not any(e.method.startswith("package-db") for e in c.evidence)
        base = (family[c.properties["firmbom:image"]], c.name, c.version, c.purl, c.type, part)
        first = kept.get(base)
        if first is None or first.properties["firmbom:image"] == c.properties["firmbom:image"] \
                or not (c.version or _same_bytes(c, first, sha256_of)):
            kept.setdefault(base, c)
            continue
        _join(first, c)
        moved[c.bom_ref] = first.bom_ref
    for c in mine:  # an unversioned sighting of a file another nested image's versioned entry holds too
        if c.version or c.bom_ref in moved:
            continue
        found = [v for (fam, name, version, *_), v in kept.items()
                 if version and name == c.name and fam == family[c.properties["firmbom:image"]]
                 and v.properties["firmbom:image"] != c.properties["firmbom:image"]
                 and _same_bytes(c, v, sha256_of)]
        if len(found) == 1:
            _join(found[0], c)
            moved[c.bom_ref] = found[0].bom_ref
    if not moved:
        return components
    out = [c for c in components if c.bom_ref not in moved]
    for c in out:
        if len(c.files) > 1 and c.hashes:
            hashes[c.bom_ref] = {sha256_of(f) for f in c.files}
            if len(hashes[c.bom_ref]) != 1:
                c.hashes = {}
        c.contains = sorted({moved.get(r, r) for r in c.contains} - {c.bom_ref})
    _redirect(extra, moved)
    return out


def _same_bytes(c: Component, other: Component, sha256_of: Callable[[str], str | None]) -> bool:
    mine = {sha256_of(f) for f in c.files}
    return bool(mine) and None not in mine and mine <= {sha256_of(f) for f in other.files}


def _join(keep: Component, other: Component) -> None:
    keep.files = sorted(set(keep.files) | set(other.files))
    seen = {(e.method, e.location, e.quote) for e in keep.evidence}
    keep.evidence += [e for e in other.evidence if (e.method, e.location, e.quote) not in seen]
    del keep.evidence[_MAX_EVIDENCE:]
    keep.licenses = list(dict.fromkeys([*keep.licenses, *other.licenses]))
    keep.contains = sorted(set(keep.contains) | set(other.contains))
    keep.confidence = max(keep.confidence, other.confidence)
    if other.properties.get("firmbom:tier") == "confirmed":
        keep.properties["firmbom:tier"] = "confirmed"
        keep.properties.pop("firmbom:tier_basis", None)
    for k, v in other.properties.items():
        if k not in ("firmbom:image", "firmbom:tier", "firmbom:tier_basis"):
            keep.properties.setdefault(k, v)
    also = [v for v in keep.properties.get("firmbom:also_in_images", "").split(", ") if v]
    also.append(other.properties["firmbom:image"])
    keep.properties["firmbom:also_in_images"] = ", ".join(dict.fromkeys(also))


def _redirect(extra: dict[str, Any], moved: dict[str, str]) -> None:
    extra["file_owner"] = {f: moved.get(r, r) for f, r in extra["file_owner"].items()}
    deps: dict[str, set[str]] = {}
    for src, targets in extra["dependencies"].items():
        src = moved.get(src, src)
        deps.setdefault(src, set()).update(moved.get(t, t) for t in targets)
    extra["dependencies"] = {src: sorted(t - {src}) for src, t in deps.items() if t - {src}}
