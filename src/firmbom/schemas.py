"""Bundled published JSON schemas, for ``firmbom sbom validate`` and the tests.

Schemas live in ``data/schemas`` (see ``data/schemas/NOTICE.md`` for their sources and licences):
CycloneDX 1.4 to 1.7 (with the SPDX and JSF references CycloneDX uses), SPDX 2.3 and SPDX 3.0.1.
Validation needs the ``jsonschema`` package (``pip install firmbom[schema]``); nothing else in firmbom
depends on it.
"""

from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources
from typing import Any

SCHEMA_FILES = {
    "cyclonedx-1.4": "bom-1.4.schema.json",
    "cyclonedx-1.5": "bom-1.5.schema.json",
    "cyclonedx-1.6": "bom-1.6.schema.json",
    "cyclonedx-1.7": "bom-1.7.schema.json",
    "spdx-2.3": "spdx-2.3-schema.json",
    "spdx-3.0.1": "spdx-3.0.1-json-schema.json",
}
# CycloneDX refers to these by absolute URL; they are served from the bundle instead of the network
REFERENCED = {
    "http://cyclonedx.org/schema/spdx.schema.json": "cyclonedx-spdx.schema.json",
    "http://cyclonedx.org/schema/jsf-0.82.schema.json": "cyclonedx-jsf-0.82.schema.json",
    "http://cyclonedx.org/schema/cryptography-defs.schema.json": "cyclonedx-cryptography-defs.schema.json",
}


class SchemaUnavailable(RuntimeError):
    pass


def _read(name: str) -> dict[str, Any]:
    text = resources.files("firmbom").joinpath("data", "schemas", name).read_text(encoding="utf-8")
    return json.loads(text)


@lru_cache(maxsize=None)
def schema(key: str) -> dict[str, Any]:
    return _read(SCHEMA_FILES[key])


def _registry() -> Any:
    try:
        from referencing import Registry, Resource
        from referencing.jsonschema import DRAFT202012, DRAFT7
    except ImportError as e:  # pragma: no cover - depends on the environment
        raise SchemaUnavailable("schema validation needs the 'jsonschema' package: pip install firmbom[schema]") from e
    reg: Any = Registry()
    for url, name in REFERENCED.items():
        reg = reg.with_resource(url, Resource.from_contents(_read(name), default_specification=DRAFT7))
    for key in SCHEMA_FILES:
        doc = schema(key)
        if isinstance(doc.get("$id"), str):
            reg = reg.with_resource(doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012))
    return reg


def validator(key: str) -> Any:
    try:
        import jsonschema
    except ImportError as e:
        raise SchemaUnavailable("schema validation needs the 'jsonschema' package: pip install firmbom[schema]") from e
    doc = schema(key)
    cls = jsonschema.validators.validator_for(doc, default=jsonschema.Draft202012Validator)
    return cls(doc, registry=_registry())


def errors(key: str, document: Any, limit: int = 20) -> list[str]:
    """Human-readable schema violations of ``document`` under the bundled schema ``key`` (empty when valid)."""
    out: list[str] = []
    for err in sorted(validator(key).iter_errors(document), key=lambda e: [str(p) for p in e.absolute_path]):
        where = "/".join(str(p) for p in err.absolute_path) or "(root)"
        out.append(f"{where}: {err.message[:200]}")
        if len(out) >= limit:
            break
    return out


def cyclonedx_key(doc: dict[str, Any]) -> str | None:
    spec = str(doc.get("specVersion", ""))
    key = f"cyclonedx-{spec}"
    return key if key in SCHEMA_FILES else None
