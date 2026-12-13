"""``embedded.mobileprovision``: the provisioning profile Apple signs for an iOS app.

The file is a CMS (PKCS#7) SignedData envelope whose signed content is an XML property list. The plist is
read from inside the envelope (the content is stored verbatim, so no signature is verified: the facts say
what the profile claims, as the app's Info.plist does). Facts surfaced:

* team id and application identifier (``TeamIdentifier``, ``Entitlements.application-identifier``),
* the profile's name, creation and expiry dates,
* how many devices it provisions, and the kind of distribution that implies: ``ProvisionsAllDevices`` is an
  enterprise (in-house) profile, a device list with ``get-task-allow`` a development profile, a device list
  without it an ad-hoc profile, and neither an App Store profile,
* the subject and SHA-256 of the first developer certificate it names.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any

from .apk_signing import cert_facts
from .plist import parse_plist

MAX_PROFILE = 2 << 20
_APPLE_EPOCH = _dt.datetime(2001, 1, 1, tzinfo=_dt.timezone.utc)


def _plist_in(data: bytes) -> dict | None:
    start = data.find(b"<?xml")
    end = data.rfind(b"</plist>")
    if start < 0 or end < start:
        return None
    doc = parse_plist(data[start:end + len(b"</plist>")])
    return doc if isinstance(doc, dict) else None


def _date(v: Any) -> str | None:
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        try:
            return (_APPLE_EPOCH + _dt.timedelta(seconds=float(v))).strftime("%Y-%m-%d")
        except (OverflowError, ValueError):
            return None
    return None


def provision_facts(data: bytes) -> dict[str, str] | None:
    """Properties (``firmbom:provision_*``) from a provisioning profile; None when it is not one."""
    if not data or len(data) > MAX_PROFILE or data[:1] != b"\x30":
        return None  # a DER SEQUENCE: the CMS envelope
    try:
        doc = _plist_in(data)
    except ValueError:
        return None
    if not doc or not any(k in doc for k in ("TeamIdentifier", "ProvisionedDevices", "ProvisionsAllDevices",
                                              "Entitlements", "UUID")):
        return None
    out: dict[str, str] = {}
    teams = doc.get("TeamIdentifier")
    if isinstance(teams, list) and teams and isinstance(teams[0], str):
        out["firmbom:provision_team_id"] = teams[0]
    ents = doc.get("Entitlements") if isinstance(doc.get("Entitlements"), dict) else {}
    app_id = ents.get("application-identifier")
    if isinstance(app_id, str) and app_id:
        out["firmbom:provision_app_id"] = app_id[:200]
    name = doc.get("Name")
    if isinstance(name, str) and name:
        out["firmbom:provision_name"] = name[:200]
    for key, prop in (("CreationDate", "created"), ("ExpirationDate", "expires")):
        d = _date(doc.get(key))
        if d:
            out[f"firmbom:provision_{prop}"] = d
    devices = doc.get("ProvisionedDevices")
    if isinstance(devices, list):
        out["firmbom:provisioned_devices"] = str(len(devices))
    if doc.get("ProvisionsAllDevices") is True:
        kind = "enterprise"
    elif isinstance(devices, list):
        kind = "development" if ents.get("get-task-allow") is True else "ad-hoc"
    else:
        kind = "app-store"
    out["firmbom:provision_type"] = kind
    certs = doc.get("DeveloperCertificates")
    if isinstance(certs, list) and certs and isinstance(certs[0], (bytes, bytearray)):
        facts = cert_facts(bytes(certs[0]))
        if facts:
            out["firmbom:provision_signer"] = facts["subject"][:300]
            out["firmbom:provision_signer_sha256"] = facts["sha256"]
    return out
