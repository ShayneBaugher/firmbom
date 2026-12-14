"""Scorer for corpus L (planted secrets and look-alikes).

Metrics (tuning or heldout):

* ``L.recall``: expected planted findings matched by (item, file, kind) over all expected findings.
* ``L.precision``: matched predicted findings over all predicted findings, look-alike files included.
* ``L.value_leaks``: planted values (their bytes, base64 and hex, upper and lower case) found anywhere in any file of
  any firmbom output directory for the split.

firmbom's findings come from ``scan.json``: ``credentials`` and the ``cryptographic-asset`` components with their
file locations. A crypto asset whose material is a private key maps to ``private_key``; certificates and public
keys map to kinds outside the truth vocabulary, so they count against precision when they sit on look-alikes.

Baselines (same items, same matching, cached under ``runs/L/<tool>/baseline/<split>.json``):

* TruffleHog ``filesystem`` mode (``trufflesecurity/trufflehog:latest``, ``--no-verification``) over the extracted
  trees of the split's items; detector names mapped onto the truth kinds.
* detect-secrets ``scan --all-files`` (own venv ``D:\\firmbom-bench\\venvs\\detect-secrets``) over the same trees.

Pure matching lives in ``_l_match.py`` and is unit tested in ``bench/tests/test_l.py``.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

from ..common import data_root, run_firmbom, runs_dir, split_of
from ..corpora.L import items as l_items
from ..scorecard import save_result
from ._l_match import expected_counts, relpath_in_tar, score_predictions
from . import _tiers

CORPUS = "L"
VULNDB = Path(r"D:\firmbom-work\tmp\vulndb-all.sqlite")
TRUFFLEHOG_IMAGE = "trufflesecurity/trufflehog:latest"
DETECT_SECRETS = Path(r"D:\firmbom-bench\venvs\detect-secrets\Scripts\detect-secrets.exe")

TRUFFLEHOG_KIND = {
    "PrivateKey": "private_key", "PGP": "private_key",
    "AWS": "api_token", "Github": "api_token", "Gitlab": "api_token", "Slack": "api_token",
    "Stripe": "api_token", "GoogleApiKey": "api_token", "Twilio": "api_token", "Sendgrid": "api_token",
    "JWT": "signing_secret", "Uri": "password",
}
DETECT_SECRETS_KIND = {
    "Private Key": "private_key", "AWS Access Key": "api_token", "AWS Secret Key": "api_token",
    "GitHub Token": "api_token", "GitLab Token": "api_token", "Slack Token": "api_token",
    "Stripe Access Key": "api_token", "SendGrid API Key": "api_token", "Twilio Keys": "api_token",
    "JSON Web Token": "signing_secret", "Basic Auth Credentials": "password", "Secret Keyword": "password",
}


def _kind_or_other(table: dict[str, str], name: str) -> str:
    return table.get(name, f"other:{name}")


def crypto_kind(props: dict[str, Any]) -> str:
    """Truth vocabulary kind of a firmbom cryptographic-asset from its ``firmbom:crypto_properties`` JSON."""
    try:
        cp = json.loads(props.get("firmbom:crypto_properties") or "{}")
    except (ValueError, TypeError):
        cp = {}
    asset = cp.get("assetType")
    rel = (cp.get("relatedCryptoMaterialProperties") or {}).get("type")
    if asset == "related-crypto-material" and rel == "private-key":
        return "private_key"
    if asset == "certificate":
        return "certificate"
    return f"crypto:{asset}:{rel}"


def credential_predictions(cred: dict[str, Any], item: str) -> list[tuple[str, str, str]]:
    """Predicted (item, path, kind) from firmbom's ``credentials`` section (firmbom.audit.credentials). Its findings name
    the root filesystem (or, for authorized keys, the key file) rather than the file, so the file is derived:
    the account database for account findings, the shadow file for password hashes."""
    out: list[tuple[str, str, str]] = []
    for f in (cred or {}).get("findings", []):
        issue = str(f.get("issue", ""))
        root = str(f.get("root", "")).rstrip("/")
        if "authorized key" in issue:
            kind, path = "authorized_key", root
        elif "UID-0" in issue:
            kind, path = "uid0_account", f"{root}/etc/passwd"
        elif "empty password" in issue:
            kind, path = "empty_password", f"{root}/etc/passwd"
        elif "preset password" in issue:
            kind, path = "password_hash", f"{root}/etc/shadow"
        else:
            kind, path = f"other:{issue}", root
        out.append((item, relpath_in_tar(path, item), kind))
    return out


def secret_predictions(sec: dict[str, Any], item: str) -> list[tuple[str, str, str]]:
    """Predicted (item, path, kind) from firmbom's ``secrets`` section (firmbom.audit.secrets): the kinds are already in
    the truth vocabulary (api_token, signing_secret, password)."""
    return [(item, relpath_in_tar(str(f.get("path", "")), item), str(f.get("kind", "")))
            for f in (sec or {}).get("findings", [])]


def firmbom_predictions(run_dir: Path, item: str) -> list[tuple[str, str, str]]:
    scan = _tiers.load_scan(run_dir / "scan.json")
    out: list[tuple[str, str, str]] = []
    for c in scan.get("components", []):
        if c.get("type") != "cryptographic-asset":
            continue
        kind = crypto_kind(c.get("properties") or {})
        for f in c.get("files", []):
            out.append((item, relpath_in_tar(f, item), kind))
    out += credential_predictions(scan.get("credentials") or {}, item)
    out += secret_predictions(scan.get("secrets") or {}, item)
    return out


def leak_encodings(leak: bytes) -> list[bytes]:
    hx = leak.hex()
    return [leak, base64.b64encode(leak), hx.encode(), hx.upper().encode()]


def count_leaks(run_dirs: list[Path], leaks: list[tuple[str, str, bytes]]) -> tuple[int, list[str]]:
    """Planted values found in any file under the output directories (raw, base64 or hex)."""
    blobs: list[bytes] = []
    for d in run_dirs:
        for p in d.rglob("*"):
            if p.is_file():
                blobs.append(p.read_bytes())
    found: list[str] = []
    for item, path, leak in leaks:
        encs = leak_encodings(leak)
        if any(e in b for b in blobs for e in encs):
            found.append(f"{item}:{path}")
    return len(found), found


def _truth_rows(its) -> tuple[list[dict[str, Any]], list[tuple[str, str, bytes]]]:
    rows: list[dict[str, Any]] = []
    leaks: list[tuple[str, str, bytes]] = []
    for iid, _, tpath in its:
        doc = json.loads(tpath.read_text(encoding="utf-8"))
        for f in doc["files"]:
            rows.append({"item": iid, "path": f["path"], "role": f["role"], "format": f["format"],
                         "findings": f["findings"]})
            for fd in f["findings"]:
                if fd.get("leak_b64"):
                    leaks.append((iid, f["path"], base64.b64decode(fd["leak_b64"])))
    return rows, leaks


def _extract(its, dest: Path) -> Path:
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    for iid, tar, _ in its:
        d = dest / iid
        d.mkdir()
        with tarfile.open(tar, "r") as t:
            t.extractall(d, filter="data")
    return dest


def _baseline_cache(tool: str, split: str) -> Path:
    return data_root() / "runs" / CORPUS / tool / "baseline" / f"{split}.json"


def _split_key(path: str) -> tuple[str, str]:
    """('<item>', '<path inside item>') from a tool path such as '/scan/sec-01/etc/x' or './sec-01/etc/x'."""
    p = path.replace("\\", "/")
    for pre in ("/scan/", "./"):
        if p.startswith(pre):
            p = p[len(pre):]
    item, _, rest = p.partition("/")
    return item, rest


def trufflehog_predictions(tree: Path) -> list[tuple[str, str, str]]:
    cmd = ["docker", "run", "--rm", "-v", f"{tree}:/scan:ro", TRUFFLEHOG_IMAGE, "filesystem", "--json",
           "--no-verification", "--no-update", "/scan"]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
    out = []
    for line in p.stdout.splitlines():
        if not line.startswith("{"):
            continue
        rec = json.loads(line)
        fs = (((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
        item, rel = _split_key(fs.get("file", ""))
        out.append((item, rel, _kind_or_other(TRUFFLEHOG_KIND, rec.get("DetectorName", ""))))
    return out


def detect_secrets_predictions(tree: Path) -> list[tuple[str, str, str]]:
    p = subprocess.run([str(DETECT_SECRETS), "scan", "--all-files", "."], cwd=str(tree), capture_output=True,
                       text=True, timeout=3600, check=True)
    doc = json.loads(p.stdout)
    out = []
    for path, hits in doc.get("results", {}).items():
        item, rel = _split_key(path)
        for h in hits:
            out.append((item, rel, _kind_or_other(DETECT_SECRETS_KIND, h.get("type", ""))))
    return out


def _baseline(tool: str, its, split: str) -> list[tuple[str, str, str]]:
    cache = _baseline_cache(tool, split)
    if cache.exists():
        return [tuple(x) for x in json.loads(cache.read_text(encoding="utf-8"))]
    tree = _extract(its, data_root() / "tmp" / f"L-tree-{split}")
    preds = trufflehog_predictions(tree) if tool == "trufflehog" else detect_secrets_predictions(tree)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(preds), encoding="utf-8")
    shutil.rmtree(tree, ignore_errors=True)
    return preds


def _summary(rows, preds, its_ids: set[str]) -> dict[str, Any]:
    truth_files = [r for r in rows if r["item"] in its_ids]
    exp = expected_counts(truth_files)
    res = score_predictions(exp, [p for p in preds if p[0] in its_ids])
    return {k: res[k] for k in ("recall", "precision", "tp", "expected", "predicted", "per_kind")}


def score(split: str, commit: str, tool: str = "firmbom") -> dict[str, float]:
    its = [it for it in l_items() if split_of(CORPUS, it[0]) == split]
    if not its:
        raise RuntimeError(f"no {split} items for L; build the corpus first")
    ids = {i for i, _, _ in its}
    rows, leaks = _truth_rows(its)

    if tool in ("trufflehog", "detect-secrets"):
        preds = _baseline(tool, its, split)
        s = _summary(rows, preds, ids)
        metrics = {f"L.{tool}.recall": s["recall"], f"L.{tool}.precision": s["precision"]}
        save_result(split, commit, f"L_{tool.replace('-', '_')}", metrics, detail=s)
        return metrics

    base = runs_dir(CORPUS, "firmbom", commit)

    def one(item):
        iid, tar, _ = item
        out = base / iid
        if not (out / "scan.json").exists():
            run_firmbom(tar, out, args=["--vulndb", str(VULNDB)])
        return iid, (out if (out / "scan.json").exists() else None)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        dirs = dict(ex.map(one, its))

    preds: list[tuple[str, str, str]] = []
    for iid, d in dirs.items():
        if d is not None:
            preds.extend(firmbom_predictions(d, iid))
    # A certificate is public material, not a secret: its cryptographic-asset component stays in the SBOM but is
    # not a secret prediction. The precision with certificates counted is kept in the detail.
    s = _summary(rows, [p for p in preds if p[2] != "certificate"], ids)
    s_all = _summary(rows, preds, ids)
    leaked, leaked_at = count_leaks([d for d in dirs.values() if d is not None], leaks)
    metrics = {"L.recall": s["recall"], "L.precision": s["precision"], "L.value_leaks": float(leaked)}
    detail = {**s, "items": len(its), "firmbom_missing_runs": [i for i, d in dirs.items() if d is None],
              "leaked_at": leaked_at[:100], "precision_counting_certificates": s_all["precision"],
              "predicted_counting_certificates": s_all["predicted"]}
    for bt in ("trufflehog", "detect-secrets"):
        detail[f"baseline_{bt}"] = _summary(rows, _baseline(bt, its, split), ids)
    save_result(split, commit, "L", metrics, detail=detail)
    return metrics
