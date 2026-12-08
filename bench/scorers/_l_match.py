"""Corpus L matching logic, independent of firmbom and of any baseline tool.

A truth finding is a (item, path, kind) triple; a predicted finding is one the tool reports for the same
(item, path) with a kind mapped onto the truth vocabulary. Per (item, path, kind) the number of matches is the
smaller of the expected and the predicted count.
"""

from __future__ import annotations

from collections import Counter
from typing import Iterable

TRUTH_KINDS = ("private_key", "api_token", "signing_secret", "password", "password_hash", "empty_password",
               "uid0_account", "authorized_key")


def expected_counts(truth_files: Iterable[dict]) -> Counter:
    """Counter of (item, path, kind) for the planted findings in the truth documents."""
    out: Counter = Counter()
    for f in truth_files:
        if f.get("role") != "planted":
            continue
        for fd in f.get("findings", []):
            out[(f["item"], f["path"], fd["kind"])] += 1
    return out


def score_predictions(expected: Counter, predicted: Iterable[tuple[str, str, str]]) -> dict:
    """Recall and precision over findings. ``predicted`` items are (item, path, kind); a predicted kind outside
    the truth vocabulary, or any prediction on a look-alike file, counts against precision."""
    pred = Counter(predicted)
    matched: Counter = Counter()
    for key, n_exp in expected.items():
        matched[key] = min(n_exp, pred.get(key, 0))
    tp = sum(matched.values())
    n_exp = sum(expected.values())
    n_pred = sum(pred.values())
    per_kind: dict[str, dict[str, int]] = {}
    for (item, path, kind), n in expected.items():
        d = per_kind.setdefault(kind, {"expected": 0, "matched": 0, "predicted": 0})
        d["expected"] += n
        d["matched"] += matched[(item, path, kind)]
    for (item, path, kind), n in pred.items():
        d = per_kind.setdefault(kind, {"expected": 0, "matched": 0, "predicted": 0})
        d["predicted"] += n
    return {
        "recall": tp / n_exp if n_exp else None,
        "precision": tp / n_pred if n_pred else None,
        "tp": tp, "expected": n_exp, "predicted": n_pred,
        "per_kind": per_kind,
        "missed": [list(k) + [n - matched[k]] for k, n in expected.items() if matched[k] < n],
        "false": [list(k) + [n - matched.get(k, 0)] for k, n in pred.items() if n > matched.get(k, 0)],
    }


def relpath_in_tar(path: str, item: str) -> str:
    """Path of a firmbom file location ('<item>.tar/etc/x') or a tool path ('/scan/<item>/etc/x') as a path
    inside the item."""
    p = path.replace("\\", "/")
    marker = f"/{item}/"
    if p.startswith("/scan/") or p.startswith("./"):
        i = p.find(marker)
        if i >= 0:
            return p[i + len(marker):]
    if "/" in p and p.split("/", 1)[0].endswith(".tar"):
        return p.split("/", 1)[1]
    return p.lstrip("./").lstrip("/")
