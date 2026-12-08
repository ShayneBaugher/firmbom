"""Unit tests for corpus L matching, kind mapping and leak detection (no firmbom, no docker)."""

import base64
from collections import Counter

from bench.scorers._l_match import expected_counts, relpath_in_tar, score_predictions
from bench.scorers.L import count_leaks, credential_predictions, crypto_kind, leak_encodings, _split_key


def _truth(*files):
    return [dict(item="sec-01", **f) for f in files]


def test_expected_counts_only_planted_and_counts_duplicates():
    rows = _truth(
        {"path": "a.key", "role": "planted", "findings": [{"kind": "private_key"}]},
        {"path": "b.conf", "role": "planted", "findings": [{"kind": "api_token"}, {"kind": "api_token"}]},
        {"path": "c.txt", "role": "lookalike", "findings": []},
    )
    exp = expected_counts(rows)
    assert exp == Counter({("sec-01", "a.key", "private_key"): 1, ("sec-01", "b.conf", "api_token"): 2})


def test_score_perfect_and_partial():
    exp = Counter({("sec-01", "a.key", "private_key"): 1, ("sec-01", "b.conf", "api_token"): 2})
    perfect = score_predictions(exp, [("sec-01", "a.key", "private_key"), ("sec-01", "b.conf", "api_token"),
                                      ("sec-01", "b.conf", "api_token")])
    assert perfect["recall"] == 1.0 and perfect["precision"] == 1.0 and perfect["missed"] == []

    partial = score_predictions(exp, [("sec-01", "a.key", "private_key"), ("sec-01", "b.conf", "api_token")])
    assert partial["tp"] == 2 and partial["recall"] == 2 / 3 and partial["precision"] == 1.0
    assert partial["missed"] == [["sec-01", "b.conf", "api_token", 1]]


def test_false_positive_on_lookalike_counts_against_precision():
    exp = Counter({("sec-01", "a.key", "private_key"): 1})
    res = score_predictions(exp, [("sec-01", "a.key", "private_key"), ("sec-01", "ca.crt", "certificate")])
    assert res["precision"] == 0.5 and res["recall"] == 1.0
    assert res["false"] == [["sec-01", "ca.crt", "certificate", 1]]


def test_wrong_kind_on_right_file_is_not_a_match():
    exp = Counter({("sec-01", "a.key", "private_key"): 1})
    res = score_predictions(exp, [("sec-01", "a.key", "password")])
    assert res["tp"] == 0 and res["recall"] == 0.0 and res["precision"] == 0.0


def test_empty_denominators_give_none():
    res = score_predictions(Counter(), [])
    assert res["recall"] is None and res["precision"] is None


def test_relpath_in_tar_handles_firmbom_and_tool_paths():
    assert relpath_in_tar("sec-01.tar/etc/ssl/a.key", "sec-01") == "etc/ssl/a.key"
    assert _split_key("/scan/sec-01/etc/x.env") == ("sec-01", "etc/x.env")
    assert _split_key("./sec-02/root/.netrc") == ("sec-02", "root/.netrc")
    assert _split_key("sec-03/etc/passwd") == ("sec-03", "etc/passwd")


def test_crypto_kind_mapping():
    key = {"firmbom:crypto_properties": '{"assetType": "related-crypto-material",'
                                        ' "relatedCryptoMaterialProperties": {"type": "private-key"}}'}
    cert = {"firmbom:crypto_properties": '{"assetType": "certificate"}'}
    pub = {"firmbom:crypto_properties": '{"assetType": "related-crypto-material",'
                                        ' "relatedCryptoMaterialProperties": {"type": "public-key"}}'}
    assert crypto_kind(key) == "private_key"
    assert crypto_kind(cert) == "certificate"
    assert crypto_kind(pub).startswith("crypto:")
    assert crypto_kind({}) .startswith("crypto:")


def test_credential_predictions_map_findings_to_files():
    cred = {
        "filesystems": [],
        "authorized_keys": [],
        "findings": [
            {"root": "srv/rootfs-5", "user": "admin", "issue": "preset password, weak des-crypt hash"},
            {"root": "srv/rootfs-6", "user": "admin", "issue": "preset password (sha512-crypt hash) shipped in the image"},
            {"root": "srv/rootfs-7", "user": "root", "issue": "login account with an empty password"},
            {"root": "/", "user": "toor", "issue": "additional UID-0 account"},
            {"root": "srv/rootfs-8/root/.ssh/authorized_keys", "user": "x", "issue": "1 preset SSH authorized key(s)"},
        ],
    }
    got = credential_predictions(cred, "sec-01")
    assert got == [
        ("sec-01", "srv/rootfs-5/etc/shadow", "password_hash"),
        ("sec-01", "srv/rootfs-6/etc/shadow", "password_hash"),
        ("sec-01", "srv/rootfs-7/etc/passwd", "empty_password"),
        ("sec-01", "etc/passwd", "uid0_account"),
        ("sec-01", "srv/rootfs-8/root/.ssh/authorized_keys", "authorized_key"),
    ]
    assert credential_predictions({}, "sec-01") == []


def test_leak_encodings_cover_raw_base64_and_hex():
    v = b"Winter2024secret"
    encs = leak_encodings(v)
    assert encs[0] == v
    assert encs[1] == base64.b64encode(v)
    assert encs[2] == v.hex().encode()
    assert encs[3] == v.hex().upper().encode()


def test_count_leaks_finds_each_encoding(tmp_path):
    secret = b"planted-value-0123456789"
    run = tmp_path / "run"
    run.mkdir()
    (run / "scan.json").write_text('{"x": "%s"}' % base64.b64encode(secret).decode(), encoding="utf-8")
    (run / "sbom.cdx.json").write_text("clean output", encoding="utf-8")
    n, where = count_leaks([run], [("sec-01", "etc/x", secret), ("sec-01", "etc/y", b"absent-value-98765")])
    assert n == 1 and where == ["sec-01:etc/x"]
