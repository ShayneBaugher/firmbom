"""Round 15 speed: the secrets scan's prefilters and the simulator's ARM skip change no result."""

import inspect
import random
import re

from firmbom.audit import secrets as S
from firmbom.weakness import absint


def _old_is_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    return printable >= 0.9 * len(head)


def test_is_text_equals_the_byte_loop():
    rng = random.Random(1)
    for _ in range(300):
        n = rng.randint(0, 200)
        text_bias = rng.random()
        head = bytes(rng.choice(b"abc xyz\n\t\r=:") if rng.random() < text_bias else rng.randrange(1, 256)
                     for _ in range(n))
        assert S._is_text(head) == _old_is_text(head)
    assert not S._is_text(b"") and not S._is_text(b"abc\x00def")


def test_line_numbers_of_tokens_are_right_with_lazily_built_line_starts():
    token = "ghp_" + "a" * 36
    text = "\n" * 40 + f"token {token}\nnext\n"
    found = S.scan_content(text.encode(), "x.txt")
    assert [f["line"] for f in found if f["kind"] == "api_token"] == [41]
    # a binary file with newline bytes and no match builds no table and finds nothing
    assert S.scan_content(b"\x00\n" * 5000, "x.bin") == []


def test_prefiltered_line_rules_still_fire():
    text = "\n".join([
        "option password hunter22x",
        "<password>s3cretvalue</password>",
        "password = longsecret1",
        "machine example.org",
        "login joe password netrcpass",
        "createUser bob MD5 snmppassword1",
        "rocommunity communitystring1",
        "db:5432:app:user:pgpasspass",
    ])
    kinds = {f["description"].split(" in ")[-1].split(" (")[0] for f in S.scan_content(text.encode(), "x.conf")}
    assert {"uci option", "XML element", "assignment", "netrc entry", "snmpd createUser", "snmpd community",
            "pgpass entry"} <= kinds


def test_classify_key_is_cached_and_unchanged():
    assert S.classify_key("db_password") == "password"
    assert S.classify_key("db_password") == "password"
    assert S.classify_key("api_key") == "api_token"
    assert S.classify_key("hostname") is None
    assert S.classify_key.cache_info().hits >= 1


def test_arm_skip_list_covers_every_mnemonic_the_arm_model_reads():
    src = inspect.getsource(absint.Simulator._arm)
    named = set(re.findall(r'm == "(\w+)"', src))
    for group in re.findall(r"m in \(([^)]*)\)", src):
        named |= set(re.findall(r'"(\w+)"', group))
    named |= {"push", "pop"}  # (read by _push_pop_arm)
    assert len(named) > 8, "no mnemonics read from the source"
    for m in named:
        assert absint._arm_models(m), m
    assert absint._arm_models("ldrb") and absint._arm_models("streq")
    assert not absint._arm_models("cmp") and not absint._arm_models("nop")
