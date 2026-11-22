"""Tagged-block scanning stays linear on hostile text, and notice/A2L parsers built on it do too."""

from __future__ import annotations

import re
import time

from firmbom.analyze.detectors.a2l import parse_a2l
from firmbom.analyze.detectors.android_meta import notice_records
from firmbom.analyze.textscan import blocks


def test_blocks_matches_lazy_regex():
    text = "<a>1</a> <a>2 <a>3</a> x </a> <a>unclosed"
    want = [(m.start(), m.group(1)) for m in re.finditer(r"<a>(.*?)</a>", text, re.S)]
    got = [(m.start(), body) for m, body, _ in blocks(text, re.compile("<a>"), "</a>")]
    assert got == want


def test_hostile_inputs_are_linear():
    t0 = time.perf_counter()
    list(blocks("<a>" * 1_000_000, re.compile("<a>"), "</a>"))
    notice_records('<file-content content-id="x">' * 100_000 + "<file-name>" * 100_000)
    notice_records("<h1>" * 200_000)
    parse_a2l('/begin MOD_PAR "x"' * 100_000 + '/begin MODULE M "' * 50_000)
    assert time.perf_counter() - t0 < 4.0


def test_notice_xml_still_parsed():
    xml = ('<licenses><file-name contentId="c1" lib="libfoo">/system/lib64/libfoo.so</file-name>'
           '<file-content contentId="c1"><![CDATA[MIT License text]]></file-content></licenses>')
    assert notice_records(xml) == [("/system/lib64/libfoo.so", "<![CDATA[MIT License text]]>", "libfoo", "c1")]
    html = "<h2>/system/bin/toybox</h2><pre>BSD</pre><h2>Notes</h2>"
    assert notice_records(html)[0][0] == "/system/bin/toybox"