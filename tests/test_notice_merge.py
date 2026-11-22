"""An Android NOTICE module and the signature sighting of the same project/version are one component."""

from __future__ import annotations

import gzip
from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def test_notice_module_absorbs_signature_twin(tmp_path: Path):
    xml = ('<licenses><file-name contentId="1" lib="curl_v_curl-8_0_1">/system/bin/curl</file-name>'
           '<file-content contentId="1"><![CDATA[Permission is hereby granted, free of charge]]></file-content>'
           '</licenses>')
    banner = b"\x00" * 64 + b"libcurl/8.0.1 OpenSSL/3.0.8\x00curl 8.0.1 (aarch64-linux-android)\x00" + b"\x00" * 64
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": gzip.compress(xml.encode()),
        "/system/bin/curl": banner,
        "/system/lib64/libvendorhttp.so": banner,  # a static copy in another file
    })
    r = scan(img, tmp_path / "w", isolate=False)
    curls = [c for c in r.components if c.name == "curl"]
    assert len(curls) == 1, [(c.name, c.version, c.files) for c in curls]
    assert curls[0].version == "8.0.1"
    assert {f.rsplit("/", 1)[-1] for f in curls[0].files} == {"curl", "libvendorhttp.so"}
