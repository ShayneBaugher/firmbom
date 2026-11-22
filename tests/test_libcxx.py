"""LLVM libc++: an app's libc++_shared.so is identified; the platform's libcxx module absorbs its own sighting."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_autosar_bsw import _elf
from test_build_paths import _tar
from test_notice_merge import _notice

SYMS = [f"_ZNSt6__ndk1{len(n)}{n}C2Ev" for n in (f"acmetype{i:02d}" for i in range(48))]


def test_libcxx(tmp_path: Path):
    img = tmp_path / "sys.tar"
    _tar(img, {
        "/system/build.prop": b"ro.build.version.release=14\n",
        "/system/etc/NOTICE.xml.gz": _notice(("libcxx", "/system/lib64/libc++.so")),
        "/system/lib64/libc++.so": _elf(SYMS),
        "/system/app/Acme/lib/arm64/libc++_shared.so": _elf(SYMS + ["_ZNSt6__ndk1acmeextra"]),
    })
    r = scan(img, tmp_path / "w", isolate=False)
    owner = {f.rsplit("/", 1)[-1]: c for c in r.components for f in c.files}
    assert owner["libc++_shared.so"].name in ("libc++", "libcxx")
    assert owner["libc++.so"].name == "libcxx"
    assert len([c for c in r.components if c.name in ("libc++", "libcxx")]) <= 2
    assert not [c for c in r.components if c.name == "libc++" and any(f.endswith("/libc++.so") for f in c.files)]