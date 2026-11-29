"""Rust crates from Cargo source paths compiled into binaries."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.rust_crates import crate_paths
from firmbom.scan import scan

STRINGS = [
    b"/home/u/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.32.0/src/runtime/park.rs",
    b"C:\\Users\\u\\.cargo\\registry\\src\\github.com-1ecc6299db9ec823\\serde-1.0.130\\src\\de\\mod.rs",
    b"/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/sha-1-0.10.0/src/lib.rs",
    b"/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/windows_x86_64_gnu-0.48.5/src/lib.rs",
    b"/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/semver-1.0.0-rc.1/src/lib.rs",
    b"/b/.cargo/registry/src/my-registry-0123456789abcdef/acme-hal-2.1.0/src/gpio.rs",
    b"/root/.cargo/git/checkouts/embassy-9312dcb0ed774b29/3f2a1c9/embassy-executor/src/raw/mod.rs",
    b"/rustc/90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf/library/core/src/panicking.rs",
    b"registry/src/broken",  # no crate directory: ignored
    b"/usr/share/cargo/registry/acme-sqv-1.3.0/src/main.rs",  # Debian/Fedora vendored crates.io crate
]


def test_crate_paths():
    found = crate_paths(b"\0".join(STRINGS))
    crates = {(n, v) for _, n, v in found["crates"]}
    assert crates == {("tokio", "1.32.0"), ("serde", "1.0.130"), ("sha-1", "0.10.0"),
                      ("windows_x86_64_gnu", "0.48.5"), ("semver", "1.0.0-rc.1"), ("acme-hal", "2.1.0"),
                      ("acme-sqv", "1.3.0")}
    assert found["git"] == {("embassy", "3f2a1c9")}
    assert found["rustc"] == {"90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf"}


def test_bare_metal_rust_image(tmp_path: Path):
    img = tmp_path / "fw.bin"
    img.write_bytes(b"\x00\x20\x00\x20" + b"\xff" * 2048 + b"\0".join(STRINGS) + b"\xff" * 2048)
    res = scan(img, tmp_path / "w", isolate=False)
    by = {(c.name, c.version): c for c in res.components}
    tokio = by[("tokio", "1.32.0")]
    assert tokio.purl == "pkg:cargo/tokio@1.32.0" and tokio.origin == "open-source"
    hal = by[("acme-hal", "2.1.0")]
    assert hal.origin != "open-source" and hal.properties["firmbom:cargo_registry"].startswith("my-registry")
    std = next(c for c in res.components if c.name == "rust-std")
    assert std.properties["firmbom:rustc_commit"] == "90b35a6239c3d8bdabc530a6a0816f7ff89a0aaf"
    assert by[("embassy", "3f2a1c9")].properties["firmbom:cargo_git_revision"] == "3f2a1c9"
    assert by[("acme-sqv", "1.3.0")].origin == "open-source"
