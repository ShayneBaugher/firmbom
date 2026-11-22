"""Kernel release strings: upstream version for CPE, localversion and Android GKI branch kept."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan


def _kernel(tmp_path: Path, release: str):
    tmp_path.mkdir(parents=True, exist_ok=True)
    img = tmp_path / "vmlinux"
    img.write_bytes(b"\x00" * 64 + f"Linux version {release} (builder@host) (clang version 17.0.0) #1 SMP PREEMPT"
                    .encode() + b"\x00" * 64)
    r = scan(img, tmp_path / "w", isolate=False)
    return next(c for c in r.components if c.name == "linux_kernel")


def test_android_gki(tmp_path: Path):
    k = _kernel(tmp_path, "6.1.23-android14-4-00257-g7e35917775b8-ab9964412")
    assert k.properties["firmbom:upstream_version"] == "6.1.23"
    assert k.properties["firmbom:android_kernel_branch"] == "android14-6.1"
    assert k.properties["firmbom:android_kmi_generation"] == "4"
    assert ":linux_kernel:6.1.23:" in k.cpe


def test_plain_and_vendor_kernels(tmp_path: Path):
    k = _kernel(tmp_path / "a", "5.15.0-91-generic")
    assert k.properties["firmbom:upstream_version"] == "5.15.0" and "firmbom:android_kernel_branch" not in k.properties
    assert k.properties["firmbom:kernel_localversion"] == "-91-generic"
    k = _kernel(tmp_path / "b", "6.6.30")
    assert "firmbom:kernel_localversion" not in k.properties and ":linux_kernel:6.6.30:" in k.cpe

def test_identified_container_bytes_are_explained(tmp_path: Path):
    import gzip

    body = b"\x00" * 64 + b"Linux version 6.6.30 (b@h) (gcc version 13.2.0) #1 SMP\x00" + bytes(range(256)) * 64
    img = tmp_path / "vmlinux"
    img.write_bytes(body + gzip.compress(b"embedded initramfs payload " * 200) + body)
    r = scan(img, tmp_path / "w", isolate=False)
    assert any(c.name == "linux_kernel" for c in r.components)
    assert r.coverage["unexplained_bytes"] == 0