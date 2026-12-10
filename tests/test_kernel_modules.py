"""Kernel module signatures: signer, digest, signed/unsigned counts on the kernel component."""

from __future__ import annotations

import datetime
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID

from firmbom.analyze.detectors.kernel_modules import MARKER, module_signature, pkcs7_signer
from firmbom.scan import scan

from test_build_paths import _tar


def _signing_cert(cn: str):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Acme Devices"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    t0 = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(t0).not_valid_after(t0 + datetime.timedelta(days=365))
            .sign(key, hashes.SHA256()))
    return cert, key


def _sign(module: bytes, digest=hashes.SHA512()) -> bytes:
    """What scripts/sign-file appends: detached CMS without certificates or attributes."""
    cert, key = _signing_cert("Acme kernel module signing key")
    sig = (pkcs7.PKCS7SignatureBuilder().set_data(module).add_signer(cert, key, digest)
           .sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.NoCerts,
                                pkcs7.PKCS7Options.NoAttributes]))
    return module + sig + struct.pack(">BBBBB3xI", 0, 0, 2, 0, 0, len(sig)) + MARKER


def _ko(tag: bytes) -> bytes:
    hdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHI", 1, 183, 1) + bytes(40)
    return hdr + b"\0vermagic=6.1.0 SMP mod_unload aarch64\0name=" + tag + b"\0" + bytes(512)


def test_signature_parse():
    signed = _sign(_ko(b"acme_net"))
    info = module_signature(signed[-4096:])
    assert info == {"id_type": 2, "signer": "Acme kernel module signing key", "digest": "SHA-512"}
    assert module_signature(_ko(b"plain")) is None
    assert pkcs7_signer(b"\x30\x03\x02\x01\x00") is None


def test_kernel_component_gets_module_signing_facts(tmp_path: Path):
    kernel = b"\0" * 100 + b"Linux version 6.1.0 (builder@host) (gcc 12.2) #1 SMP PREEMPT" + b"\0" * 4000
    img = tmp_path / "fw.tar"
    _tar(img, {"/boot/Image": kernel,
               "/lib/modules/6.1.0/extra/acme_net.ko": _sign(_ko(b"acme_net")),
               "/lib/modules/6.1.0/extra/acme_can.ko": _sign(_ko(b"acme_can"), hashes.SHA384()),
               "/lib/modules/6.1.0/extra/acme_dbg.ko": _ko(b"acme_dbg")})
    r = scan(img, tmp_path / "w", isolate=False)
    k = [c for c in r.components if "firmbom:kernel_module_signed" in c.properties]
    assert len(k) == 1 and k[0].name == "linux_kernel" and k[0].version == "6.1.0"
    p = k[0].properties
    assert (p["firmbom:kernel_module_signed"], p["firmbom:kernel_module_unsigned"]) == ("2", "1")
    assert p["firmbom:kernel_module_signers"] == "Acme kernel module signing key (2)"
    assert p["firmbom:kernel_module_sig_digests"] == "SHA-384 (1), SHA-512 (1)"
    assert p["firmbom:kernel_module_sig_findings"] == "1 unsigned module(s) alongside signed ones"


def test_module_facts_land_on_kernel_package(tmp_path: Path):
    """OpenWrt/Yocto list the kernel as a package: the module facts go there, not to a second component."""
    status = (b"Package: kernel\nVersion: 6.1.0-1-abcdef\nStatus: install ok installed\nArchitecture: arm\n\n"
              b"Package: kmod-acme\nVersion: 6.1.0-1\nStatus: install ok installed\nArchitecture: arm\n\n")
    img = tmp_path / "fw.tar"
    _tar(img, {"/usr/lib/opkg/status": status,
               "/usr/lib/opkg/info/kmod-acme.list": b"/lib/modules/6.1.0/acme.ko\n",
               "/lib/modules/6.1.0/acme.ko": _ko(b"acme")})
    r = scan(img, tmp_path / "w", isolate=False)
    k = [c for c in r.components if "firmbom:kernel_module_unsigned" in c.properties]
    assert [c.name for c in k] == ["kernel"], [(c.name, c.version) for c in k]
    assert not any(c.name == "linux_kernel" for c in r.components)


def test_listed_module_files_are_owned_by_the_kernel(tmp_path: Path):
    """Every file a component lists has an owner in file_owner (tree.jsonl), the kernel's modules included.

    In-tree modules are listed on the kernel by a sighting that does not claim them; with no other claimant the
    listing component owns them (a rootfs without a package database, as OpenWrt images are scanned)."""
    from test_i8_evidence import _elf

    def _modinfo_ko(name: str) -> bytes:
        # marked in-tree and named by the kernel's Makefiles: since 3.2 an unmarked module is out-of-tree
        info = f"vermagic=6.1.0 SMP mod_unload aarch64\0name={name}\0license=GPL\0intree=Y\0".encode()
        return _elf({".modinfo": info, ".gnu.linkonce.this_module": bytes(64)})
    img = tmp_path / "fw.tar"
    _tar(img, {"/lib/modules/6.1.0/tun.ko": _modinfo_ko("tun"),
               "/lib/modules/6.1.0/bridge.ko": _modinfo_ko("bridge")})
    r = scan(img, tmp_path / "w", isolate=False)
    k = [c for c in r.components if c.name == "linux_kernel"]
    assert len(k) == 1
    mods = [f for f in k[0].files if f.endswith(".ko")]
    assert len(mods) == 2
    assert all(r.file_owner.get(f) == k[0].bom_ref for f in mods), {f: r.file_owner.get(f) for f in mods}
    for c in r.components:
        assert all(f in r.file_owner for f in c.files), c.name