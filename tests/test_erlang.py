"""Erlang/OTP releases: application resource files and the runtime."""

from __future__ import annotations

from pathlib import Path

from firmbom.scan import scan

from test_build_paths import _tar


def test_erlang_release(tmp_path: Path):
    lib = "/srv/erlang/lib"
    files = {
        f"{lib}/cowboy-2.10.0/ebin/cowboy.app": (
            b'{application, cowboy, [{description, "Small, fast, modern HTTP server."}, {vsn, "2.10.0"},\n'
            b' {modules, [cowboy]}, {applications, [kernel, stdlib, crypto, cowlib, ranch]}, {env, []}]}.\n'),
        f"{lib}/cowboy-2.10.0/ebin/cowboy.beam": b"FOR1\x00\x00\x00\x10BEAM",
        f"{lib}/ranch-1.8.0/ebin/ranch.app": b'{application,ranch,[{vsn,"1.8.0"},{applications,[kernel,stdlib]}]}.',
        f"{lib}/crypto-5.4/ebin/crypto.app": b'{application, crypto, [{vsn, "5.4"}, {applications, [kernel, stdlib]}]}.',
        f"{lib}/kernel-9.2/ebin/kernel.app": b'{application, kernel, [{vsn, "9.2"}]}.',
        "/srv/erlang/erts-14.2/bin/beam.smp": b"\x7fELF-ish",
        f"{lib}/broken-1.0/ebin/broken.app": b'{application, other_name, [{vsn, "1.0"}]}.',  # name mismatch: ignored
    }
    img = tmp_path / "nerves.tar"
    _tar(img, files)
    r = scan(img, tmp_path / "w", isolate=False)
    by = {c.name: c for c in r.components}
    cow = by["cowboy"]
    assert cow.version == "2.10.0" and cow.purl == "pkg:hex/cowboy@2.10.0"
    assert cow.description == "Small, fast, modern HTTP server."
    assert {f.rsplit("/", 1)[-1] for f in cow.files} == {"cowboy.app", "cowboy.beam"}
    assert by["crypto"].purl == "pkg:generic/erlang-otp/crypto@5.4" and by["crypto"].supplier == "Ericsson"
    assert by["erts"].version == "14.2"
    assert set(r.dependencies[cow.bom_ref]) == {by["ranch"].bom_ref, by["crypto"].bom_ref, by["kernel"].bom_ref}
    assert "other_name" not in by and "broken" not in by


def test_fwup_meta_conf(tmp_path: Path):
    from firmbom.analyze.detectors.update_bundles import fwup
    meta = ('meta-product = "garden_ctl"\nmeta-description = "Garden controller"\nmeta-version = "1.4.2"\n'
            'meta-platform = "rpi3"\nmeta-architecture = "arm"\nmeta-author = "Acme"\n'
            'meta-vcs-identifier = "9f1c2ab"\nmeta-uuid = "1b6a8a8e-5a3c-5f2e-8b3a-2f7d0e1c9a11"\n')
    c = fwup(meta, "garden.fw/meta.conf")
    assert (c.name, c.version) == ("garden_ctl", "1.4.2")
    assert c.properties["firmbom:update_platform"] == "rpi3" and c.properties["firmbom:source_revision"] == "9f1c2ab"
    assert fwup('meta-product = "x"\n', "a/meta.conf") is None  # no version: not fwup metadata
