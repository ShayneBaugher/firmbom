"""Go build info: replaced modules, (devel) main modules with VCS settings, BoringCrypto."""

from __future__ import annotations

from types import SimpleNamespace

from firmbom.analyze.detectors.binary_meta import detect_go_rust


def _run(buildinfo: dict):
    node = SimpleNamespace(path="img/usr/bin/agent", fmt="elf")
    view = SimpleNamespace(unique_leaf_files=lambda: {"sha": [node]})
    facts = SimpleNamespace(elf=lambda n: {"go_buildinfo": buildinfo})
    return {c.properties.get("firmbom:go_module", c.name): c for c in detect_go_rust(view, facts)}


def test_go_buildinfo_nuances():
    got = _run({
        "go_version": "go1.22.4",
        "main": {"path": "example.com/agent", "version": "(devel)"},
        "deps": [
            {"path": "golang.org/x/net", "version": "v0.20.0",
             "replace": {"path": "github.com/acme/net", "version": "v0.20.1-acme.1"}},
            {"path": "github.com/foo/bar", "version": "v1.2.3", "replace": {"path": "../bar"}},
            {"path": "github.com/pkg/errors", "version": "v0.9.1"},
        ],
        "settings": {"vcs": "git", "vcs.revision": "0123456789abcdef", "vcs.time": "2024-05-01T10:00:00Z",
                     "vcs.modified": "true", "GOOS": "linux", "GOARCH": "arm", "GOARM": "7", "CGO_ENABLED": "0",
                     "GOEXPERIMENT": "boringcrypto"},
    })
    main = got["example.com/agent"]
    assert main.version is None and main.owns_files
    assert main.properties["firmbom:vcs_revision"] == "0123456789abcdef"
    assert main.properties["firmbom:vcs_modified"] == "true"
    assert "GOARCH=arm" in main.properties["firmbom:go_build"]
    rep = got["github.com/acme/net"]
    assert (rep.name, rep.version) == ("github.com/acme/net", "v0.20.1-acme.1")
    from firmbom.compose.compose import _Comp, make_purl
    comp = _Comp(key=("", ""), name=rep.name, version=rep.version, type="library", origin="oss", purl_type="golang")
    assert make_purl(comp) == "pkg:golang/github.com/acme/net@v0.20.1-acme.1"
    comp.version = "v2.0.0+incompatible"
    assert make_purl(comp) == "pkg:golang/github.com/acme/net@v2.0.0%2Bincompatible"
    assert rep.properties["firmbom:go_replaces"] == "golang.org/x/net@v0.20.0"
    local = got["github.com/foo/bar"]
    assert local.version is None and local.properties["firmbom:go_replaced_by_local"] == "../bar"
    assert got["github.com/pkg/errors"].version == "v0.9.1"
    assert got["golang-stdlib"].version == "1.22.4"
    assert got["boringssl"].properties["firmbom:fips_module"] == "BoringCrypto"
