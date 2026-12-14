"""Flatpak installs, AppStream/AppData metainfo and OSTree deployments."""

from __future__ import annotations

from pathlib import Path

from firmbom.analyze.detectors.app_metadata import newest_release, parse_keyfile, parse_metainfo, xml_root
from firmbom.scan import scan

from test_build_paths import _tar

# Flatpak: the [Application] keyfile and the metainfo written by flatpak's tests/make-test-app.sh (APP_ID
# org.test.Hello, substituted). https://github.com/flatpak/flatpak/blob/main/tests/make-test-app.sh
FLATPAK_METADATA = b"""[Application]
name=org.test.Hello
runtime=org.test.Platform/x86_64/stable
sdk=org.test.Platform/x86_64/stable

[Extension org.test.Hello.Locale]
directory=share/runtime/locale
autodelete=true
locale-subset=true

[Extension org.test.Hello.Plugin]
directory=share/hello/extra
"""

FLATPAK_METAINFO = b"""<?xml version="1.0" encoding="UTF-8"?>
<components version="0.8">
  <component type="desktop">
    <id>org.test.Hello.desktop</id>
    <name>Hello world test app: org.test.Hello</name>
    <summary>Print a greeting</summary>
    <description><p>This is a test app.</p></description>
    <developer>
      <name>Developer name</name>
    </developer>
    <categories>
      <category>Utility</category>
    </categories>
    <icon height="64" width="64" type="cached">64x64/org.gnome.gedit.png</icon>
    <releases>
      <release timestamp="1525132800" version="0.0.1"/>
    </releases>
  </component>
</components>
"""

# AppStream sample tests/samples/appdata.xml (legacy AppData root <component>, no releases)
APPDATA = b"""<?xml version="1.0"?>
  <component type="desktop-application">
  <id>org.mozilla.firefox</id>
  <name>Firefox</name>
  <name lang="fr-FR">Renard de feu</name>
  <summary>Web browser</summary>
  <pkgname>firefox-bin</pkgname>
</component>
"""

# AppStream sample tests/samples/appdata-legacy.xml (root <application>, no <name>)
APPDATA_LEGACY = b"""<?xml version="1.0" encoding="UTF-8"?>
<!-- Copyright 2013 Richard Hughes <richard@hughsie.com> -->
<application>
  <id type="desktop">org.gnome.Software.desktop</id>
  <metadata_license>FSFAP</metadata_license>
  <project_license>GPL-2.0+</project_license>
  <summary>Application manager for GNOME</summary>
  <url type="homepage">https://wiki.gnome.org/Design/Apps/Software</url>
  <compulsory_for_desktop>GNOME</compulsory_for_desktop>
</application>
"""

# AppStream sample tests/samples/org.example.pomidaq.metainfo.xml (releases kept in a separate file)
POMIDAQ = b"""<?xml version="1.0" encoding="utf-8"?>
<component type="desktop-application">
  <id>org.example.pomidaq</id>
  <name>PoMiDAQ</name>
  <summary>View and record videos from UCLA Miniscopes</summary>
  <metadata_license>FSFAP</metadata_license>
  <project_license>LGPL-3.0+</project_license>
  <launchable type="desktop-id">pomidaq.desktop</launchable>
  <content_rating type="oars-1.1"/>
  <releases type="external" url="https://raw.githubusercontent.com/ximion/appstream/main/tests/samples/releases/org.example.pomidaq.releases.xml" />
</component>
"""

# AppStream sample tests/samples/releases/org.example.pomidaq.releases.xml (trimmed to the release headers)
POMIDAQ_RELEASES = b"""<?xml version="1.0" encoding="utf-8"?>
<releases>
  <release type="stable" version="0.4.5" date="2022-08-20T00:00:00Z">
    <description><p>This release adds the following features:</p></description>
  </release>
  <release type="stable" version="0.4.4" date="2021-12-16T00:00:00Z">
    <description><p>This release adds the following features:</p></description>
  </release>
  <release type="stable" version="0.4.2" date="2021-05-24T00:00:00Z">
    <description><p>This release adds the following features:</p></description>
  </release>
</releases>
"""

# AppStream sample data/org.freedesktop.appstream.cli.metainfo.xml (no releases element)
CLI_METAINFO = b"""<?xml version="1.0" encoding="UTF-8"?>
<!-- Copyright 2016-2022 Matthias Klumpp -->
<component type="console-application">
  <id>org.freedesktop.appstream.cli</id>
  <metadata_license>FSFAP</metadata_license>
  <project_license>LGPL-2.1+</project_license>

  <name>AppStream CLI</name>
  <summary>An utility to work with AppStream metadata</summary>

  <project_group>Freedesktop</project_group>
  <developer id="org.freedesktop">
    <name translate="no">Matthias Klumpp</name>
  </developer>
  <provides>
    <binary>appstreamcli</binary>
  </provides>
  <content_rating type="oars-1.1" />
</component>
"""

# OSTree: origin file written by ostree-sysroot-deploy.c (write_origin_file_internal) at
# ostree/deploy/<osname>/deploy/<checksum>.<serial>.origin
CHECKSUM = "0123456789abcdef" * 4
OSTREE_ORIGIN = b"[origin]\nrefspec=fedora:fedora/stable/x86_64/silverblue\n"


def test_keyfile_and_release_helpers():
    kf = parse_keyfile(FLATPAK_METADATA.decode())
    assert kf["Application"]["name"] == "org.test.Hello"
    assert kf["Application"]["runtime"] == "org.test.Platform/x86_64/stable"
    assert "Extension org.test.Hello.Plugin" in kf and kf["Extension org.test.Hello.Plugin"]["directory"] == \
        "share/hello/extra"
    assert parse_keyfile(OSTREE_ORIGIN.decode()) == {"origin": {"refspec": "fedora:fedora/stable/x86_64/silverblue"}}
    # newest by date, not by position; first one wins a tie
    el = xml_root('<releases><release version="1.0" date="2020-01-01"/>'
                  '<release version="2.0" date="2024-05-05"/><release version="1.5" timestamp="1700000000"/></releases>')
    assert newest_release(el) == "2.0"
    assert newest_release(xml_root("<releases/>")) is None


def test_metainfo_parsers():
    cli = parse_metainfo(CLI_METAINFO.decode())
    assert cli["id"] == "org.freedesktop.appstream.cli" and cli["type"] == "console-application"
    assert cli["license"] == "LGPL-2.1+" and cli["developer"] == "Matthias Klumpp" and cli["version"] is None
    legacy = parse_metainfo(APPDATA_LEGACY.decode())
    assert legacy["id"] == "org.gnome.Software.desktop" and legacy["license"] == "GPL-2.0+"
    assert legacy["name"] is None  # the legacy file has no <name>; the id is the component identity
    fx = parse_metainfo(APPDATA.decode())
    assert fx["name"] == "Firefox"  # the translated <name lang="fr-FR"> is not picked
    pom = parse_metainfo(POMIDAQ.decode())
    assert pom["external"] is True and pom["version"] is None and pom["license"] == "LGPL-3.0+"
    assert newest_release(xml_root(POMIDAQ_RELEASES.decode())) == "0.4.5"


def test_doctype_and_bad_ids_are_refused():
    bomb = ('<?xml version="1.0"?><!DOCTYPE component [<!ENTITY a "aaaa">]>'
            '<component type="desktop-application"><id>x.y</id><name>&a;</name></component>')
    assert parse_metainfo(bomb) is None
    assert parse_metainfo('<component><id>../../etc/passwd</id></component>') is None
    assert parse_metainfo('<component><id>org.x</id></component>') is not None
    assert parse_metainfo('<html><id>org.x</id></html>') is None


def _names(comps, method):
    return {c.name: c for c in comps if any(e.method == method for e in c.evidence)}


def test_flatpak_app_end_to_end(tmp_path: Path):
    app = "/var/lib/flatpak/app/org.test.Hello/x86_64/stable/active"
    img = tmp_path / "flatpak.tar"
    _tar(img, {
        "/etc/os-release": b"ID=fedora\n",
        f"{app}/metadata": FLATPAK_METADATA,
        f"{app}/files/share/metainfo/org.test.Hello.metainfo.xml": FLATPAK_METAINFO,
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    c = next(c for c in comps if c.name == "org.test.Hello")
    assert c.version == "0.0.1" and c.type == "application" and c.supplier == "Developer name"
    assert c.purl.startswith("pkg:generic/org.test.Hello@0.0.1")
    assert c.properties["firmbom:arch"] == "x86_64" and c.properties["firmbom:branch"] == "stable"
    assert c.properties["firmbom:flatpak_runtime"] == "org.test.Platform/x86_64/stable"
    assert any(f.endswith("/metadata") for f in c.files)
    assert any(f.endswith("org.test.Hello.metainfo.xml") for f in c.files)
    assert c.evidence[0].method == "manifest:flatpak-metadata"


def test_flatpak_runtime_version_is_branch(tmp_path: Path):
    rt = "/var/lib/flatpak/runtime/org.test.Platform/x86_64/23.08/active"
    img = tmp_path / "rt.tar"
    _tar(img, {f"{rt}/metadata": b"[Runtime]\nname=org.test.Platform\nruntime=org.test.Platform/x86_64/23.08\n"})
    c = next(c for c in scan(img, tmp_path / "w", isolate=False).components if c.name == "org.test.Platform")
    assert c.version == "23.08" and c.type == "framework" and c.purl == "pkg:generic/org.test.Platform@23.08"
    assert c.properties["firmbom:flatpak_kind"] == "runtime"


def test_appstream_external_releases_and_dpkg_ownership(tmp_path: Path):
    img = tmp_path / "meta.tar"
    _tar(img, {
        "/usr/share/metainfo/org.example.pomidaq.metainfo.xml": POMIDAQ,
        "/usr/share/metainfo/releases/org.example.pomidaq.releases.xml": POMIDAQ_RELEASES,
        "/usr/share/metainfo/org.freedesktop.appstream.cli.metainfo.xml": CLI_METAINFO,
        "/usr/share/appdata/org.gnome.Software.desktop.appdata.xml": APPDATA_LEGACY,
        # a package database owns the Firefox metainfo: that package is reported by its own detector
        "/usr/share/metainfo/org.mozilla.firefox.metainfo.xml": APPDATA,
        "/var/lib/dpkg/info/firefox.list": b"/usr/share/metainfo/org.mozilla.firefox.metainfo.xml\n",
        "/var/lib/dpkg/status": b"Package: firefox\nStatus: install ok installed\nArchitecture: amd64\nVersion: 120.0-1\n\n",
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    pom = next(c for c in comps if c.name == "org.example.pomidaq")
    assert pom.version == "0.4.5" and pom.purl == "pkg:generic/org.example.pomidaq@0.4.5"
    assert pom.licenses == ["LGPL-3.0+"] and pom.origin == "open-source"
    assert any(f.endswith("org.example.pomidaq.metainfo.xml") for f in pom.files)
    cli = next(c for c in comps if c.name == "org.freedesktop.appstream.cli")
    assert cli.version is None and cli.supplier == "Matthias Klumpp" and cli.type == "application"
    soft = next(c for c in comps if c.name == "org.gnome.Software.desktop")
    assert soft.evidence[0].method == "manifest:appdata-legacy"
    assert not any(c.name == "org.mozilla.firefox" and c.evidence[0].method.startswith("manifest:") for c in comps)


def test_ostree_deployment_one_component_per_origin(tmp_path: Path):
    img = tmp_path / "ostree.tar"
    _tar(img, {f"/ostree/deploy/fedora/deploy/{CHECKSUM}.0.origin": OSTREE_ORIGIN})
    c = next(c for c in scan(img, tmp_path / "w", isolate=False).components
             if c.name == "fedora/stable/x86_64/silverblue")
    assert c.version is None and c.type == "operating-system" and c.purl == \
        "pkg:generic/fedora%2Fstable%2Fx86_64%2Fsilverblue"
    assert c.properties["firmbom:ostree_checksum"] == CHECKSUM and c.properties["firmbom:ostree_serial"] == "0"
    assert c.properties["firmbom:ostree_remote"] == "fedora"
    assert any(f.endswith(f"{CHECKSUM}.0.origin") for f in c.files)


def test_malformed_inputs_yield_nothing(tmp_path: Path):
    img = tmp_path / "bad.tar"
    _tar(img, {
        "/usr/share/metainfo/empty.metainfo.xml": b"",
        "/usr/share/metainfo/truncated.metainfo.xml": CLI_METAINFO[:300],
        "/usr/share/metainfo/garbage.metainfo.xml": bytes(range(256)) * 8,
        "/usr/share/metainfo/utf16.metainfo.xml": POMIDAQ.decode().encode("utf-16"),
        "/usr/share/metainfo/bomb.metainfo.xml": b'<?xml version="1.0"?><!DOCTYPE component [<!ENTITY a "x">]>'
                                                 b'<component><id>org.bomb</id></component>',
        "/usr/share/metainfo/huge.metainfo.xml": (b'<component type="desktop-application"><id>org.huge</id>'
                                                  b'<releases><release version="' + b"9" * 200_000 +
                                                  b'" date="2024-01-01"/></releases></component>'),
        "/var/lib/flatpak/app/org.bad/x86_64/stable/active/metadata": b"",
        "/var/lib/flatpak/app/org.junk/x86_64/stable/active/metadata": bytes(range(256)) * 4,
        "/ostree/deploy/fedora/deploy/" + CHECKSUM + ".1.origin": b"[origin]\nrefspec=\x00\xff\n",
        "/ostree/deploy/fedora/deploy/short.0.origin": OSTREE_ORIGIN,
    })
    comps = scan(img, tmp_path / "w", isolate=False).components
    names = {c.name for c in comps}
    assert not names & {"empty", "truncated", "garbage", "utf16", "org.bomb", "org.bad", "org.junk",
                        "org.freedesktop.appstream.cli", "org.example.pomidaq"}
    assert "fedora/stable/x86_64/silverblue" not in names  # the short checksum name is not an origin file
    huge = [c for c in comps if c.name == "org.huge"]
    assert all(c.version is None for c in huge)  # an oversized version string is not a version
