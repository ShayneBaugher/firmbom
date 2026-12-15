"""Python packages installed without metadata (bytecode-only site-packages, as on Zyxel NAS326)."""

from __future__ import annotations

import marshal

from firmbom.analyze.detectors.bare_python import module_release

from test_a_compose_support import by_name, scan_image

SP = "/usr/lib/python2.7/site-packages"


def _py2_pyc(*consts: str, names: tuple[str, ...] = ("__version__",)) -> bytes:
    """A Python 2.7 .pyc: header, then a code object whose names and string constants are marshal 's'/'t' items."""
    body = b"c" + bytes(16) + b"s\x00\x00\x00\x00"
    body += b"(" + len(consts).to_bytes(4, "little") + b"".join(
        b"s" + len(c).to_bytes(4, "little") + c.encode() for c in consts)
    body += b"(" + len(names).to_bytes(4, "little") + b"".join(
        b"t" + len(n).to_bytes(4, "little") + n.encode() for n in names)
    return b"\x03\xf3\r\n" + bytes(4) + body


def _py3_pyc(source: str) -> bytes:
    return b"\x55\x0d\r\n" + bytes(12) + marshal.dumps(compile(source, "<m>", "exec"))


def test_release_from_python2_and_python3_bytecode_and_source():
    assert module_release(_py2_pyc("3.2.4", "CherryPy is a pythonic web framework"), False) == "3.2.4"
    assert module_release(_py3_pyc("__version__ = '2.4.3'\nbuild = 0x020403\n"), False) == "2.4.3"
    assert module_release(b"__author__ = 'x'\n__version__ = \"0.9.2\"\n", True) == "0.9.2"
    # an address among the constants is not a release (CherryPy's "127.0.0.1", ipaddr's "0.0.0.0")
    assert module_release(_py2_pyc("3.2.4", "127.0.0.1"), False) == "3.2.4"
    assert module_release(_py2_pyc("2.1.11", "0.0.0.0"), False) == "2.1.11"
    # a version-like constant without a __version__ name, or two candidate releases: no release
    assert module_release(_py2_pyc("1.0", names=("VERSION",)), False) is None
    assert module_release(_py2_pyc("1.0", "2.0"), False) is None


def test_known_and_versioned_packages_without_metadata(tmp_path):
    comps = scan_image(tmp_path, {
        f"{SP}/cherrypy/__init__.pyc": _py2_pyc("3.2.4"),
        f"{SP}/cherrypy/lib/static.pyc": _py2_pyc("static", names=("serve_file",)),
        f"{SP}/six.pyc": _py2_pyc("1.9.0"),
        f"{SP}/nose/__init__.pyc": _py2_pyc("nose", names=("main",)),  # known import name, no release
        f"{SP}/acme_widget/__init__.pyc": _py2_pyc("1.4.2"),  # unknown, but states its release
    })
    assert [(c.version, c.bom_ref.startswith("pkg:pypi/")) for c in by_name(comps, "CherryPy")] == [("3.2.4", True)]
    cp = by_name(comps, "CherryPy")[0]
    assert any(f.endswith("cherrypy/lib/static.pyc") for f in cp.files)
    assert [c.version for c in by_name(comps, "six")] == ["1.9.0"]
    assert [c.version for c in by_name(comps, "nose")] == [None]
    assert [c.version for c in by_name(comps, "acme_widget")] == ["1.4.2"]


def test_vendor_code_c_bindings_and_described_packages_are_not_reported(tmp_path):
    comps = scan_image(tmp_path, {
        f"{SP}/fallocate/__init__.pyc": _py2_pyc("fallocate", names=("fallocate",)),  # the vendor's own, no release
        f"{SP}/tdb.so": b"\x7fELF" + bytes(200),  # Samba's binding: tdb is the C library's name too
        f"{SP}/tests/__init__.pyc": _py2_pyc("1.0"),  # generic directory name
        f"{SP}/requests/__init__.pyc": _py2_pyc("2.4.3"),
        f"{SP}/requests-2.4.3.egg-info/PKG-INFO": b"Metadata-Version: 1.1\nName: requests\nVersion: 2.4.3\n",
        f"{SP}/requests-2.4.3.egg-info/top_level.txt": b"requests\n",
    })
    assert not {c.name for c in comps} & {"fallocate", "tests"}
    assert not [c for c in comps if c.bom_ref.startswith("pkg:pypi/") and c.name == "tdb"]
    # requests is described by its egg-info: one component, from the metadata
    assert len(by_name(comps, "requests")) == 1


def test_one_project_per_site_packages_and_helper_modules(tmp_path):
    comps = scan_image(tmp_path, {
        f"{SP}/googleapiclient/__init__.pyc": _py2_pyc("1.5.3"),
        f"{SP}/apiclient/__init__.pyc": _py2_pyc("apiclient", names=("build",)),
        f"{SP}/configobj.pyc": _py2_pyc("ConfigObj", names=("__version__",)),
        f"{SP}/validate.pyc": _py2_pyc("1.0.1"),  # configobj's helper module, with a release of its own
        f"{SP}/drv_libxml2.pyc": _py2_pyc("0.3"),  # libxml2 bindings' helper: no project of its own
    })
    assert [c.version for c in by_name(comps, "google-api-python-client")] == ["1.5.3"]
    assert [c.version for c in by_name(comps, "configobj")] == [None]
    assert not by_name(comps, "drv_libxml2")
