"""Corpus A: a version the package's own binaries state counts as right (scorers.A.binary_stated)."""

import io
import tarfile

from bench.scorers import A


def _tar(path, files):
    with tarfile.open(path, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name.lstrip("/"))
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))


def test_a_version_the_packages_binary_writes_counts(tmp_path):
    img = tmp_path / "rootfs-nodb.tar"
    _tar(img, {"/usr/sbin/sshd": b"\x7fELF\0OpenSSH_10.0p2\0", "/usr/bin/run-parts": b"\x7fELF\0run-parts 5.23.10\0"})
    text = A.BinaryText(img)
    ssh = {"name": "openssh-server", "source": "openssh", "upstream": "10.0_p1"}
    assert A.binary_stated(ssh, "10.0p2", ["/usr/sbin/sshd"], text)
    # not written in the package's files
    assert not A.binary_stated(ssh, "10.0p3", ["/usr/sbin/sshd"], text)
    # another release line is never accepted, even when written
    assert not A.binary_stated({"name": "x", "source": "x", "upstream": "9.9_p1"}, "10.0p2", ["/usr/sbin/sshd"], text)
    # a whole token only: "5.23.1" is not "5.23.10"
    du = {"name": "debianutils", "source": "debianutils", "upstream": "5.23.2"}
    assert not A.binary_stated(du, "5.23.1", ["/usr/bin/run-parts"], text)
    assert A.binary_stated(du, "5.23.10", ["/usr/bin/run-parts"], text)


def test_classify_marks_a_binary_stated_version_ok(tmp_path):
    img = tmp_path / "rootfs-nodb.tar"
    _tar(img, {"/usr/sbin/sshd": b"\x7fELF\0OpenSSH_10.0p2\0"})
    pkg = {"name": "openssh-server", "source": "openssh", "upstream": "10.0_p1"}
    comps = {"c1": {"name": "openssh", "version": "10.0p2", "purl": None, "licenses": []}}
    owner = {"/usr/sbin/sshd": "c1"}
    cls, comp = A.classify_firmbom(pkg, ["/usr/sbin/sshd"], comps, owner, A.BinaryText(img))
    assert cls == "ok" and comp["binary_stated"]
    cls, _ = A.classify_firmbom(pkg, ["/usr/sbin/sshd"], comps, owner)
    assert cls == "wrong_version"


def test_another_file_of_the_reporting_component_may_state_it(tmp_path):
    img = tmp_path / "rootfs-nodb.tar"
    _tar(img, {"/usr/sbin/sshd": b"\x7fELF\0OpenSSH_10.0p2\0", "/usr/lib/ssh/sftp-server": b"\x7fELF\0sftp\0"})
    pkg = {"name": "openssh-sftp-server", "source": "openssh", "upstream": "10.0_p1"}
    comps = {"c1": {"name": "openssh", "version": "10.0p2", "purl": None, "licenses": []}}
    owner = {"/usr/sbin/sshd": "c1", "/usr/lib/ssh/sftp-server": "c1"}
    text = A.BinaryText(img)
    assert A.classify_firmbom(pkg, ["/usr/lib/ssh/sftp-server"], comps, owner, text)[0] == "wrong_version"
    owned = {"c1": ["/usr/sbin/sshd", "/usr/lib/ssh/sftp-server"]}
    assert A.classify_firmbom(pkg, ["/usr/lib/ssh/sftp-server"], comps, owner, text, owned)[0] == "ok"
