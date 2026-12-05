"""Reachability signals: reading what an image starts, and what the signals say (never a verdict)."""

from firmbom.analyze.detectors.services import inetd_entries, inittab_programs, root_services, script_daemons
from firmbom.applic import signals
from firmbom.applic.model import Facts
from firmbom.vulns.match import Finding

PROCD = '''#!/bin/sh /etc/rc.common
START=50
USE_PROCD=1
PROG=/usr/sbin/acmed
start_service() {
	procd_open_instance
	procd_set_param command "$PROG" -f -p 8080
	procd_close_instance
}
'''
SYSV = '''#!/bin/sh
DAEMON=/usr/sbin/acme-logd
case "$1" in
  start) start-stop-daemon --start --quiet --exec /usr/bin/acme-helper -- -d ;;
  stop) $DAEMON --stop; /bin/rm -f /var/run/x ;;
esac
'''


def test_init_script_daemons():
    assert script_daemons(PROCD) == ["/usr/sbin/acmed"]
    # the started program, then the conventional DAEMON= variable; /bin/rm is a tool the script uses, not a daemon
    assert script_daemons(SYSV) == ["/usr/bin/acme-helper", "/usr/sbin/acme-logd"]
    assert script_daemons("#!/bin/sh\necho hello\n") == []


def test_inetd_and_inittab():
    conf = "# comment\nftp stream tcp nowait root /usr/sbin/acme-ftpd acme-ftpd -l\n2323 stream tcp6 nowait root /bin/acme-telnetd x\nbad line\n"
    assert inetd_entries(conf) == [("ftp", "tcp", "/usr/sbin/acme-ftpd"), ("2323", "tcp", "/bin/acme-telnetd")]
    tab = "::sysinit:/etc/init.d/rcS S boot\n::askconsole:/usr/libexec/login.sh\nttyS0::respawn:-/sbin/acme-getty -L ttyS0\nid:3:initdefault:\n1:2345:respawn:/sbin/agetty 38400 tty1\n"
    assert inittab_programs(tab) == ["/etc/init.d/rcS", "/sbin/acme-getty", "/sbin/agetty"]


class _Node:
    def __init__(self, path):
        self.path, self.kind = "img/root" + path, "file"


class _Root:
    """The little of FsRoot the detector uses."""

    def __init__(self, files: dict[str, str], dirs: dict[str, list[str]]):
        self.files, self.dirs = files, dirs

    def listdir(self, path):
        return self.dirs.get(path, [])

    def text(self, path, limit=None):
        return self.files.get(path)

    def get(self, path, follow=True):
        return _Node(path) if path in self.files else None


def _image():
    files = {"/etc/init.d/acmed": PROCD, "/etc/init.d/logd": SYSV, "/etc/init.d/README": "not a script",
             "/usr/sbin/acmed": "", "/usr/sbin/acme-logd": "", "/usr/bin/acme-helper": "", "/usr/sbin/acme-sshd": "",
             "/usr/sbin/acme-ftpd": "", "/usr/bin/acme-idle": "",
             "/lib/systemd/system/acme-ssh.service": "[Service]\nExecStart=-/usr/sbin/acme-sshd -D\n",
             "/lib/systemd/system/acme-ssh.socket": "[Socket]\nListenStream=0.0.0.0:22\nListenDatagram=5353\n"
                                                    "Service=acme-ssh.service\n",
             "/lib/systemd/system/acme-idle.service": "[Service]\nExecStart=/usr/bin/acme-idle\n",
             "/etc/inetd.conf": "ftp stream tcp nowait root /usr/sbin/acme-ftpd acme-ftpd\n"}
    dirs = {"/etc/init.d": ["README", "acmed", "logd"], "/etc/rc.d": ["S50acmed", "K50acmed", "K90logd"],
            "/lib/systemd/system": ["acme-idle.service", "acme-ssh.service", "acme-ssh.socket", "sockets.target.wants"],
            "/lib/systemd/system/sockets.target.wants": ["acme-ssh.socket"]}
    return _Root(files, dirs)


def test_services_of_a_filesystem():
    by = {s["name"]: s for s in root_services(_image())}
    assert by["acmed"] == {"name": "acmed", "kind": "procd", "unit": "/etc/init.d/acmed", "enabled": True,
                          "files": ["img/root/usr/sbin/acmed"], "listen": [], "options": []}
    assert by["logd"]["options"] == ["--exec", "--quiet", "--start", "--stop"]  # long options the script mentions
    assert by["logd"]["enabled"] is False and by["logd"]["kind"] == "sysv"  # a kill link only
    assert by["logd"]["files"] == ["img/root/usr/bin/acme-helper", "img/root/usr/sbin/acme-logd"]
    assert by["acme-ssh"]["enabled"] is True and by["acme-ssh"]["listen"] == ["tcp/22", "udp/5353"]  # socket-activated
    assert by["acme-idle"]["enabled"] is False
    assert by["acme-ftpd"]["kind"] == "inetd" and by["acme-ftpd"]["listen"] == ["tcp/ftp"]
    # no start links at all: whether a script runs is not known
    r = _image()
    del r.dirs["/etc/rc.d"]
    assert {s["name"]: s["enabled"] for s in root_services(r)}["acmed"] is None


def _finding(ref, steps=()):
    f = Finding("CVE-2099-0001", ref, ref, "1.0", "nvd")
    f.affects = [ref]
    f.applicability = list(steps)
    return f


def test_signals():
    facts = Facts()
    facts.services = root_services(_image())
    facts.component_files = {"acmed": ["img/root/usr/sbin/acmed"], "logd": ["img/root/usr/sbin/acme-logd"],
                             "ssh": ["img/root/usr/sbin/acme-sshd"], "libacme": ["img/root/usr/lib/libacme.so"],
                             "libdeep": ["img/root/usr/lib/libdeep.so"], "tool": ["img/root/usr/bin/acme-tool"],
                             "libtool": ["img/root/usr/lib/libtool.so"]}
    facts.dependencies = {"acmed": ["libacme"], "libacme": ["libdeep"], "tool": ["libtool", "libacme"], "ssh": []}
    hint = {"layer": "built", "check": "kernel-exports", "result": "unknown", "detail": "probably not built",
            "evidence": [["hint", "kernel-option-off"]]}
    fs = {r: _finding(r) for r in facts.component_files}
    fs["kernel"] = _finding("kernel", [hint])
    fs["nothing"] = _finding("nothing")
    n = signals.attach(list(fs.values()), facts)
    assert fs["acmed"].signals == {"service": "acmed", "starts_at_boot": True, "linked_by": 0}
    assert fs["logd"].signals == {"service": "logd", "starts_at_boot": False}  # present, not enabled
    assert fs["ssh"].signals == {"service": "acme-ssh", "starts_at_boot": True, "listens": ["tcp/22", "udp/5353"],
                                 "linked_by": 0}
    assert fs["libacme"].signals == {"used_by_boot_service": True, "linked_by": 2}
    assert fs["libdeep"].signals == {"used_by_boot_service": True, "linked_by": 1}  # through libacme
    assert fs["libtool"].signals == {"linked_by": 1}  # only a tool nothing starts uses it
    assert fs["tool"].signals == {"linked_by": 0}
    assert fs["kernel"].signals == {"probably_not_built": True}
    assert fs["nothing"].signals is None and n == 8
    assert all(f.analysis is None for f in fs.values())  # signals never decide
    assert "signals" not in fs["nothing"].to_dict() and fs["ssh"].to_dict()["signals"]["listens"] == ["tcp/22", "udp/5353"]
    # no service facts: no service signals, and not "does not start at boot"
    bare = Facts()
    bare.component_files = facts.component_files
    f = _finding("acmed")
    signals.attach([f], bare)
    assert f.signals is None
