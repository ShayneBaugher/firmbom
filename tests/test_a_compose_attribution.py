"""Which project owns a file (corpus A): Alpine's musl-utils programs are musl's, not glibc's; libfts is musl-fts;
jq states its release beside its usage text; a third-party nginx module is its own component; glibc's and gcc's
C runtime objects join those projects; programs of a multi-binary package (procps free, Linux-PAM faillock,
debianutils run-parts) join their project. The images are invented and built at run time."""

from __future__ import annotations

from test_a_compose_support import GLIBC_LOADER, MUSL_LOADER, by_name, elf, owner_of, scan_image

_MUSL = elf(b"musl libc (x86_64)\nVersion %s\nDynamic Program Loader\nUsage: %s [options] [--] pathname\0"
            b"\0" * 64 + b"1.2.5\0")


def test_musl_programs_are_not_glibc(tmp_path):
    comps = scan_image(tmp_path, {
        MUSL_LOADER: _MUSL,
        "/usr/bin/getconf": elf(b"Usage: %s [-v specification] variable_name [pathname]\0", interp=MUSL_LOADER),
        "/usr/bin/getent": elf(b"Usage: %s [-s config] database [key ...]\0", interp=MUSL_LOADER),
        "/usr/bin/iconv": elf(b"iconv: cannot convert\0", interp=MUSL_LOADER),
        "/usr/lib/libfts.so.0.0.0": elf(b"fts_open\0fts_read\0"),
    })
    assert not by_name(comps, "glibc"), [(c.name, sorted(c.files)) for c in comps]
    for prog in ("getconf", "getent", "iconv"):
        assert [c.name for c in owner_of(comps, f"/usr/bin/{prog}")] == ["musl"]
    assert [c.name for c in owner_of(comps, "/usr/lib/libfts.so.0.0.0")] == ["musl-fts"]


def test_glibc_programs_stay_glibc(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/lib64/libc.so.6": elf(b"GNU C Library (GNU libc) stable release version 2.39.\0"),
        "/usr/bin/getconf": elf(b"Usage: getconf [-v SPEC] VAR\0", interp=GLIBC_LOADER),
        "/usr/bin/getent": elf(b"Usage: getent [OPTION...] database [key ...]\0", interp=GLIBC_LOADER),
    })
    assert [c.name for c in owner_of(comps, "/usr/bin/getconf")] == ["glibc"]


def test_jq_release_beside_its_usage_text(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/bin/jq": elf(b"0.6931471805599453094172321214581765680755\0" + b"\1" * 600 +
                           b"\0or see the jq manpage, or online docs  at https://jqlang.github.io/jq\n\0\0"
                           b"1.7.1\0jq - commandline JSON processor [version %s]\n\nUsage:\t%s [options] <jq filter>\0"
                           + b"\1" * 600 + b"\0jq-%s\n\0build-configuration\0"
                           + b"\1" * 600 + b"\x002.302585092994045684017991454684364207601\0"),
        "/usr/lib/libjq.so.1.0.4": elf(b"jq: error: %s\0"),
    })
    jq = by_name(comps, "jq")
    assert [c.version for c in jq] == ["1.7.1"], [(c.version, sorted(c.files)) for c in comps]
    assert any(f.endswith("libjq.so.1.0.4") for f in jq[0].files)


def test_third_party_nginx_module_is_its_own_component(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/sbin/nginx": elf(b"nginx/1.22.1\0"),
        "/usr/lib/nginx/modules/ngx_http_echo_module.so": elf(b"echo_sleep\0echo_location_async\0"),
        "/usr/lib/nginx/modules/ngx_stream_module.so": elf(b"stream\0"),
    })
    assert [c.name for c in owner_of(comps, "ngx_http_echo_module.so")] == ["nginx-mod-http-echo"]
    assert [(c.name, c.version) for c in owner_of(comps, "ngx_stream_module.so")] == [("nginx", "1.22.1")]


def test_c_runtime_objects_join_glibc_and_gcc(tmp_path):
    comps = scan_image(tmp_path, {
        "/usr/lib64/libc.so.6": elf(b"GNU C Library (GNU libc) stable release version 2.39.\0"),
        "/usr/lib64/libgcc_s.so.1": elf(b"GCC: (GNU) 14.2.1 20240912 (Red Hat 14.2.1-3)\0"),
        "/usr/lib64/crt1.o": elf(b"__libc_start_main\0", rel=True),
        "/usr/lib64/Scrt1.o": elf(b"__libc_start_main\0", rel=True),
        "/usr/lib64/crti.o": elf(b"_init\0", rel=True),
        "/usr/lib64/crtn.o": elf(b"_fini\0", rel=True),
        "/usr/lib/gcc/x86_64-redhat-linux/14/crtbegin.o": elf(b"__TMC_END__\0", rel=True),
        "/usr/lib/gcc/x86_64-redhat-linux/14/crtend.o": elf(b"__FRAME_END__\0", rel=True),
    })
    for f in ("crt1.o", "Scrt1.o", "crti.o", "crtn.o"):
        assert [c.name for c in owner_of(comps, f"/usr/lib64/{f}")] == ["glibc"], f
    for f in ("crtbegin.o", "crtend.o"):
        assert [c.name for c in owner_of(comps, f"/14/{f}")] == ["gcc"], f


def test_multi_binary_packages_keep_their_programs(tmp_path):
    procps = b"procps-ng 4.0.4\0"
    comps = scan_image(tmp_path, {
        "/usr/bin/pgrep": elf(procps),
        "/usr/bin/pmap": elf(procps),
        "/usr/bin/free": elf(b"Usage:\n %s [options]\0"),
        "/usr/bin/pidwait": elf(b"pidwait\0"),
        "/usr/lib/x86_64-linux-gnu/libpam.so.0.85.1": elf(b"Linux-PAM 1.5.2\0"),
        "/usr/sbin/unix_chkpwd": elf(b"unix_chkpwd\0"),
        "/usr/sbin/faillock": elf(b"faillock\0"),
        "/usr/bin/ischroot": elf(b"Debian ischroot, version 5.5Copyright (C) 2011 Aurelien Jarno\0"),
        "/usr/bin/run-parts": elf(b"Usage: run-parts [OPTION]... DIRECTORY\0"),
        "/usr/bin/tempfile": elf(b"tempfile 5.5\0"),
    })
    for f in ("free", "pidwait"):
        assert [(c.name, c.version) for c in owner_of(comps, f"/usr/bin/{f}")] == [("procps-ng", "4.0.4")], f
    assert [c.name for c in owner_of(comps, "/usr/sbin/faillock")] == ["linux-pam"]
    for f in ("ischroot", "run-parts", "tempfile"):
        assert [(c.name, c.version) for c in owner_of(comps, f"/usr/bin/{f}")] == [("debianutils", "5.5")], f
