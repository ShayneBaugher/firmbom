"""Corpus A scorer: version spellings that denote the same release, name aliases, and truth forms."""

from bench.scorers.A import (TRUTH_FORMS, classify_baseline, classify_firmbom, prepare_truth, same_version,
                             version_key)


def _pkg(name="x", source=None, upstream="1.0", **kw):
    return dict({"name": name, "source": source or name, "upstream": upstream}, **kw)


# ---- issue 1: version forms -------------------------------------------------------------------------------

def test_debian_really_is_the_shipped_version():
    assert version_key("2.12.7+dfsg+really2.9.14") == "2.9.14"
    assert version_key("2.12.7+dfsg+really2.9.14-2.1+deb13u3") == "2.9.14"
    assert version_key("5.6.1+really5.4.5") == version_key("5.4.5")
    assert version_key("1:4.16.0-2+really2.41.5-0+deb13u1") == version_key("2.41.5-0+deb13u1") == "2.41.5"
    assert version_key("4.16.0-2+really2.41.5") == "2.41.5"
    # the number before +really is not the shipped release
    assert version_key("5.6.1+really5.4.5") != version_key("5.6.1")


def test_debian_repack_suffixes():
    assert version_key("1:1.2.13.dfsg-1") == version_key("1.2.13") == "1.2.13"
    assert version_key("1:1.2.11.dfsg-2ubuntu9.2") == "1.2.11"
    assert version_key("1:1.3.dfsg+really1.3.1-1+deb13u1") == "1.3.1"
    assert version_key("5.3.28+dfsg2-1") == "5.3.28"
    assert version_key("1.0~ds1-2") == "1.0"
    assert version_key("2.3+ds") == "2.3"
    # "dfsg" inside a name-like version is left alone
    assert version_key("1.2.13dfsgx") == "1.2.13dfsgx"


def test_alpine_p_and_git_suffixes():
    assert version_key("9.7_p1-r6") == version_key("9.7p1") == "9.7p1"
    assert version_key("10.0_p1-r11") != version_key("10.0p2")
    assert version_key("13.2.1_git20240309-r1") == version_key("13.2.1")
    # other Alpine suffixes are pre-releases and stay significant
    assert version_key("1.0_rc1-r0") != version_key("1.0")


def test_ubuntu_native_versions():
    assert version_key("2.4.15ubuntu0.1") == version_key("2.4.15")
    assert version_key("3.23ubuntu2") == version_key("3.23")
    assert version_key("5.17build1") == version_key("5.17")
    assert version_key("1.21.1ubuntu2.6") == version_key("1.21.1")
    assert version_key("2.4.15ubuntu0.1") != version_key("2.4.14")


def test_ncurses_dated_patch_levels():
    nc = _pkg("libncursesw6", "ncurses", "6.4")
    # one dated patch level in three spellings
    assert version_key("6.4_p20240420-r2") == version_key("6.4.20240420") == "6.4.20240420"
    assert version_key("6.4+20240113") == version_key("6.4.20240113")
    assert version_key("6.5+20250216-2") == "6.5.20250216"
    # the date is a real sub-release: different patch levels differ, and a patch level is not the bare release
    assert version_key("6.4_p20240420") != version_key("6.4.20240113")
    assert not same_version(nc, "6.4.20240420", "6.4")
    # ... except the patch level the release itself carries (6.4 = 6.4.20221231, 6.3 = 6.3.20211021)
    assert same_version(nc, "6.4.20221231", "6.4")
    assert same_version(_pkg("libncurses6", "ncurses", "6.3"), "6.3.20211021", "6.3")
    # that equivalence is ncurses's numbering, not a general rule
    assert not same_version(_pkg("other"), "6.4.20221231", "6.4")


def test_tcp_wrappers_truth_form():
    assert TRUTH_FORMS[("tcp-wrappers", "7.6.q")] == "7.6"
    truth = {"packages": [_pkg("libwrap0", "tcp-wrappers", "7.6.q", version="7.6.q-36")]}
    fixed, changes = prepare_truth(truth)
    assert fixed["packages"][0]["upstream"] == "7.6" and changes[0]["rule"] == "truth_form"
    assert truth["packages"][0]["upstream"] == "7.6.q"  # input untouched
    comps = {"w": {"name": "libwrap", "version": "7.6", "licenses": []}}
    assert classify_firmbom(fixed["packages"][0], ["/usr/lib/libwrap.so.0"], comps,
                            {"/usr/lib/libwrap.so.0": "w"})[0] == "ok"


def test_version_forms_reach_the_classifiers():
    pkg = _pkg("openssh-server", "openssh", "9.7_p1")
    comps = {"o": {"name": "openssh", "version": "9.7p1", "licenses": []}}
    assert classify_firmbom(pkg, ["/usr/sbin/sshd"], comps, {"/usr/sbin/sshd": "o"})[0] == "ok"
    assert classify_baseline(_pkg("zlib1g", "zlib", "1.2.13.dfsg"), [("zlib", "1.2.13")]) == "ok"


# ---- issue 2: names -----------------------------------------------------------------------------------------

def test_source_package_name_is_matched_without_alias():
    from bench.scorers.A import name_match
    assert name_match(_pkg("libssl3", "openssl"), "openssl") == (True, True)
    assert name_match(_pkg("libssl3", "openssl"), "libssl3") == (True, False)
    assert name_match(_pkg("login", "util-linux"), "util-linux") == (True, True)


def test_name_aliases_upstream_and_distribution_names():
    from bench.scorers.A import NAME_ALIASES, name_matches
    assert name_matches(_pkg("xz-utils", "xz-utils"), "xz")
    assert name_matches(_pkg("liblzma5", "xz-utils"), "xz")
    assert name_matches(_pkg("procps", "procps"), "procps-ng")
    assert name_matches(_pkg("libproc2-0", "procps"), "procps-ng")
    assert name_matches(_pkg("libdb5.3", "db5.3"), "berkeley-db")
    assert name_matches(_pkg("libdb", "libdb"), "berkeley-db")
    assert name_matches(_pkg("libpam0g", "pam"), "linux-pam")
    assert name_matches(_pkg("libonig5", "libonig"), "oniguruma")
    assert name_matches(_pkg("shadow-utils", "shadow-utils"), "shadow")
    assert name_matches(_pkg("passwd", "shadow"), "shadow")
    # an alias names one project, not a family
    assert not name_matches(_pkg("xz-utils", "xz-utils"), "zstd")
    assert not name_matches(_pkg("libpam0g", "pam"), "faillock")
    assert len(NAME_ALIASES) <= 8


def test_perl_module_packages_match_the_module_name():
    from bench.scorers.A import name_matches, perl_dist_key
    assert perl_dist_key("perl-Compress-Raw-Bzip2") == perl_dist_key("libcompress-raw-bzip2-perl")
    assert name_matches(_pkg("perl-Compress-Raw-Bzip2", "perl-Compress-Raw-Bzip2"), "Compress::Raw::Bzip2")
    assert name_matches(_pkg("libtext-charwidth-perl", "libtext-charwidth-perl"), "Text::CharWidth")
    assert name_matches(_pkg("perl-Socket", "perl-Socket"), "Socket")
    assert name_matches(_pkg("perl-DB_File", "perl-DB_File"), "DB_File")
    # a module of another distribution does not match
    assert not name_matches(_pkg("perl-Encode", "perl-Encode"), "Encode::Byte")
    assert not name_matches(_pkg("perl-PathTools", "perl-PathTools"), "Cwd")
    assert perl_dist_key("perlx") is None and perl_dist_key("libperl5.36") is None


def test_perl_decimal_and_dotted_versions():
    fc = _pkg("perl-Math-BigInt-FastCalc", upstream="0.501.800")
    assert same_version(fc, "0.5018", "0.501.800")
    assert same_version(fc, "1.63", "1.630")
    assert not same_version(fc, "0.5018", "0.501.8")
    assert not same_version(fc, "0.5018", "0.5019")
    # only for Perl module packages
    assert not same_version(_pkg("curl"), "0.5018", "0.501.800")


# ---- issue 3: truth repair for every package ------------------------------------------------------------------

def _tar(path, members):
    import io
    import tarfile
    with tarfile.open(path, "w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def test_repair_completes_partly_counted_packages(tmp_path):
    from bench.scorers import _measure as ms
    elf = b"\x7fELF" + b"\x00" * 60
    src = tmp_path / "rootfs-nodb.tar"
    _tar(src, [("usr/bin/mount", elf), ("usr/bin/more", elf), ("usr/lib/libmount.so.1", elf),
               ("usr/bin/bash", elf), ("usr/share/doc/x", b"text")])
    truth = {"packages": [
        # counted already through its /usr file; /bin/mount and /bin/more were missed on the merged image
        {"name": "util-linux", "source": "util-linux", "files": ["/bin/mount", "/bin/more", "/usr/lib/libmount.so.1"],
         "elf_files": ["/usr/lib/libmount.so.1"]},
        {"name": "bash", "source": "bash", "files": ["/bin/bash"], "elf_files": []},
        {"name": "doc", "source": "doc", "files": ["/usr/share/doc/x"], "elf_files": []},
    ]}
    repaired, changed = ms.repair_truth(truth, src)
    by = {p["name"]: p for p in repaired["packages"]}
    assert by["util-linux"]["elf_files"] == ["/usr/bin/more", "/usr/bin/mount", "/usr/lib/libmount.so.1"]
    assert by["bash"]["elf_files"] == ["/usr/bin/bash"] and by["doc"]["elf_files"] == []
    ch = {c["name"]: c for c in changed}
    assert set(ch) == {"util-linux", "bash"}
    assert ch["util-linux"]["added"] == 2 and not ch["util-linux"]["newly_counted"]
    assert ch["bash"]["newly_counted"]
    assert truth["packages"][0]["elf_files"] == ["/usr/lib/libmount.so.1"]  # input untouched


# ---- issue 4: truth forms ---------------------------------------------------------------------------------------

def test_rpm_release_patch_level():
    from bench.scorers.A import rpm_upstream
    assert rpm_upstream("1.9.15-2.p5.fc40", "1.9.15") == "1.9.15p5"
    assert rpm_upstream("9.6p1-1.fc40", "9.6p1") == "9.6p1"
    assert rpm_upstream("1.2-3.fc40", "1.2") == "1.2"
    assert rpm_upstream("1.2-0.1.pre1.fc40", "1.2") == "1.2"
    truth = {"install": "dnf", "packages": [_pkg("sudo", upstream="1.9.15", version="1.9.15-2.p5.fc40")]}
    fixed, changes = prepare_truth(truth)
    assert fixed["packages"][0]["upstream"] == "1.9.15p5" and changes[0]["rule"] == "rpm_release_patch"
    # Debian truth is not read as rpm
    deb = {"install": "apt", "packages": [_pkg("x", upstream="1.0", version="1.0-2.p5")]}
    assert prepare_truth(deb)[0]["packages"][0]["upstream"] == "1.0"


def test_source_version_counts_only_for_a_component_named_after_the_source():
    truth = {"install": "dnf", "packages": [
        _pkg("perl-B", "perl", "1.88", version="1.88-508.fc40"),
        _pkg("perl", "perl", "5.38.4", version="4:5.38.4-508.fc40"),
    ]}
    fixed, _ = prepare_truth(truth)
    b = fixed["packages"][0]
    assert b["source_upstream"] == "5.38.4"
    comps = {"p": {"name": "perl", "version": "5.38.4", "licenses": []},
             "b": {"name": "B", "version": "5.38.4", "licenses": []}}
    assert classify_firmbom(b, ["/usr/lib64/perl5/auto/B/B.so"], comps,
                            {"/usr/lib64/perl5/auto/B/B.so": "p"})[0] == "ok"
    # the module's own name with the interpreter's version is wrong
    assert classify_firmbom(b, ["/usr/lib64/perl5/auto/B/B.so"], comps,
                            {"/usr/lib64/perl5/auto/B/B.so": "b"})[0] == "wrong_version"
    # Debian: the recorded source version
    deb = {"install": "apt", "packages": [_pkg("login", "util-linux", "4.16.0-2+really2.41.5",
                                               source_version="2.41.5-0+deb13u1")]}
    assert prepare_truth(deb)[0]["packages"][0]["source_upstream"] == "2.41.5-0+deb13u1"


def test_truth_form_cases_left_as_they_are():
    # the binary's own string disagrees with the package: the package manager is the truth
    assert classify_baseline(_pkg("openssh", upstream="10.0_p1"), [("openssh", "10.0p2")]) == "wrong_version"
    assert classify_baseline(_pkg("debianutils", upstream="5.23.2"), [("debianutils", "5.23.1")]) == "wrong_version"


def test_rpm_source_version_keeps_the_release_patch_level():
    truth = {"install": "dnf", "packages": [_pkg("sudo", upstream="1.9.15p5", version="1.9.15-2.p5.fc40",
                                                 source_version="1.9.15-2.p5.fc40")]}
    p = prepare_truth(truth)[0]["packages"][0]
    assert p["source_upstream"] == "1.9.15p5"
    comps = {"s": {"name": "sudo", "version": "1.9.15", "licenses": []}}
    assert classify_firmbom(p, ["/usr/bin/sudo"], comps, {"/usr/bin/sudo": "s"})[0] == "wrong_version"


# ---- corpus builder (future builds) -----------------------------------------------------------------------------

def test_builder_rpm_record_has_source_version_and_release_patch_level():
    from bench.corpora.A import _pkg as build_pkg
    rec = build_pkg("rpm", ["sudo", "(none)", "1.9.15", "2.p5.fc40", "sudo-1.9.15-2.p5.fc40.src.rpm", "x86_64",
                            "ISC"])
    assert rec["upstream"] == "1.9.15p5" and rec["source"] == "sudo" and rec["source_version"] == "1.9.15-2.p5.fc40"
    rec = build_pkg("rpm", ["perl-B", "0", "1.88", "508.fc40", "perl-5.38.4-508.fc40.src.rpm", "x86_64", "GPL"])
    assert rec["upstream"] == "1.88" and rec["source"] == "perl" and rec["source_version"] == "5.38.4-508.fc40"


def test_builder_strip_tar_reports_stored_legacy_dirs(tmp_path):
    import tarfile
    from bench.corpora.A import strip_tar
    elf = b"\x7fELF" + b"\x00" * 60
    src, out = tmp_path / "full.tar", tmp_path / "out.tar"
    _tar(src, [("usr/bin/bash", elf), ("sbin/apk", elf), ("var/lib/dpkg/status", b"db")])
    stored: set = set()
    got = strip_tar(src, out, {"/usr/bin/bash", "/sbin/apk"}, stored)
    assert got == {"/usr/bin/bash", "/sbin/apk"} and stored == {"/sbin/"}
    with tarfile.open(out) as tf:
        assert "var/lib/dpkg/status" not in tf.getnames()
