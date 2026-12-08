"""Unit tests for corpus E: the rootfs rule, reason classes, silent-incomplete rule and aggregation.

Run from the repository root:  python -m pytest bench/tests/test_e.py
"""

from __future__ import annotations

from bench.scorers import _e_match as M


def test_rootfs_at_tree_root():
    paths = ["etc/passwd", "etc/init.d/rcS", "bin/busybox", "usr/lib/libc.so"]
    assert M.rootfs_root(paths) == ""


def test_rootfs_nested_in_wrapper_directory():
    paths = ["squashfs-root/etc/hosts", "squashfs-root/sbin/init", "squashfs-root/usr/bin/x"]
    assert M.rootfs_root(paths) == "squashfs-root"


def test_rootfs_needs_etc_and_a_bin_dir_directly_under_it():
    # etc alone is not a rootfs
    assert M.rootfs_root(["etc/passwd", "usr/share/doc/readme"]) is None
    # bin only under a deeper path does not count for the etc directory
    assert M.rootfs_root(["etc/passwd", "usr/bin/tool"]) is None
    # lib directly under the same root does
    assert M.rootfs_root(["etc/passwd", "lib/ld.so"]) == ""


def test_rootfs_ignores_dirs_named_etc_that_are_files_only():
    # a path ending in "etc" is a file, not a directory with content
    assert M.rootfs_root(["bin/etc", "lib/x"]) is None


def test_rootfs_accepts_backslash_paths_from_windows_trees():
    assert M.rootfs_root(["wrap\\etc\\hosts", "wrap\\bin\\sh"]) == "wrap"


def test_classify_reason_maps_four_classes_and_nothing_else():
    assert M.classify_reason("encrypted with AES-256") == "encrypted"
    assert M.classify_reason("payload is truncated at offset 0x400") == "truncated"
    assert M.classify_reason("unsupported vendor container (ZyXEL)") == "unsupported vendor container"
    assert M.classify_reason("unknown format") == "unknown format"
    assert M.classify_reason("unextracted") is None
    assert M.classify_reason("") is None


def test_unexplained_bytes_reason_is_its_own_class():
    text = "764044 bytes (45.1%) not explained by any format"
    assert M.classify_reason(text) == "unexplained-bytes"
    assert M.classify_reason("5120 bytes (0.3%) not explained by any format") == "unexplained-bytes"
    # the scan's own summary reason, and an image warning of the same form, both count
    doc = {"info": {"scan_status": "partial", "scan_status_reasons": text}, "images": []}
    assert M.specific_reason(doc) == "unexplained-bytes"
    doc = {"info": {"scan_status": "partial"}, "images": [{"status": "partial", "warnings": [text]}]}
    assert M.specific_reason(doc) == "unexplained-bytes"
    # a complete scan with unexplained bytes is still a silent incomplete, and gets no reason class
    doc = {"info": {"scan_status": "complete"}, "coverage": {"unexplained_bytes": 764044}, "images": []}
    assert M.specific_reason(doc) is None
    row = M.item_row({"id": "a", "vendor": "V", "format": "bin"}, doc, ["x"], 1_000_000)
    assert row["silent_incomplete"] is True and row["reason_or_rootfs"] is False


def test_unexplained_share_uses_larger_of_coverage_and_images():
    doc = {"coverage": {"unexplained_bytes": 10}, "images": [{"unexplained_bytes": 40}, {"status": "complete"}]}
    assert M.unexplained_bytes(doc) == 40
    assert M.unexplained_share(doc, 4000) == 0.01
    assert M.unexplained_share({}, 0) == 0.0


def test_specific_reason_reads_images_and_unextracted_entries():
    doc = {"images": [{"status": "partial", "reason": "encrypted payload"}], "unextracted": []}
    assert M.specific_reason(doc) == "encrypted"
    doc = {"images": [{"status": "complete"}], "unextracted": [{"reason": "truncated gzip"}]}
    assert M.specific_reason(doc) == "truncated"
    # complete images give no reason text
    assert M.reason_texts({"images": [{"status": "complete", "reason": "encrypted"}]}) == []


def test_reached_is_rootfs_or_identified_platform_of_a_complete_scan():
    assert M.reached(["etc/x", "bin/y"], {}) == "linux-rootfs"
    doc = {"info": {"platforms": "ESP32", "scan_status": "complete"}}
    assert M.reached(["firmware.bin"], doc) == "platform"
    # platform but partial scan is not a reached state
    doc = {"info": {"platforms": "ESP32", "scan_status": "partial"}}
    assert M.reached(["firmware.bin"], doc) is None
    # "unknown" is firmbom's word for no identified platform
    assert M.reached(["firmware.bin"], {"info": {"platforms": "unknown", "scan_status": "complete"}}) is None
    assert M.reached(["firmware.bin"], None) is None


def test_item_row_silent_incomplete_needs_complete_and_over_one_percent():
    item = {"id": "a", "vendor": "V", "format": "bin"}
    doc = {"info": {"scan_status": "complete"}, "coverage": {"unexplained_bytes": 200}, "images": []}
    row = M.item_row(item, doc, ["etc/x", "bin/y"], 10000)  # 2 % unexplained, claims complete
    assert row["silent_incomplete"] is True and row["rootfs"] is True
    row = M.item_row(item, doc, ["etc/x", "bin/y"], 100000)  # 0.2 %
    assert row["silent_incomplete"] is False
    doc["info"]["scan_status"] = "partial"
    row = M.item_row(item, doc, ["etc/x", "bin/y"], 10000)  # honest partial: not silent
    assert row["silent_incomplete"] is False


def test_item_row_reason_or_rootfs():
    item = {"id": "a", "vendor": "V", "format": "bin"}
    doc = {"info": {"scan_status": "partial"}, "images": [{"status": "unextracted", "reason": "encrypted"}]}
    assert M.item_row(item, doc, ["x"], 10)["reason_or_rootfs"] is True
    assert M.item_row(item, {"info": {}, "images": []}, ["x"], 10)["reason_or_rootfs"] is False


def test_aggregate_shares_over_items():
    def r(rootfs=False, reason=None, silent=False, reached=None):
        return {"rootfs": rootfs, "reason_or_rootfs": rootfs or reason is not None or reached is not None,
                "silent_incomplete": silent, "reached": reached}

    rows = [r(rootfs=True), r(reason="encrypted"), r(), r(silent=True, reached="platform")]
    m = M.aggregate(rows)
    assert m["E.rootfs_share"] == 0.25
    assert m["E.rootfs_or_reason"] == 0.75
    assert m["E.silent_incomplete"] == 0.25
    assert m["E.platform_share"] == 0.25
    assert M.aggregate([]) == {}


def test_per_group_counts_by_key():
    rows = [{"vendor": "A", "rootfs": True, "reason_or_rootfs": True, "silent_incomplete": False},
            {"vendor": "A", "rootfs": False, "reason_or_rootfs": False, "silent_incomplete": True},
            {"vendor": "B", "rootfs": False, "reason_or_rootfs": True, "silent_incomplete": False}]
    g = M.per_group(rows, "vendor")
    assert g["A"] == {"items": 2, "rootfs_share": 0.5, "rootfs_or_reason": 0.5, "silent_incomplete": 1}
    assert g["B"]["items"] == 1
