from firmbom.model import Node


def _n(fmt, meta=None):
    return Node(id=1, path="a.bin", kind="file", parent=None, fmt=fmt, meta=meta or {})


def test_unknown_and_data_leaves_are_data():
    assert _n(None).is_data and _n("data").is_data


def test_a_named_leaf_is_still_data_for_detectors():
    assert _n("cortexm-image", {"named_leaf": {"handler": "cortexm-image"}}).is_data


def test_a_format_claimed_file_is_not_data():
    assert not _n("elf").is_data and not _n("squashfs").is_data