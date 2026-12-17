"""Round 7, lane speed: the blob store hashes small payloads in memory and skips duplicates; reads of small leaves
are served from one cache. Same hashes, same sizes, same limits as before."""
from __future__ import annotations

import hashlib
import io
from types import SimpleNamespace

import pytest

from firmbom.analyze.view import SMALL_FILE, FsRoot, ScanView
from firmbom.extract import base
from firmbom.extract.base import CHUNK, BlobStore, LimitExceeded


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


@pytest.mark.parametrize("size", [0, 1, 4096, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 2 * CHUNK + 5])
def test_put_stream_matches_sha_and_content_for_every_size(tmp_path, size):
    data = bytes((i * 7 + 3) & 0xFF for i in range(size))
    store = BlobStore(tmp_path / "b")
    sha, n = store.put_stream(io.BytesIO(data))
    assert (sha, n) == (_sha(data), size)
    assert store.path(sha).read_bytes() == data
    assert list(store.tmp.iterdir()) == []


@pytest.mark.parametrize("size,length", [(100, 40), (100, 100), (100, 500), (CHUNK + 10, CHUNK), (CHUNK + 10, 5),
                                         (3 * CHUNK, 2 * CHUNK + 1)])
def test_put_stream_length_is_honoured(tmp_path, size, length):
    data = bytes((i * 13) & 0xFF for i in range(size))
    store = BlobStore(tmp_path / "b")
    sha, n = store.put_stream(io.BytesIO(data), length=length)
    want = data[:length]
    assert (sha, n) == (_sha(want), len(want))
    assert store.path(sha).read_bytes() == want


def test_put_stream_limit_raises_and_leaves_no_temp(tmp_path):
    store = BlobStore(tmp_path / "b")
    with pytest.raises(LimitExceeded):
        store.put_stream(io.BytesIO(b"x" * 100), limit=99)
    with pytest.raises(LimitExceeded):
        store.put_stream(io.BytesIO(b"x" * (CHUNK + 10)), limit=CHUNK)
    sha, n = store.put_stream(io.BytesIO(b"x" * 100), limit=100)
    assert n == 100 and store.has(sha)
    assert list(store.tmp.iterdir()) == []


def test_a_duplicate_small_payload_is_not_written_again(tmp_path, monkeypatch):
    store = BlobStore(tmp_path / "b")
    first = store.put_bytes(b"same bytes")
    made = []
    real = base.tempfile.mkstemp
    monkeypatch.setattr(base.tempfile, "mkstemp", lambda *a, **k: made.append(1) or real(*a, **k))
    assert store.put_bytes(b"same bytes") == first
    assert made == []
    # a second store object on the same directory (an isolated worker opens one per job) shares what is known
    other = BlobStore(tmp_path / "b")
    assert other.put_bytes(b"same bytes") == first
    assert made == []


def test_a_verified_blob_that_vanished_is_written_again(tmp_path):
    store = BlobStore(tmp_path / "b")
    sha, _ = store.put_bytes(b"gone")
    store.path(sha).unlink()
    assert store.put_bytes(b"gone")[0] == sha
    assert store.path(sha).read_bytes() == b"gone"


def test_a_damaged_blob_found_on_disk_is_replaced(tmp_path):
    root = tmp_path / "fresh"
    data = b"payload"
    sha = _sha(data)
    (root / sha[:2]).mkdir(parents=True)
    (root / sha[:2] / sha).write_bytes(b"corrupt")
    store = BlobStore(root)
    assert store.put_bytes(data)[0] == sha
    assert store.path(sha).read_bytes() == data


def _tree(store: BlobStore):
    return SimpleNamespace(blob_path=lambda n: store.path(n.sha256 if hasattr(n, "sha256") else n),
                           nodes=[], roots=lambda: [])


def _node(store, data, **kw):
    sha, n = store.put_bytes(data)
    return SimpleNamespace(sha256=sha, size=n, kind="file", **kw)


def test_scanview_read_serves_small_files_from_the_cache_with_the_same_slices(tmp_path):
    store = BlobStore(tmp_path / "b")
    tree = _tree(store)
    data = bytes(range(256)) * 8
    node = _node(store, data)
    view = ScanView(tree)
    assert view.read(node) == data
    assert view.read(node, 10) == data[:10]
    assert view.read(node, 10, 5) == data[5:15]
    assert view.read(node, None, 2040) == data[2040:]
    assert view.read(node, 10, 5000) == b""
    store.path(node.sha256).unlink()  # served from memory now: the file is not opened again
    assert view.read(node, 4) == data[:4]


def test_scanview_read_of_a_large_file_is_not_cached_and_still_exact(tmp_path):
    store = BlobStore(tmp_path / "b")
    tree = _tree(store)
    data = b"A" * (SMALL_FILE + 100)
    node = _node(store, data)
    view = ScanView(tree)
    assert view.read(node, 8, SMALL_FILE) == data[SMALL_FILE:SMALL_FILE + 8]
    assert getattr(tree, "_small_read_cache", None) is None


def test_fsroot_read_uses_the_cache_and_honours_the_limit(tmp_path):
    store = BlobStore(tmp_path / "b")
    tree = _tree(store)
    data = b"hello world " * 20
    node = _node(store, data)
    root = FsRoot.__new__(FsRoot)
    root.tree = tree
    root.get = lambda path: node
    assert FsRoot.read(root, "/x") == data
    assert FsRoot.read(root, "/x", 5) == data[:5]
    assert FsRoot.read(root, "/x", None) == data
