"""RAID-Z reconstruction of data columns from the P, Q and R parity columns.

OpenZFS (``module/zfs/vdev_raidz.c``, read to learn the arithmetic; nothing is copied) keeps up to three parity columns
per block. Over the data columns ``d_0 .. d_{n-1}`` (zero-padded to the length of the first parity column, because the
columns of a block differ by at most one sector), byte for byte in GF(2^8) with the polynomial 0x11d:

* P = sum of ``d_j``
* Q = sum of ``2^(n-1-j) * d_j``  (Horner: multiply the running value by 2, add the next column)
* R = sum of ``4^(n-1-j) * d_j``

``rebuild`` solves for up to ``parity`` missing data columns from as many surviving parity columns: the contribution of
the columns that are present is removed from each parity column, and the remaining small square system (rows: the
parity columns used, unknowns: the missing data columns) is inverted over GF(2^8). The coefficients ``g^(n-1-j)`` for
distinct ``j`` are distinct, so every such system with at most three unknowns has a solution. The caller checks the
rebuilt block against its block-pointer checksum, which is what makes the result count.
"""

from __future__ import annotations

_EXP = [0] * 512
_LOG = [0] * 256


def _init() -> None:
    x = 1
    for i in range(255):
        _EXP[i] = x
        _LOG[x] = i
        x <<= 1
        if x & 0x100:
            x ^= 0x11D
    for i in range(255, 512):
        _EXP[i] = _EXP[i - 255]


_init()


def gmul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def ginv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("zero has no inverse")
    return _EXP[255 - _LOG[a]]


_TABLES: dict[int, bytes] = {}


def _scale(data: bytes, c: int) -> bytes:
    """``data`` with every byte multiplied by the constant ``c``."""
    if c == 1:
        return data
    t = _TABLES.get(c)
    if t is None:
        t = _TABLES[c] = bytes(gmul(c, v) for v in range(256))
    return data.translate(t)


def _xor(a: bytes, b: bytes) -> bytes:
    n = max(len(a), len(b))
    x = int.from_bytes(a.ljust(n, b"\0"), "little") ^ int.from_bytes(b.ljust(n, b"\0"), "little")
    return x.to_bytes(n, "little")


def coefficient(parity_row: int, data_index: int, n_data: int) -> int:
    """Weight of data column ``data_index`` in parity column ``parity_row`` (0 = P, 1 = Q, 2 = R)."""
    e = n_data - 1 - data_index
    g = (1, 2, 4)[parity_row]
    out = 1
    for _ in range(e):
        out = gmul(out, g)
    return out


def _invert(m: list[list[int]]) -> list[list[int]] | None:
    k = len(m)
    a = [row[:] + [1 if i == j else 0 for j in range(k)] for i, row in enumerate(m)]
    for col in range(k):
        piv = next((r for r in range(col, k) if a[r][col]), None)
        if piv is None:
            return None
        a[col], a[piv] = a[piv], a[col]
        iv = ginv(a[col][col])
        a[col] = [gmul(iv, v) for v in a[col]]
        for r in range(k):
            if r != col and a[r][col]:
                f = a[r][col]
                a[r] = [v ^ gmul(f, w) for v, w in zip(a[r], a[col])]
    return [row[k:] for row in a]


def rebuild(columns: list[bytes | None], parity: int, sizes: list[int]) -> list[bytes] | None:
    """Fill the missing data columns. ``columns`` lists parity columns first (None = absent), ``sizes`` the byte length
    of every column. Returns the data columns (all of them, rebuilt or not), or None when too few parity columns
    survive to solve for the missing ones."""
    n = len(columns) - parity
    plen = sizes[0]
    missing = [j for j in range(n) if columns[parity + j] is None]
    if not missing:
        return [c for c in columns[parity:]]  # type: ignore[misc]
    rows = [p for p in range(parity) if columns[p] is not None][:len(missing)]
    if len(rows) < len(missing):
        return None
    syn = []
    for p in rows:
        s = columns[p]
        for j in range(n):
            if j in missing:
                continue
            d = columns[parity + j]
            s = _xor(s, _scale(d.ljust(plen, b"\0"), coefficient(p, j, n)))
        syn.append(s)
    inv = _invert([[coefficient(p, j, n) for j in missing] for p in rows])
    if inv is None:
        return None
    out = list(columns[parity:])
    for mi, j in enumerate(missing):
        acc = bytes(plen)
        for ri in range(len(rows)):
            if inv[mi][ri]:
                acc = _xor(acc, _scale(syn[ri], inv[mi][ri]))
        out[j] = acc[:sizes[parity + j]]
    return out  # type: ignore[return-value]
