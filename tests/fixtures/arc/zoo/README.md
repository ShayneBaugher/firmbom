# ZOO fixtures

No ZOO writer exists in the Ubuntu archive, so `make_zoo.py` assembles the archives from the layout in zoo.h
(`python make_zoo.py tests/fixtures/lzh tests/fixtures/arc/zoo`). The -lh5- stream of the `lh5dir/f` member is the data of
the first member of libarchive's `test_read_format_lha_bugfix_0.lzh` (made by LHA); the other members are literal text.

Independent check (The Unarchiver 1.10 in WSL): `lsar -l acme.zoo` lists the three entries with the right sizes and methods
(None, LZH), and `unar` extracts `README.TXT` (sha256 4838fdb7...) and `lh5dir/f` (sha256 5f59ec73..., equal to
`lha pq test_read_format_lha_bugfix_0.lzh`). firmbom must give the same bytes and in addition skip the member flagged deleted.

`badcrc.zoo` is the same archive with a wrong CRC-16 on README.TXT.

Not verified on a real ZOO file: no archive made by `zoo` itself, and no method 1 (LZW) data.
