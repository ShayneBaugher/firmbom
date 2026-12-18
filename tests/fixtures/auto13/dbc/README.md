# auto13 DBC fixtures

The `.dbc` files are copied unchanged from the public test files of cantools (`tests/files/dbc/`, MIT license,
https://github.com/cantools/cantools): `abs`, `long_names` and `long_names_multiple_relations` (names over 32 characters
stored short with a `System*LongSymbol` attribute), `empty_ns` and `bus_comment_bare` (databases without any message),
`cp1252` (Windows-1252 bytes), `multiplex`, `j1939`.

`cantools_readback.json` is what cantools 46.0.0 (WSL, `cantools.database.load_file(path, strict=False,
encoding="cp1252")`) reads from them: per message name, frame id, extended flag, length, senders; per signal name, start,
length, byte order, signedness, scale, offset, unit, multiplexing. The test compares firmbom's `messages.txt` and
`signals.txt` with it. Over all 90 cantools DBC files: 86 agree (the other 4: cantools refuses 3 files whose frame ids it
considers invalid, which firmbom lists; and `issue_62.dbc` where firmbom also lists `VECTOR__INDEPENDENT_SIG_MSG`, the
pseudo message that holds signals without a message, which cantools hides); `issue_63.dbc` carries a literal U+FFFD in a unit
that firmbom keeps and cantools turns into mojibake.
