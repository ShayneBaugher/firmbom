# ARXML fixtures (round 15)

The `*.arxml` files are the public sample system descriptions of `cantools` (<https://github.com/cantools/cantools>,
`tests/files/arxml/`, MIT licence), copied unchanged.

`expected.json` was produced by `cantools` 40.x (`pip install cantools`, Python 3.12): `cantools.database.load_file(path, strict=False)`;
per file the messages (name = frame name, id, extended flag, length, senders) and signals (name, start, length, byte order, ...).
The test compares the CAN matrix firmbom lists with it. Known differences: cantools adds the Authenticator / Freshness signals of a
secured PDU (derived from the secure-communication properties; firmbom lists the payload signals only), and it reads `ecu-extract`
documents through a second loader (not covered; the file is not committed).
