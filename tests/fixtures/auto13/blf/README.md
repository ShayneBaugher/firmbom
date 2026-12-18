# auto13 BLF fixtures

`bus3.blf` (2.1 KB): Vector BLF written with the open `vector_blf` library 2.4.2 (T. Lorenz, GPL-3.0-or-later; master of
https://github.com/Technica-Engineering/vector_blf built in WSL with cmake), by a small C++ program that writes three
rounds of one object of each of: CAN error / overload / FD error 64, LIN message 1 and 2, LIN CRC / receive / send / sync
errors (v1 and v2 variants), LIN slave timeout, wake-up, sleep, baud rate and other LIN events, Ethernet frame (plain,
VLAN-tagged), frame Ex and forwarded, Ethernet receive error / status / statistic / error Ex, FlexRay data / sync / V6 /
VFr messages, FlexRay error / status / start-cycle events. Channels, ids, MAC addresses, slots and cycles are invented.

`bus3.dump` is what the same library's reader prints for that file: one line per object, `type key=value ...`
(type numbers are the BLF object types). The tests compare firmbom's tables with it. The generator and dumper sources are
not kept in the repository (`D:\firmbom-work\u13\dl\auto\blfgen.cpp`).
