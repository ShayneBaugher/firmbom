# auto3 fixtures

Invented data (names "Acme") except the four Adaptive-AUTOSAR sample manifests below. FIT files built in WSL (Debian, u-boot-tools 2022.01).

| File | How |
|---|---|
| `plain.itb` | `mkimage -f plain.its plain.itb`: three images (base64 text "kernel", a device-tree stand-in, a gzip stream) with `hash-*` nodes (sha256, crc32, sha1) and two configurations (default `conf-2`, `loadables`) |
| `external.itb` | `mkimage -E -p 0x1000 -f plain.its external.itb`: same tree, image data stored after the FDT (`data-position`) |
| `signed.itb` | `mkimage -f signed.its -k keys -r signed.itb` with a throw-away RSA-2048 key made by `openssl genpkey` (key not kept): one configuration with a `signature-1` node (`sha256,rsa2048`, `key-name-hint = "acmekey"`) |
| `acme.dbc` | hand written (invented network): three messages, one 29-bit id, one multiplexed message, signed/unsigned and both byte orders. Cross-checked: cantools 46.0.0 (`cantools.database.load_file`) lists the same ids, dlc, senders, bit positions, byte orders, signs, scale/offset, min/max, units and receivers |
| `acme.kcd` | hand written Kayak XML (invented): two messages, one extended id, one multiplexed signal |
| `execution_manifest.arxml`, `diagnostic_manager_manifest.arxml`, `extended_vehicle_manifest.arxml`, `health_monitoring_manifest.arxml` | unmodified copies of the sample manifests in the open-source Adaptive-AUTOSAR project (https://github.com/langroodi/Adaptive-AUTOSAR, `configuration/`, MIT licence), downloaded 2026-12-16 |
| `chan.mf4` | asammdf 8.8.35 `MDF(version='4.10')` with two groups (EngineSpeed/CoolantTemp, DoorState); asammdf's own reader lists the same groups, channels, units, data types and bit counts |
| `chan3.mdf` | asammdf 8.8.35 `MDF(version='3.30')`, two groups, one channel name longer than 32 characters (long-name TX block); asammdf's reader lists the same names, bit offsets, bit counts and data types |
| `acme.ldf` | hand written LIN 2.1 description (invented); ldfparser (pip) reads the same master, slaves, signals, frames, NADs and product ids |
| `acme.dlt` | written by a 25-line Python script from the AUTOSAR DLT / dlt-daemon layout (3 verbose log messages, ECU1, apps SYS/NAV); dlt-convert -a (dlt-tools 2.18.10, Ubuntu noble, run in WSL) prints the same time, counter, ids, level and text for each message |
