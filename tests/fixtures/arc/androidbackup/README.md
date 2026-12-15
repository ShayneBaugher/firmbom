# Android backup fixtures

Built with android-backup-extractor v1.2.0 (https://github.com/nelenkov/android-backup-extractor, release jar, run
in WSL with OpenJDK 21): a ustar tar of invented content (`apps/com.acme.widget/{_manifest,a/base.apk,sp/prefs.xml}`,
`shared/0/Download/note.txt`; `base.apk` is seeded random bytes, `random.Random(3)`, 40000 bytes) packed with

* `java -jar abe.jar pack acme.tar acme.ab` (version 1, compressed, no encryption)
* `java -jar abe.jar pack acme.tar acme-enc.ab secret` (version 1, AES-256, PBKDF2 10000 rounds)

`abe unpack acme.ab` gives back a tar byte-identical to the input (checked with `cmp`). Member SHA-256 values are in
`tests/test_arc_androidbackup.py`.
