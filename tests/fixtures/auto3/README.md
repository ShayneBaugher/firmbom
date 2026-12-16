# auto3 fixtures

Everything here is invented data (names "Acme"). Built in WSL (Debian, u-boot-tools 2022.01).

| File | How |
|---|---|
| `plain.itb` | `mkimage -f plain.its plain.itb`: three images (base64 text "kernel", a device-tree stand-in, a gzip stream) with `hash-*` nodes (sha256, crc32, sha1) and two configurations (default `conf-2`, `loadables`) |
| `external.itb` | `mkimage -E -p 0x1000 -f plain.its external.itb`: same tree, image data stored after the FDT (`data-position`) |
| `signed.itb` | `mkimage -f signed.its -k keys -r signed.itb` with a throw-away RSA-2048 key made by `openssl genpkey` (key not kept): one configuration with a `signature-1` node (`sha256,rsa2048`, `key-name-hint = "acmekey"`) |
