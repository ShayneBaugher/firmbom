# auto14 RAUC fixtures

| file | how it was made |
|---|---|
| `verity.raucb` | RAUC 1.11.3 (Ubuntu/Debian archive, WSL): `rauc bundle --cert=cert.pem --key=key.pem in verity.raucb`, throw-away self-signed certificate (`openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=acme`); `in/` = `manifest.raucm` (`format=verity`, compatible `acme-x`) + a 20 KiB random `rootfs.img`. `rauc info` reports Verity Hash `6ea11bfb...2a4f`, Verity Size 4096. |

A 3 MB bundle with a two-level tree (Verity Size 28672) was checked once the same way and is not committed.
