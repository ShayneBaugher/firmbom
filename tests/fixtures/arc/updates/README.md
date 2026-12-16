# Update-package fixtures

Payload: a root file system with `etc/acme-release` ("Acme OS 1.2\n") and `usr/bin/acme-tool` (a copy of /bin/true).
Built in WSL (Ubuntu 24.04): `mksquashfs rootfs rootfs.squashfs`, `mkfs.ext4 -d rootfs rootfs.ext4` (4 MiB).

| File | Command |
|---|---|
| `acme.swu` | `printf 'sw-description\nrootfs.squashfs\n' \| cpio -o -H crc` (sw-description is a minimal SWUpdate file) |
| `acme.mender` | `mender-artifact write rootfs-image -t acme-dev -n acme-release-1 -f rootfs.ext4 -o acme.mender` (mender-artifact from the Ubuntu archive) |
| `acme.raucb` | `rauc bundle --cert=cert.pem --key=key.pem bundle-in acme.raucb` (RAUC from the Ubuntu archive, plain format, throw-away self-signed certificate; `bundle-in` = manifest.raucm + rootfs.img) |
