# Held-out set 2 results

## First scoring run (2026-12-13, code at de863a6e; src as de75e868)

Command: `python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout2\truth -v` after
`python -c "import sys; from firmbom.cli import main; sys.exit(main(sys.argv[1:]))" scan <target> -o SCANS/<image> -f all`
(PYTHONPATH = this worktree's src). Truth committed in 50c37a3e, before these scans.

```
image                         recall  version falseID  vendor
asustor-adm               0/220    0%     100%       0      0%
draytek-vigor2862          2/31    6%     100%       0    100%
fritzbox-7590             54/56   96%      87%      17     93%
tradfri-bulb-cws            0/3    0%     100%       0    100%
tradfri-gateway             0/7    0%     100%       0    100%
unifi-protect-cv22         0/71    0%     100%       0      0%
TOTAL third-party 56/388, version errors 7, false identities 17, vendor files uncovered 1/82
```

(Full miss lists: rerun the command with `-v`.)

## By cause

- **Container not unpacked (ASUSTOR, UniFi, DrayTek, both IKEA images: 330 of the 332 misses).**
  - asustor-adm: identified as one `script` file; the tar appended after the 378-byte `/bin/sh` header (`exit 0;`)
    is never carved, so nothing inside (kernel, initramfs, builtin.tgz) is seen.
  - unifi-protect-cv22: "unknown format", 100% of bytes unexplained: the body is XOR-obfuscated with a repeating
    16-byte key, behind which are a UBNT header, Ambarella partitions and a gzip ext4 rootfs.
  - draytek-vigor2862: only zlib streams are carved; the RTOS (452 chunks of u32 length + raw LZ4 block) and DrayFS
    are not decompressed. OpenSSL 1.0.1j and SQLite 3.50.2 are found from the raw bytes.
  - tradfri-gateway: "no carved magic" although a plain ARM ELF sits at 0x708 inside IKEA's NGIS wrapper.
  - tradfri-bulb-cws: the Zigbee OTA file (and the Silicon Labs EBL inside) is not recognised.
- **FRITZ!Box (a Linux squashfs firmware, the kind the tuning corpora cover; corpus E holds a FRITZ!Box 7530):**
  54/56. Misses opus 1.1 and qca-wifi. Four version errors are firmbom reporting no version where the truth has one
  (neon, libsrtp, speex, wireguard-linux-compat); three are versions firmbom states that the truth has as not stated
  (iproute2 161212, kmod 30, yajl 2.1.0). Of the 17 false identities, six are Lantiq/Intel SoC kernel modules the
  truth leaves to linux, and several (vue, vuex, chart.js, @kurkle/color, paj-md5, cjson, jansson, systemd, nanopb)
  are still to be checked against the image; any truth gap found is recorded in NOTES.md, not applied, while the set
  is held-out.

No firmbom change has been made from these images.
