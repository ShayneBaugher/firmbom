# Held-out set 2 results

## Fourth run: detection fixed from these images (2026-12-14, branch detect/ho2-integ)

This run makes the set tuned-on. Before it, the misses were sorted by cause on main 17b1d729 (291/388 found):
- 57 had their files in the tree but no rule.
- 37 were never extracted: 32 were UniFi files behind damaged directory blocks, and 5 were DrayFS web files whose
  truth path offset differs from the tree's.
- 3 were candidates lost in labeling.

Fixes: Realtek and SCST kernel module projects; about 40 new or tightened signatures (Samba private libraries,
putty, ntp, NetX Duo, WICED, HomeKit ADK, EmberZNet, emlib, Lantiq drivers, qca-wifi, sqlcipher, ...); Ext JS, d3,
pica, Prototype, head.js, jqPlot, msDropdown and JIT; vue-router told apart from vue; systemd no longer named from
eudev's LIBUDEV; ELF programs salvaged from a file system decoded from a damaged stream.

```
image                         recall  version falseID  vendor
asustor-adm             220/220  100%      93%      28     96%
draytek-vigor2862         28/31   90%      93%       7    100%
fritzbox-7590             56/56  100%      95%      19     93%
tradfri-bulb-cws            2/3   67%     100%       0    100%
tradfri-gateway             5/7   71%     100%       0    100%
unifi-protect-cv22        65/71   92%      88%      15     15%
TOTAL third-party 376/388, version errors 28, false identities 69, vendor files uncovered 14/82
```

Many of the false identities are truth gaps (see NOTES.md). Left: lz4/lzo inside DrayOS (no library string),
tightvnc-java-viewer, rail, threadx and mbedtls on the IKEA images (no identifying text), and UniFi files whose
bytes lie past the damaged stream's decoded end.

## Third run: merged stack with main 54a75758 (2026-12-13, integrate/stack-20261213 at 3b28133a)

No change made from these images. Since the second run, main added the format-coverage round (new handlers) and
yara-python was installed in the shared venv, which switches on the bundled generated YARA rules
(`data/rules/kb-generated.yar`).

```
image                         recall  version falseID  vendor
asustor-adm             196/220   89%      90%      43     45%
draytek-vigor2862          9/31   29%      78%       8    100%
fritzbox-7590             54/56   96%      89%      20     93%
tradfri-bulb-cws            0/3    0%     100%       0    100%
tradfri-gateway             1/7   14%     100%       0    100%
unifi-protect-cv22        31/71   44%      87%       4     15%
TOTAL third-party 291/388, version errors 32, false identities 75, vendor files uncovered 39/82
```

- Recall 282 -> 291 (asustor +5, unifi +4).
- The new false identities and version losses are largely the YARA rules': `qca-lsdk-wlan` in three images, openvpn
  2.6.10 read as 1.5 from "requires OpenVPN 1.5 or higher", versionless hits replacing versions (msmtp, gsasl, kmod,
  picocom, dbus, glibc). The same rules cost the closed-source bench 4 version errors and 12 false identities; their
  owner is gating them.
- Vendor files uncovered rose (asustor 96% -> 45% covered, 14 -> 39 of 82 overall): not yet looked into.

## Second run: unpackers only (2026-12-13, branch fix/unpackers)

The user chose to fix only the unpacking (no signature, naming or version change from these images), then
re-measure. Same command and truth as the first run.

```
image                         recall  version falseID  vendor
asustor-adm             191/220   87%      91%      36     96%
draytek-vigor2862          9/31   29%      78%       8    100%
fritzbox-7590             54/56   96%      87%      17     93%
tradfri-bulb-cws            0/3    0%     100%       0    100%
tradfri-gateway             1/7   14%     100%       0    100%
unifi-protect-cv22        27/71   38%      96%       2     15%
TOTAL third-party 282/388, version errors 28, false identities 63, vendor files uncovered 14/82
```

What opened, and what is left behind each container:
- **asustor-adm** (0 -> 191): the tar after the `#!/bin/sh` header is carved; the kernel, initramfs and builtin.tgz
  are read. Left: web libraries (extjs, d3, pica, prototype, headjs, flotr2), out-of-tree Realtek USB Wi-Fi modules
  reported as `kmod-88xxxx` rather than the driver projects, Samba's talloc/tdb/tevent, and others; 36 false
  identities (Realtek modules under kmod names, firmware blobs, FreeRTOS/fdk-aac naming) not yet checked against the
  image.
- **draytek-vigor2862** (2 -> 9): both LZ4 chunk streams (RTOS, 29.6 MB, and the DrayFS) and the PFS table of 1449 files,
  826 of them LZ4-wrapped, are decoded. Left: version strings in the RTOS for sqlcipher, qca-wifi, rtl8192cd and the
  Lantiq drivers, and web libraries; the false identities are the Windows SSL-tunnel client in the DrayFS (vendor
  code under its own name) and an old OpenSSL/zlib inside it.
- **unifi-protect-cv22** (0 -> 27): the 16-byte XOR key is found from the zero runs and checked by carving the decoded
  bytes; the rootfs gzip, whose trailer CRC fails, is kept as damaged data instead of dropped. Its ext4 image is
  shifted in places by the damaged stream, so most files are not read as files; the 27 come largely from strings.
  The rest would need a tolerant ext4 reader for this one damaged image.
- **tradfri-gateway** (0 -> 1): the ELF inside the NGIS wrapper is carved. Left: ThreadX, NetX Duo, WICED, HomeKit ADK,
  mbedtls and EmberZNet signatures.
- **tradfri-bulb-cws** (0 -> 0): the Zigbee OTA file and its EBL are read and the program laid out as `flash.bin`.
  Left: EmberZNet, RAIL and emlib signatures.
- **fritzbox-7590**: unchanged (no container problem).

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
