# Held-out results (single scoring run, code at c7d7e721)

Command: `python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout\truth -v` after
`python -c "import sys; from firmbom.cli import main; sys.exit(main())" scan <target> -o SCANS/<image> -f all`
(PYTHONPATH = this worktree's src).

```
image                         recall  version falseID  vendor
shelly-shsw1                1/7   14%     100%       1     33%
    missed: ['mongoose-os@2.20.0-54-g139759ae', 'mbedtls@2.16.6', 'rboot@1.2.1', 'esp8266-nonos-sdk@3.0.6-dev', 'lwip@-', 'spiffs@-']
    false_identity_list: ['esp32-wifi-lib@-']
    vendor_uncovered: ['fs.bin', 'manifest.json']
synology-ds218play     no scan
tenda-ac6-v5                1/7   14%     100%       1    100%
    missed: ['ecos@3.0', 'inadyn@1.96.2', 'respond.js@1.4.2', 'html5shiv@-', 'goahead@-', 'cjson@-']
    false_identity_list: ['wide-dhcpv6@-']
tenda-f3-v3                 1/6   17%     100%       0    100%
    missed: ['ecos@3.0', 'inadyn@1.96.2', 'respond.js@1.4.2', 'html5shiv@-', 'goahead@-']
wyze-cam-v3               13/17   76%      77%       4      0%
    missed: ['exfat-nofuse@1.2.9', 'atbm603x@-', 'webrtc-audio-processing@-', 'alsa-lib@-']
    wrong_version: ['rtl8189ftv@4.3.24.7_21113.20170208 -> kmod-rtl8189ftv@v4.3.24.7_21113.20170208.nova.1.02']
    unsupported_version: ['gcc@- -> gcc@4.7.2', 'amazon-kinesis-video-streams-producer-c@- -> libcproducer@3.0.0']
    false_identity_list: ['json-c@-', 'kmod-audio@2.0', 'coremqtt@-', 'wireless-tools@-']
    vendor_uncovered: ['demo_wcv3.bin#squashfs(@0x5c0040)/bin', 'demo_wcv3.bin#squashfs(@0x5c0040)/lib', 'demo_wcv3.bin#squashfs(@0x5c0040)/init', 'demo_wcv3.bin#squashfs(@0x5c0040)/etc']
TOTAL third-party 16/37, version errors 3, false identities 6, vendor files uncovered 2/9

```

Synology DS218play: **no scan**. The scan of the 247 MB .pat (674 MB / 23,205-file root file system) extracted all 22,828
blobs and then stalled with no further I/O and ~0 CPU. Two runs stalled at exactly the same process read counter
(1,861,020,256 bytes; ~75 min in run 1, ~100 min in run 2) and were killed. Its 141-component truth (127 of them
third-party) is therefore unscored; totals above cover four images (37 third-party components).

## By cause

- **Hang / scale (Synology)**: nothing scored. firmbom needs the DSM .pat scan to finish; the stall after blob
  extraction is deterministic.
- **No signature (RTOS images, 17 misses)**: the Tenda eCos images unpack correctly (RTK0 container, LZMA carved at
  0x2834) and OpenSSL 0.9.8b is found, but eCos 3.0 (build-path strings 'ecos-3.0/packages/...'), inadyn 1.96.2
  (HTTP User-Agent), Respond.js 1.4.2 (plain comment header in the embedded web UI), GoAhead ('GoAhead-Webs'),
  html5shiv and cJSON are not recognised. Needs path-fragment and User-Agent signatures for eCos/inadyn, and web-asset
  header signatures inside RTOS blobs.
  Shelly: mongoose 6.18 found, but Mongoose OS (build id '2.20.0-54-g139759ae'), mbedtls ('2.16.6-cesanta1'),
  rboot ('rBoot v1.2.1-cesanta1'), ESP8266 NONOS SDK ('3.0.6-dev(865fa65)'), lwIP, SPIFFS are not.
- **Version not read**: none among found components except Wyze's rtl8189ftv, where firmbom states the full module
  string 'v4.3.24.7_21113.20170208.nova.1.02' (a naming difference against the truth, see NOTES.md).
- **Unpacking incomplete**: Shelly fs.bin (SPIFFS) and manifest.json are not listed by any component (vendor coverage
  33%).
- **Grouping/naming (Wyze)**: webrtc-audio-processing, AWS KVS producer-c (libcproducer, reported as a lead with a
  version '3.0.0' the truth says is not stated), alsa-lib and Altobeam atbm603x appear only as unattributed
  binaries/leads; exfat-nofuse (kernel module 'exfat.ko', modinfo 1.2.9) is missed while exfat-utils is found.
- **False identities (6)**: json-c on Wyze (the image has cJSON only; no json-c evidence), esp32-wifi-lib on the
  ESP8266 Shelly image (no ESP32 strings). Four more are truth gaps rather than firmbom errors, with image evidence in
  NOTES.md: wide-dhcpv6 (Tenda), coremqtt and wireless-tools and the Ingenic 'kmod-audio 2.0' module (Wyze).
  Corrected for those, genuine false identities are 2 and Wyze's remaining miss list stands.
- **Vendor coverage**: Wyze 0% is a truth path-notation artefact (NOTES.md); true uncovered vendor files: Shelly
  fs.bin, manifest.json.

## Rescan at 9b08bbd4 (2026-12-12, measurement only)

Same four images and command, code at origin/main 9b08bbd4; no firmbom change was made from these images, so the set
is still held-out. Synology was not rescanned (the hang has not been worked on).

```
TOTAL third-party 16/37, version errors 4, false identities 6, vendor files uncovered 2/9
```

Identical misses and false identities to the c7d7e721 run. The one difference is Wyze's cJSON: firmbom now reads
release 1.7.14 from cJSON_Version's sprintf immediates (the version-args detector), which the truth has as not stated,
so it scores as a fourth version error. The disassembly confirms 1.7.14 (NOTES.md, gaps not applied). The tuning
between the two commits (Linux distribution indexes, closed-source regressions) did not reach these RTOS images.
