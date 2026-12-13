# Vendor cluster names (corpus E, W7.3)

Status: proposals only. Nothing here is read by the scanner. No `signatures.json` or sdk-map data was edited.

## 1. The baseline is stale

The 215 clusters in `D:\firmbom-work\vendor\E-clusters.json` (2,048,945,273 unidentified bytes, 227 MB in clusters) were reproduced
exactly with `tools/kb_vendor_clusters.py --runs D:\firmbom-bench\runs\E\firmbom\0b09510-ext`. That run was made at commit
`0b095104`, 283 commits behind trunk (`9b08bbd4`). Commit `e39a2d68` (member release names, uClibc builds) was merged after it.
The statements in `docs/KNOWLEDGE_BASE_PLAN.md` Phase 4 (uClibc left to a "libc" lead, Qualcomm Atheros Wi-Fi tools unnamed) describe that
old run, not trunk.

Sample re-run (a SAMPLE of 6 corpus E images, not corpus E: AVM 3490 and 7272, MikroTik mipsbe 6.49.17, TP-Link A7 v5, AX3000 v2,
C20 v6), scanned at trunk with `scan --keep-work`, then clustered with the same tool (`records_from_scan` on each scan's
`scan.json` and `tree.jsonl`), against the same images in the old run:

| | old run (0b09510-ext) | trunk |
|---|---|---|
| unidentified executable bytes, 6 images | 104,841,267 | 109,282,770 (+4.2%) |
| clusters (2+ vendors, 2+ images) | 28 | 7 |
| bytes inside those clusters | 9,372,138 (8.9%) | 1,525,293 (1.4%) |

The total did not fall: AVM +25% and MikroTik +17% in bytes, TP-Link -37%. The old scans have no tiers, so the unexplained set is measured by
different rules in the two runs (a lead counts as unexplained at trunk); I did not isolate how much of the AVM/MikroTik rise is that
definition and how much is a behaviour change. The cluster result is not affected by that: cross-vendor clusters mostly disappeared,
because their members are now named (uClibc, qca-lsdk-wlan, qca-ssdk, wireless-tools).

Trunk clusters left in the sample (all small): radvd, ftpd, upnpd, libhyficommon.so, libxml.so, thermaltool, mem_manager.ko.

## 2. uClibc (W7.1)

At trunk the old "libc" lead is gone on every sample image that ships uClibc (AVM 7272, AVM 3490, MikroTik 6.49.17, TP-Link A7, C20; AX3000 has no uClibc files among the clusters): a confirmed `uclibc 0.9.33.2` holds loader, libuClibc and libm/libpthread/libcrypt/librt/libnsl/libresolv.
One residual: FRITZ!Box 3490's uClibc-ng 1.0.31 (`libuClibc-1.0.31.so` has "uClibc-ng release release version 1.0.31." inside, but the
signature pattern `uClibc(?:-ng)?[ -]v?N` does not match that wording) stayed versionless, because the loader `ld-uClibc-1.0.31.so`
(no `lib` prefix) matched no release pattern and vetoed the release of the group's libraries. Fixed in commit `6188df37`
(`_LOADER_RELEASE`, test `test_loader_named_for_the_release_does_not_hide_the_libraries_release`; it fails without the fix). The result
still has tier `lead` (release from a file name). A pattern for the in-file wording is held, see section 5.

## 3. The top 50 clusters by bytes

"Owner at trunk" is what owns the member files in the sample scans (component name, tier). A cluster not in the sample was not examined for
content. "NAMED at trunk" means an existing signature already names it; I add nothing for those.

| # | cluster (name key) | bytes | images (by vendor) | owner at trunk in the sample | verdict |
|---|---|---|---|---|---|
| 1 | `amss.bin` | 66,339,676 | 8 (AVM 7/TP-Link 1) | not in sample | unnamed: not in sample, not examined (firmware blob; a Qualcomm radio image by name only) |
| 2 | `ssdk_sh` | 17,794,080 | 23 (AVM 13/TP-Link 10) | ssdk_sh (lead) x2; qca-ssdk (confirmed) x1 | NAMED at trunk by signature qca-ssdk (A7). AX3000's newer variant is still a lead: see proposed entry 2 |
| 3 | `libuclibc.so` | 10,182,564 | 18 (AVM 6/MikroTik 3/TP-Link 9) | uclibc 0.9.33.2 (confirmed) x5; uclibc (lead) x3 | NAMED at trunk: uclibc (all 6 sample images). W7.1 is fixed on trunk (e39a2d68); residual 1.0.31 loader case fixed in 6188df37 |
| 4 | `libwlan.so` | 8,790,978 | 33 (AVM 32/TP-Link 1) | share/ctlmgr (lead) x3 | SPLIT. AVM ctlmgr libwlan.so (wlan2.c, avmipc_*, libavm_event) is AVM's own code, not the Lantiq library of kb_cluster_names.json. unnamed: insufficient evidence for the TP-Link/Lantiq one (not in sample) |
| 5 | `libm.so` | 7,283,584 | 25 (AVM 12/MikroTik 3/TP-Link 10) | uclibc 0.9.33.2 (confirmed) x4 | NAMED at trunk: uclibc |
| 6 | `meshd` | 6,124,400 | 34 (AVM 31/TP-Link 3) | meshd (lead) x2 | SPLIT. AVM meshd (3490) is C++ in namespace avm:: (_ZN3avm8EventBus3getEv, _ZN3avm9WLANRadio...): AVM's own, not a TP-Link mesh daemon as kb_cluster_names.json says. The TP-Link meshd is not in the sample: unnamed |
| 7 | `radvd` | 5,789,362 | 24 (MikroTik 10/TP-Link 14) | radvd 1.7 (lead) x2; radvd (lead) x1; radvd 1.5 (lead) x1 | SPLIT. TP-Link radvd carries 'Pekka Savola <pekkas@netcore.fi>': radvd (proposed entry 1). MikroTik nova/radvd is RouterOS code ('/nova/store/radvd/prefix'), not radvd |
| 8 | `libwlanfw_htt.so` | 5,511,842 | 19 (AVM 13/TP-Link 6) | libwlanfw_htt (lead) x2 | unnamed: insufficient evidence (not examined for content; name only) |
| 9 | `wifitool` | 4,332,755 | 36 (AVM 26/TP-Link 10) | qca-lsdk-wlan (confirmed) x4 | NAMED at trunk: qca-lsdk-wlan |
| 10 | `libdiag.so` | 3,591,868 | 20 (AVM 14/TP-Link 6) | libdiag (lead) x2 | unnamed: insufficient evidence (not examined for content; name only) |
| 11 | `m3.bin` | 3,478,532 | 9 (AVM 8/TP-Link 1) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 12 | `ftpd` | 3,280,284 | 39 (AVM 29/MikroTik 10) | ftpd (lead) x4 | SPLIT. AVM ftpd ('Direct comments to support@avm.de.', libavmacl2.so.0) is AVM's; MikroTik nova/ftpd is RouterOS's; no shared code shown |
| 13 | `wlanconfig` | 3,046,912 | 39 (AVM 28/TP-Link 11) | qca-lsdk-wlan (confirmed) x5 | NAMED at trunk: qca-lsdk-wlan |
| 14 | `scsi_id` | 2,842,700 | 33 (AVM 32/TP-Link 1) | scsi_id (lead) x3; udev (lead) x1 | udev (existing signature lists scsi_id as a member); no release string in the file, stays a lead. AVM copy imports libudev symbols (udev_new, udev_util_encode_string) |
| 15 | `libuser.so` | 2,729,732 | 33 (AVM 32/TP-Link 1) | libuser (lead) x3 | AVM's own (libavm* imports, 'AVM IDENT'); name collision, not a shared component; see proposed entry 3 (not yet verified) |
| 16 | `switch_cli` | 2,655,432 | 5 (AVM 4/TP-Link 1) | switch_cli (lead) x1 | unnamed: insufficient evidence (not examined for content; name only) |
| 17 | `tcpdump` | 2,434,400 | 3 (AVM 1/TP-Link 2) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 18 | `libpthread.so` | 2,370,212 | 26 (AVM 13/MikroTik 3/TP-Link 10) | uclibc 0.9.33.2 (confirmed) x4 | NAMED at trunk: uclibc |
| 19 | `iwconfig` | 2,279,144 | 45 (AVM 28/TP-Link 17) | wireless-tools (likely) x4; wireless-tools 29 (confirmed) x2 | NAMED at trunk: wireless-tools |
| 20 | `letsencrypt` | 2,149,496 | 38 (AVM 31/MikroTik 7) | letsencrypt (lead) x2 | SPLIT, not in sample, not examined. kb_cluster_names.json calls it a RouterOS program; AVM's is an AVM program: names alone do not tie them |
| 21 | `libsafec.so` | 1,903,240 | 9 (AVM 8/TP-Link 1) | libsafec (lead) x1 | unnamed: insufficient evidence (not examined for content; name only) |
| 22 | `wps_monitor` | 1,825,396 | 5 (AVM 2/TP-Link 3) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 23 | `apstats` | 1,658,809 | 36 (AVM 26/TP-Link 10) | qca-lsdk-wlan (confirmed) x4 | NAMED at trunk: qca-lsdk-wlan |
| 24 | `athstats` | 1,602,012 | 35 (AVM 28/TP-Link 7) | qca-lsdk-wlan (confirmed) x4 | NAMED at trunk: qca-lsdk-wlan |
| 25 | `ubiformat` | 1,552,805 | 13 (AVM 2/TP-Link 11) | mtd-utils 1.5.1 (lead) x1 | unnamed: insufficient evidence (not examined for content; name only) |
| 26 | `swmdk` | 1,452,704 | 4 (AVM 2/TP-Link 2) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 27 | `ld.so` | 1,306,860 | 8 (AVM 7/TP-Link 1) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 28 | `libqmi_cci.so` | 1,167,704 | 20 (AVM 14/TP-Link 6) | libqmi_cci (lead) x2 | unnamed: insufficient evidence (not examined for content; name only) |
| 29 | `acfg_tool` | 1,164,835 | 9 (AVM 4/TP-Link 5) | qca-lsdk-wlan (confirmed) x1 | NAMED at trunk: qca-lsdk-wlan |
| 30 | `libqmi_qrtr_cci.so` | 1,125,072 | 19 (AVM 13/TP-Link 6) | libqmi_qrtr_cci (lead) x2 | unnamed: insufficient evidence (not examined for content; name only) |
| 31 | `upnpd` | 1,110,264 | 35 (AVM 33/TP-Link 2) | upnpd (lead) x4 | SPLIT/unnamed. AVM upnpd uses libavmupnp/avmipc (AVM's). TP-Link upnpd uses libupnp-style API names (UpnpSetWebServerRootDir) but Broadcom/ASUS truth shows vendor forks exist: unnamed: insufficient evidence |
| 32 | `bsd` | 997,624 | 6 (AVM 2/TP-Link 4) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 33 | `libshared.so` | 981,364 | 7 (AVM 1/TP-Link 6) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 34 | `libwifihttp.so` | 950,128 | 3 (AVM 2/TP-Link 1) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 35 | `acsd2` | 929,164 | 4 (AVM 1/TP-Link 3) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 36 | `libwlanfw_wmi.so` | 891,196 | 19 (AVM 13/TP-Link 6) | libwlanfw_wmi (lead) x2 | unnamed: insufficient evidence (not examined for content; name only) |
| 37 | `acsd` | 827,264 | 6 (AVM 2/TP-Link 4) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 38 | `libcrypt.so` | 801,976 | 24 (AVM 14/TP-Link 10) | uclibc 0.9.33.2 (confirmed) x3 | NAMED at trunk: uclibc |
| 39 | `libwpa_client.so` | 789,884 | 26 (AVM 23/TP-Link 3) | libwpa_client (lead) x1 | unnamed: insufficient evidence (not examined for content; name only) |
| 40 | `igmpd` | 780,856 | 4 (AVM 2/TP-Link 2) | igmpd (lead) x1 | unnamed: insufficient evidence (TP-Link igmp_*.c source names only) |
| 41 | `cnssdaemon` | 748,386 | 19 (AVM 13/TP-Link 6) | cnssdaemon (lead) x2 | unnamed: insufficient evidence in sample (one TP-Link image; strings /sys/kernel/debug/cnss/qmi_record, bdwlan.bin) |
| 42 | `eapd` | 735,324 | 6 (AVM 3/TP-Link 3) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 43 | `ubinfo` | 707,284 | 14 (AVM 2/TP-Link 12) | mtd-utils 1.5.1 (lead) x1 | unnamed: insufficient evidence (not examined for content; name only) |
| 44 | `libnetwork.so` | 702,220 | 3 (AVM 2/TP-Link 1) | share/aha (lead) x1 | AVM's own in AVM; not in sample for TP-Link/Lantiq: unnamed |
| 45 | `libnsl.so` | 689,244 | 17 (AVM 12/TP-Link 5) | uclibc 0.9.33.2 (confirmed) x2 | NAMED at trunk: uclibc |
| 46 | `libgcc_s.so` | 669,848 | 8 (AVM 2/TP-Link 6) | gcc (lead) x1 | GCC runtime by soname and _Unwind_* exports; no .comment, so no release. Existing lead 'gcc'; nothing to add |
| 47 | `libresolv.so` | 661,072 | 17 (AVM 12/TP-Link 5) | uclibc 0.9.33.2 (confirmed) x2 | NAMED at trunk: uclibc |
| 48 | `libhyficommon.so` | 652,786 | 9 (AVM 2/TP-Link 7) | libhyficommon (lead) x2 | unnamed: insufficient evidence (no strings at all; Hy-Fi by file name only) |
| 49 | `libbcmcrypto.so` | 647,592 | 7 (AVM 1/TP-Link 6) | not in sample | unnamed: insufficient evidence (not examined for content; name only) |
| 50 | `ubimkvol` | 641,779 | 14 (AVM 2/TP-Link 12) | mtd-utils 1.5.1 (lead) x1 | unnamed: insufficient evidence (not examined for content; name only) |

Counts over the 50: 13 already named at trunk, 6 split (one name, unrelated code), 27 unnamed: insufficient evidence, 4 other notes
(scsi_id, libgcc_s, libuser, libnetwork). Strong new names: 2 (qca-ssdk shell variant, 2 vendors; radvd, single-vendor, marked separately). Medium: 1 (AVM single-vendor attribution, an under-covering marker set).

## 4. Entries I believe are wrong in `tools/kb_cluster_names.json`

All of that file is name-only. Wrong or unsupported by content:

- `libwlan.so` "Intel/Lantiq (MaxLinear) WLAN library": 32 of its 33 images are AVM, whose `libwlan.so` (ctlmgr) is AVM's code
  (strings `wlan2.c`, `wlan_upnp.c`, `avmipc_create`, `libavm_event.so.1`).
- `ftpd` and `letsencrypt` "MikroTik RouterOS ...": 29 and 31 of the images are AVM. AVM's ftpd says "Direct comments to support@avm.de."
- `meshd` "TP-Link mesh daemon": 31 of 34 images are AVM; its `meshd` is C++ namespace `avm::` (`_ZN3avm8EventBus3getEv`).
- `ld.so` "glibc 2.26 dynamic loader": the cluster's own member list includes `ld-2.32.so`.
- `libuclibc.so` family: right, but redundant now.
- `libwlanfw_htt.so`, `libwlanfw_wmi.so`, `libdiag.so`, `libqmi_cci.so`, `libqmi_qrtr_cci.so`, `switch_cli`, `libwifihttp.so`, `wps_monitor`,
  `acsd`, `bsd`, `libshared.so`: Qualcomm / MaxLinear / Broadcom attributions from names; I found no content for them in the sample (`libdiag.so`
  and `libwlanfw_htt.so` contain only `diag_*` / `htt_*` symbol names). Keep them at "proposed".

## 5. Proposed signature entries

Schema as in `src/firmbom/data/signatures.json`. Hit counts are from `verify.py` over the 6 sample images
(`D:\firmbom-work\tmp\ag5\x\verify.py`): member files are the files with the cluster's name, hit means at least `markers_min` of the markers
are present as byte strings; spot-check is 200 random distinct executables from the sample that are not members.

### Entry 1 (strong, single-vendor): radvd, versionless build

Replaces the existing `radvd` entry's `requires_version` and adds markers; the rest is as the existing entry. The existing entry cannot name
these files (the programs print no "radvd N.N" banner), and the same name in MikroTik RouterOS is another program.

```json
{"id": "radvd", "name": "radvd", "supplier": "Lars Fenneberg", "cpe": "radvd.litech:radvd", "purl_type": "generic", "license": "BSD-3-Clause", "type": "application", "category": "network", "origin": "open-source", "patterns": ["radvd (?:version )?v?(?P<version>\\d+\\.\\d+(?:\\.\\d+)?)"], "anchors": ["radvd"], "file_hints": ["radvd"], "requires_version": false, "markers": ["Pekka Savola <pekkas@netcore.fi>", "version %s started", "radvd already running, terminating.", "/var/run/radvd.pid"], "markers_min": 2, "members": ["radvdump"], "samples": {"positive": [["radvd 2.19", "2.19"], ["radvd version 2.18", "2.18"], ["radvd 2.17.1", "2.17.1"]], "negative": ["radvd.conf", "radvd: interface eth0 not found"]}}
```

- Evidence (file: `usr/sbin/radvd`, TP-Link A7 v5, AX3000 v2, C20 v6): "Pekka Savola <pekkas@netcore.fi>", "version %s started",
  "cannot read radvd pid file, terminating: %s", "/var/run/radvd.pid".
- Hits: 3 of 4 member files, 3 images, vendors TP-Link only (the fourth is MikroTik's `nova/bin/radvd`, which has "/nova/store/radvd/prefix" and no
  Savola string, correctly not hit). Spot-check: 0 of 200. Single-vendor entry: 3 images, the minimum.
- Supplier and CPE are those already in the entry; I did not re-verify them. A release is not stated by these builds (trunk reads "1.7" next to
  the name in A7 only, as a weak lead).
- Closed-source truth: no `radvd` in `bench/closed-source/truth`; no contradiction.

### Entry 2 (strong, 2 vendors): qca-ssdk, newer shell banner

The existing entry matches the banner "Welcome to SSDK Shell version"; AX3000's `ssdk_sh` prints "Welcome to %s Shell version: %s, at %s." and stays
an `ssdk_sh` lead. Changed fields: `markers` (adds three), `markers_min` stays 2.

```json
{"id": "qca_ssdk", "name": "qca-ssdk", "supplier": "Qualcomm Atheros", "cpe": null, "purl_type": "generic", "license": "ISC", "type": "application", "category": "network", "origin": "open-source", "patterns": [], "anchors": ["Welcome to SSDK Shell version"], "file_hints": ["ssdk"], "requires_version": false, "title": "QCA switch SDK (ssdk_sh)", "near_patterns": ["^(?P<version>\\d+\\.\\d+\\.\\d+)\\n\\d{4}-\\d{2}-\\d{2}-\\d{2}:\\d{2}:\\d{2}\\n ?Welcome to SSDK Shell version: %s, at %s\\.$"], "near_window": 2, "members": ["ssdk_sh", "qca-ssdk\\.ko"], "own_identity": true, "markers": ["Welcome to SSDK Shell version", "Welcome to %s Shell version: %s, at %s.", "show ssdk configuration", "1.SSDK CONFIGURATION:", "SSDK Init OK!", "SSDK Init Fail! RV[%d]"], "markers_min": 2}
```
(`samples` of the existing entry kept unchanged when pasting.)

- Evidence: `ssdk_sh` of TP-Link AX3000 v2 (`usr/sbin/ssdk_sh`, 696,664 bytes): "show ssdk configuration", "1.SSDK CONFIGURATION:",
  "ssdk_cfg", "Welcome to %s Shell version: %s, at %s."
- Hits (7-image sample, which adds AVM 5590): 4 of 6 member files, 3 images (TP-Link A7, TP-Link AX3000, AVM 5590), vendors AVM and TP-Link. The 2 misses are the `qca-ssdk.ko` modules (no shell strings, correctly not hit). Spot-check 0 of 200.
- Gate met (2 vendors, 3 images). At trunk the AX3000 and AVM 5590 `ssdk_sh` are still leads; the A7 one is confirmed by the existing entry.
- Truth: no qca/ssdk in `bench/closed-source/truth`.

### Entry 3 (medium, single-vendor): AVM FRITZ!OS components

Single-vendor attribution of AVM's own userland, so AVM libraries and daemons stop being "libwlan", "ftpd", "upnpd", "meshd" name collisions. Single-vendor entry: it needs 3 AVM images and has them (3490, 7272, 5590).

```json
{"id": "avm_fritzos", "name": "avm-fritzos", "supplier": "AVM GmbH", "cpe": null, "purl_type": "generic", "license": "LicenseRef-proprietary", "type": "application", "category": "system", "origin": "proprietary", "patterns": [], "anchors": [], "file_hints": [], "requires_version": false, "title": "AVM FRITZ!OS userland (ctlmgr libraries, ftpd, upnpd, meshd)", "markers": ["support@avm.de", "avmipc_create", "avm_event_register", "libavmcsock.so", "AVM IDENT", "libavmcipher.so"], "markers_min": 2}
```

- Evidence: AVM `ftpd`: "Direct comments to support@avm.de.", "libavmacl2.so.0"; `upnpd`: "avmipc_create", "libavmupnp.so.2", "/etc/default/avm";
  `libuser.so`: "AVM IDENT", "libavmcipher.so.0"; `libwlan.so`: "avmipc_create", "libavm_event.so.1", "wlan2.c"; `meshd`: C++ `avm::` symbols.
- Hits (7-image sample): 36 of 126 member files, 3 images (AVM 3490, 7272, 5590), AVM only. Misses include `ftpd` (one marker only), libavm*.so (own libraries do not name themselves),
  so this entry would under-cover; a content rule by NEEDED/soname would be better and needs compose code.
  Spot-check: 14 of 200 hits, all AVM files of other names (they are AVM's too); 0 of the TP-Link/MikroTik executables.
- Truth: no AVM in `bench/closed-source/truth`; no contradiction.

### Held pattern: uClibc-ng in-file release

`uClibc-ng release release version (?P<version>\d+\.\d+\.\d+)` for the `uclibc` entry's `patterns`. Seen in 1 image (AVM 3490, in 3 copies). Gate not met.

## 6. Not named (tempting, no evidence)

- `cnssdaemon`: strings "/sys/kernel/debug/cnss/qmi_record", "bdwlan.bin", `cnss_plat_*`; consistent with Qualcomm's CNSS userspace, but one sample image and no
  copyright string: unnamed.
- `libqmi_cci.so`, `libdiag.so`, `libwlanfw_htt.so`: only `qmi_cci_*`, `diag_*`, `htt_*` symbol names.
- `thermaltool`: imports `libqca_nl80211_wrapper.so`; one sample image of one vendor.
- `libhyficommon.so`, `mem_manager.ko` ("license=Proprietary" only), `igmpd` (`igmp_*.c` source names only), `libxml.so`.
- `upnpd` (TP-Link): `UpnpSetWebServerRootDir`, "Setting the Web Server Root Directory to %s", "Error Sending Advertisements.  Exiting ...". It looks like a statically linked
  UPnP SDK, but vendor forks exist (the ASUS RT-AC68U truth records a Broadcom `libupnp.so` of its own), so I did not name it libupnp.

## 7. What was not checked

The remaining 98 images were not scanned at trunk. The 6 images above are the only content-examined ones (entries 2 and 3 were re-verified on a 7th, AVM 5590, once it completed; the table and the section 1 numbers use the first 6; the remaining queued images were not complete). `amss.bin`, `m3.bin`, the Broadcom (A2300, X90, C5400X) and Lantiq (AX50) names were not inspected for content.
