# Held-out set 3 results

## First scoring run (2026-12-14)

Truth was committed before any scan (branch bench/heldout3). Two runs, same command:
`python bench\closed-source\evaluate.py SCANS --truth bench\closed-source-heldout3\truth -v`, after
`firmbom scan <target> -o SCANS/<image> -f all`.

**main 17b1d729**, before the held-out set 2 detection round:

```
image                         recall  version falseID  vendor
linksys-mx4200           94/103   91%      87%      32    100%
mennekes-amtron-4you        0/0    0%     100%       0    100%
mennekes-amtron-pro       48/69   70%      79%      13     57%
moxa-mgate-mb3170           0/3    0%     100%       0    100%
smlight-slzb06             9/17   53%      89%       1    100%
teltonika-rut241          87/87  100%     100%     196    100%
zyxel-nas326            119/153   78%      82%      14     20%
TOTAL third-party 357/432, version errors 44, false identities 256, vendor files uncovered 7/72
```

**detect/ho2-integ**, with the held-out set 2 detection round (set 2: 291 -> 376 of 388):

```
TOTAL third-party 358/432, version errors 44, false identities 257, vendor files uncovered 7/72
```

Changes between the two runs:
- zyxel-nas326: Ext JS 4.2.2.1144 is now found.
- linksys-mx4200: qca-lsdk-wlan is replaced by qca-wifi, which is right for this QSDK router; apple-homekit-adk is
  new (see NOTES.md).

## Second run: the set 3 round (2026-12-15, detect/ho3-round 0a87fadc)

From here the set is **tuned-on**: the changes below were written against these images' misses.

```
image                         recall  version falseID  vendor
linksys-mx4200           99/103   96%      88%      33    100%
mennekes-amtron-4you        0/0    0%     100%       0    100%
mennekes-amtron-pro       53/69   77%      81%      13     57%
moxa-mgate-mb3170           0/3    0%     100%       0    100%
smlight-slzb06             9/17   53%      89%       1    100%
teltonika-rut241          87/87  100%     100%     195    100%
zyxel-nas326            146/153   95%      85%      17     20%
TOTAL third-party 394/432, version errors 45, false identities 259, vendor files uncovered 7/72
```

Cause of the 74 misses after the first run (scratchpad triage: A not unpacked, B unnamed, C lost in labelling): the
"not unpacked" Zyxel rows were Python packages whose truth paths are directories. All their files were in the
tree, so they were really B. firmbom had no way to name Python packages shipped without metadata.

- A new detector names Python packages without .dist-info/.egg-info, from their import name or the release in
  their own version module (bytecode included). This added 23 Zyxel packages.
- Web libraries in the forms these images use: minified lodash 4, the Lo-Dash 1.x banner, vue-router 3.6,
  SWFObject, HTML5 Shiv, jQuery Cookie, jquery-mousewheel, popper.js, es6-promise, BootstrapVue, is-buffer and
  Sencha Touch (13 rows).
- wireguard-linux is no longer reported from a kernel image whose release builds WireGuard in-tree.
- New false identities: configshell-fb and targetcli-fb, which the truth folds into "targetcli", and a second
  swfobject row on Zyxel.

### Known-file packs (step 2 of the detection plan): measured, no headroom

These scans ran without any pack store (FIRMBOM_PACK_DIR unset). To see what packs could add, the scanned SHA-256
of every truth file of a missed or wrong-version component was looked up in all 32 distribution packs of
D:\firmbom-work\packs\store-20261211 (Debian 11-13, Ubuntu 20.04-24.04, Alpine 3.20; every architecture).
- Set 3: 0 of 88 file hashes, across 78 components.
- Held-out set 2: 0 of 2.
The vendors built these files themselves, so hash and build-id packs cannot name them. The OpenWrt path index
ships with firmbom and is used. It does not cover these misses, because the vendors install them under their own
prefixes (`/usr/local/lib/lua/5.1/lsqlite3.so`, `/opt/ebee/usr/bin/sshpass`).

What this says: the set 2 round fixed set 2's own misses (+85) but carried over to unseen images almost not at all
(+1 of 75 misses). Recall on unseen vendor firmware is about 83%, with many version errors and false identities
still to sort into firmbom errors and truth gaps. The Teltonika false identities (196) are mostly OpenWrt packages
that the truth lists under other names or leaves out; they need a per-entry look before any conclusion.
