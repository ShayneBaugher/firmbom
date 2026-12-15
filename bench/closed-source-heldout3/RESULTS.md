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

What this says: the set 2 round fixed set 2's own misses (+85) but carried over to unseen images almost not at all
(+1 of 75 misses). Recall on unseen vendor firmware is about 83%, with many version errors and false identities
still to sort into firmbom errors and truth gaps. The Teltonika false identities (196) are mostly OpenWrt packages
that the truth lists under other names or leaves out; they need a per-entry look before any conclusion.
