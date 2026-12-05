# Applicability: measured results

Measured 2026-12-05 on branch `applicability`, with `--applicability=all`. Images are public test images. The
vulnerability database is the full local build of 2026-12-04 plus the `env` table.

## Images

| Image | Kernel | Kernel configuration in the image | Findings |
|---|---|---|---|
| A: OpenWrt 23.05 ath79 router | 5.15.167, MIPS | no | 8,304 |
| B: OpenWrt 18.06 Raspberry Pi 2 (IoTGoat) | 4.9.152, Arm | yes | 6,553 |
| C: Yocto Raspberry Pi 4 (Venus OS 3.85) | 5.10.110, Arm | yes | 10,721 |

## Phase 0: no behaviour change

`vulns` on image B from the branch and from its base: identical once the new `applicability` field is dropped
(6,553 findings, 4,038 not affected, each now with its step).

## Phase 1: kernel code presence without a configuration

Mechanism changed from the plan. The plan read the kernel's kallsyms table; OpenWrt release kernels have none.
Every kernel that loads modules keeps the names it exports, and so does every module, so the check uses those
(`vulns/kexports.py`, `applic/checks/kernel_exports.py`).

Ruled out by the export check:

| Image | Ruled out | Shown present | Hinted only | Undecided |
|---|---|---|---|---|
| A | 1,825 (file rule 1,175, composite rule 650) | 1,073 | 1,339 | 3,757 |
| B | 1,188 (724 + 464) | 707 | – | 3,500 incl. hints |
| C | 1,119 (756 + 363) | 4,268 | – | 3,882 incl. hints |

Oracle (images with a configuration): every export rule-out compared with the configuration check.

| Image | Also ruled out by the configuration | Export only | Of those, wrong |
|---|---|---|---|
| B | 1,179 | 9 | 0 |
| C | 1,107 | 12 | 0 |

The export-only verdicts were checked one by one: code of other architectures (s390, UML, another Arm
board), KVM, subsystems configured as modules whose module is not shipped, a file compiled only as part of a
driver that is off, and net/rfkill/core.c on image B, which upstream builds with CONFIG_RFKILL=y but OpenWrt
builds only with its own CONFIG_RFKILL_FULL (not set; the kernel holds no rfkill string).

What the first oracle run caught, and what changed because of it:

- 10 false rule-outs on image B. Causes: OpenWrt makes net/core/sock_diag.o optional (upstream it is always
  built), so "this directory always builds that object" was false there; and other architectures export the
  same names, so a name was taken as proof of the wrong file.
- Now only a name with a single definer proves a file; composite and directory rules need the whole unit
  silent; reasoning from an option that looks off is a hint, never a verdict.

Gate: zero contradictions: met. Yield of at least 30% of kernel findings on an image without a
configuration: **not met** (image A: 1,825 of 8,253 = 22%; 25% with the kernel-arch check). The check
therefore stays out of the default set and runs with `--applicability=all`.

## Phase 2: environment

| Image | kernel-arch ruled out | platform ruled out | platform unknown |
|---|---|---|---|
| A | 245 | 0 | 0 |
| B | 175 | 0 | 1 (a hardware platform) |
| C | 305 | 2 | 2 (a hardware platform, another product) |

kernel-arch verdicts name the architecture directory and the modules' machine; each is checkable at a glance.
The NVD platform conditions decide nothing on images A and B: nearly all their findings are kernel CVEs. On
image C they rule out a glib and a Python CVE the NVD lists only for Windows, and confirm two (openssh,
wpa_supplicant) listed for Linux platforms.

Gate: zero false rule-outs in a hand-checked sample. The sample was smaller than the 100 the plan asked for:
both platform rule-outs (judged from the NVD condition each step quotes, not re-read at the NVD), and 28
kernel-arch verdicts covering every architecture directory seen on images A and B. None was wrong. No yield
target was set for this phase.

## Totals with every check

| Image | Not affected before | Not affected with all checks |
|---|---|---|
| A | 0 | 2,008 |
| B | 4,038 | 4,059 |
| C | 4,283 (configuration) | 4,319 |
