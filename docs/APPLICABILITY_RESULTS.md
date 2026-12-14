# Applicability: measured results

Measured 2026-12-05 on branch `applicability`, with `--applicability=all`. After these measurements the owner
put kernel-exports, kernel-arch and build-features in the default set (`standard`) although their yield
gates were missed: none made a false rule-out in the comparisons below. Images are public test images. The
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
(`vulns/kernel/kexports.py`, `applic/checks/kernel_exports.py`).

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
configuration: **not met** (image A: 1,825 of 8,253 = 22%; 25% with the kernel-arch check). By the plan's rule the check
would stay out of the default set; the owner decided to include it (see the top of this file).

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

## Phase 3: userland code presence

Check A (vulnerable functions against a binary's symbols) was not built. The advisories that publish
function names are the Go and RustSec ones, and none of the three images has a finding in those ecosystems
(sources of their non-kernel findings: NVD on A and B; npm, NVD and PyPI on C). For C libraries no feed
publishes functions. By the plan's stop rule this is recorded as a miss; the fact detectors it would need
(imported symbols per ELF) were not added either.

Check B (compiled-in features) is built for the one family whose feature list firmbom already reads:
BusyBox applets, with 19 reviewed rules.

| Image | BusyBox findings | Ruled out | Shown present | No rule |
|---|---|---|---|---|
| A | 7 | 1 (wget applet absent) | 5 | 1 |
| B | 18 | 4 (wget x3, hush) | 12 | 2 |
| C | 7 | 2 (wget and tar applets absent) | 4 | 1 |

Gate (zero contradictions against build records; 5% of userland findings): the yield is 2% and 3% of
non-kernel findings on A and B and well under 1% on C, under the gate. No image carries Yocto or Buildroot CVE records for BusyBox
to compare against, so the oracle part was not run; each verdict rests on the applet table of the binary and
a reviewed rule that quotes the advisory. The owner decided to include it in the default set all the same.

## Phase 4: shipped configuration

Readers for sshd_config, dnsmasq.conf and OpenWrt UCI; 7 reviewed rules (3 OpenSSH, 4 dnsmasq). Verdicts of
this layer are "not affected as configured": recorded, and counted only with `--trust-configured`.

| Image | Configuration files read | Marked off as configured | Shown on | Unknown |
|---|---|---|---|---|
| A | dnsmasq.conf, 7 UCI files | 0 (its dnsmasq 2.90 has none of the CVEs) | 0 | 0 |
| B | dnsmasq.conf, 14 UCI files | 4 (dnsmasq DNSSEC CVEs; DNSSEC is not set) | 0 | 0 |
| C | sshd_config, dnsmasq.conf | 0 | 1 (CVE-2024-6387: sshd's grace timer is at its default) | 0 |

Gate: every rule has a reviewer and a test fixture: met (the reviewer is the author of the rules file; each
rule quotes the advisory text it rests on; `test_rules_file_is_well_formed` enforces the fields).

## Phase 5: reachability signals

| Image | Services found | Non-kernel findings with a signal | In a component started at boot |
|---|---|---|---|
| A | 12 (procd) | 41 of 51 (80%) | 10 |
| B | 11 (procd, inittab) | 130 of 151 (86%) | 54 |
| C | 15 (SysV, inittab) | 710 of 965 (73%) | 36 |

Gate (signals for at least 80% of findings in packaged components): met on A and B, not on C. Half of
image C's non-kernel findings are in npm packages, which nothing links and no service runs directly; and its
operating system is known to start services through daemontools run directories, which the detector does not
read (not checked on this image).

## Totals with every check

| Image | Not affected before | Not affected with all checks |
|---|---|---|
| A | 0 | 2,009 |
| B | 4,038 | 4,063 |
| C | 4,283 (configuration) | 4,321 |
