# YARA rules

firmbom runs YARA rules over the files it analyses, beside its own signatures (`src/firmbom/data/signatures/`).
Effective limits: a file (or, for a carved image, a region) larger than 256 MiB is not matched; one input that
takes a rule file longer than 120 s is abandoned and recorded as a scan error (the scan is partial); a string's
first 256 matches are examined for a release.
A rule that matches names a component, with the release its matched strings state. Everything after detection
(composition, CPEs and PURLs, vulnerability matching, SBOM output) treats a YARA hit exactly like a signature hit.

## Where rules come from

| Source | How |
|---|---|
| Bundled | `src/firmbom/data/rules/*.yar` (shipped with firmbom) |
| Pack store | `firmbom kb add rules.yar --kind yara`, or a pack set listing `.yar` files (`firmbom kb pull`); used by every scan unless `--no-packs`; each file is rehashed per scan and skipped if it changed |
| One scan | `firmbom scan IMAGE --yara-rules FILE_OR_DIR ...` |

The rule files a scan used are listed in `info.packs.used` (kind `yara`, with their SHA-256); a file that does not
compile ran no rule and is listed in `info.packs.skipped` instead. A `--yara-rules` path that does not exist is an
error. The compiled rules are cached by the files' digests, so a rule file replaced in place is compiled again,
and each scan runs the rule set it recorded (concurrent scans in one process do not share it).

## Writing a rule

```yara
rule acmezip {
  meta:
    name = "acmezip"                       // component name (required, unless extends)
    license = "Zlib"                       // SPDX expression (default NOASSERTION)
    origin = "open-source"                 // open-source | proprietary | unknown (default unknown)
    cpe = "acme:acmezip"                   // optional: vendor:product only (firmbom builds the CPE 2.3 string)
    purl_type = "generic"                  // optional
    version = "AcmeZip v?(?P<version>\\d+\\.\\d+\\.\\d+)"  // Python regex, searched in the text around each match
    requires_version = "false"             // true: report nothing when no match states a release
  strings:
    $banner = /AcmeZip v?[0-9]+\.[0-9]+\.[0-9]+/
    $table  = "acmezip_inflate_fast"
  condition:
    $banner and $table
}
```

- The **condition** decides whether the file holds the component; any YARA feature can be used (counts,
  offsets, the `elf` and `pe` modules).
- **version**: a Python regex applied to the run of printable characters around each matched string (up to 200
  characters). Its `version` group (else group 1) is the release. Several releases in one file are each reported.
- **id**: the signature id (default `yara:<rule identifier>`).
- **extends = "<signature id>"**: the rule's matches count as hits of an existing firmbom signature, which keeps
  that signature's name, CPE, members and composition rules. Use it to add a detection to a known project.
- A rule without `name` or `extends` is a helper (for other rules' conditions) and names nothing.

## Precision

A rule is a claim that the matched bytes are the component. Before a rule ships in a pack it must pass the same
gates as a signature: no new false component on the closed-source bench and corpus C, no loss elsewhere. Rules
generated from the knowledge base (`tools/kb_yara_rules.py`) use strings that occur in few projects (at most
three; nameless rules: exactly one), and a named rule also needs one string that names the project (or one of its
packages): code a project vendors has rare strings too, but never its host's name. Rules for projects whose
strings never name them exist under the stricter nameless conditions below.

## The generated rule set

`src/firmbom/data/rules/kb-generated.yar` is generated from the fingerprint sources (the Debian, Ubuntu and other
distribution builds of about 900 open-source projects) by `tools/kb_yara_rules.py`:

```
python tools/kb_yara_rules.py extract --sources SOURCES.json --cache DEBS --work DIR --workers 2
python tools/kb_yara_rules.py build --sources SOURCES.json --work DIR --pack FP.fp -o kb-generated.yar
```

Programs (dnsmasq, busybox, openssh, ...) come from a second source list, `tools/kb_program_sources.py`: the
program packages of the projects the same seed lists name, pinned on snapshot.debian.org. `extract` reads every ELF
file of those packages; `build` takes both work directories and merges a project's libraries and programs by
release. `tools/gen_fp_projects.py --rdeps-top N` widens the library list with the N library sources most other
Debian sources depend on (popt, Berkeley DB, libbsd, ...).

OpenWrt's own components (procd, ubus, uci, netifd, odhcpd, rpcd, uhttpd, ...) are in no Debian release.
`tools/kb_openwrt_sources.py` lists them from the base and target feeds of five OpenWrt releases (19.07 to 24.10;
its `SEEDS` table names each project's binary packages, because the feed index does not say which source built a
package), and `extract` reads the `.ipk` packages. OpenWrt strips the section headers from its binaries, so for an
ELF file without them the strings are every printable run of the file except the dynamic string table (import and
library names, which every program that links a library carries). They go to `build` as a program work directory.

Each rule holds rare data strings of one project plus at least one that names the project. A project whose
strings never name it (jansson, lua) gets a rule only from strings no other known project has, with at least
twelve such strings and a match of six or half of them, and only if no other project's release satisfies it
(listed under `nameless` in the report). A project
firmbom already has a signature for (through its id, name or `data/aliases.json`) is extended, so the hit keeps that
signature's name and CPE; a name that spells two signatures gets no rule. `kb-generated.report.json` lists
the projects left out and why: too few strings, no name anchor, self-check, ambiguous identity. It also lists
projects whose releases satisfy another project's rule (`bundled_in`: a likely bundled copy, inferred from the
strings, not independently proven) and releases a rule misses (`partial`).

The self-check is per binary, as rules are matched at run time: a release holds a rule only when one of its
binaries (a shared object or program; a static archive counts as one unit, as it is linked whole) has the name
anchor and enough of the strings. Work directories extracted before binaries were recorded are checked on each
release's union of strings and listed under `self_check_unit`; re-extract them. `extract` checks every package
against its pins (size, sha1, sha256) when it reads it, caches a project's rows under a key of its pinned inputs
and the extractor version, and caches nothing for a project with a missing or altered package.

Measured on 2026-12-13 (1252 rules, 1108 identities; 23 rules for OpenWrt components) against the bench truth:
- corpora A/B: no hit named a component the file does not hold; hits outside the file's own package were bundled
  copies (expat in Python, readline in bash, glibc in static programs) or a sibling built from the same source
  (libblkid from util-linux); all 530 hits that state a release agree with the truth; the OpenWrt rules add about
  15 correct hits per OpenWrt image (procd, netifd, ubus, uci, rpcd, uhttpd, fw3, ...) and no other hit; on an
  OpenWrt 18.06 ARM image (older than any release the rules were made from) each of their 14 hits names the right
  program;
- corpus C: 0 wrong versions; bzip2, c-ares, expat, jansson, lua, nghttp2 and sqlite are found in every static
  test program; libjpeg-turbo, lz4, mbedtls, pcre2, tinycbor and zstd are not. Those programs link only a few
  functions, so the library's strings are not all there.

## The domain rule sets

`src/firmbom/data/rules/domain-NN.yar` hold hand-written rules, one file per lane of the 2026-12-13 YARA build-out:

| Files | Scope | Binary-tier rules (versioned) |
|---|---|---:|
| domain-01..20 | automotive (AUTOSAR/OSEK, SOME/IP, COVESA, CAN and diagnostics, DDS, AVB/TSN), boot/OTA/TEE, hypervisors, IVI; EVSE (OCPP, ISO 15118, V2G, metering, fieldbus); IoT (messaging, wireless stacks, RTOS, TCP/IP and crypto, storage, web, edge runtimes) | 158 (49) |
| domain-101..130 | embedded Linux userspace: network daemons, VPN, storage, media, system tools, OpenWrt/Yocto packages | 489 (168) |
| domain-201..230 | MCU/RTOS libraries (ESP-IDF components, PlatformIO libraries, Zephyr modules, vendor SDK middleware) | 20 (7) |
| domain-301..330 | release versions for existing signatures that had no version pattern (every rule `extends` one) | 216 (216) |

Rules with only source-code evidence (strings read from the project's sources at a tag, no binary checked) are
kept in `rules-candidates/domain-NN.source.yar` and are not loaded by default (146 rules, most of them MCU
libraries); pass them with `--yara-rules` to try them.

Every shipped rule passed the same gate (`yara_gate.py` of the build-out tools):
- firmbom compiles it and its meta lints (at least three strings, two literals of ten or more characters, a
  condition over at least two strings, a string that names the project unless `nameless`);
- every positive (a real binary of the project: distribution package, release asset or firmware) matches and
  the version regex states the positive's release;
- zero unexplained hits on the negative corpus (the 24,378 files of the closed-source bench images), and no hit
  on another lane's positives unless the rule lists that file in `also_in` (a real bundled copy);
- a rule whose project an existing signature already names extends that signature instead of defining a new one
  (`firmbom:signature` stays the signature's id; `test_no_two_signatures_name_one_product` enforces it).

Version regexes are applied to the printable run around each match, which a NUL ends. A release constant that
the binary stores as its own NUL-terminated string is therefore matched as a hex string that spans the NUL
bytes into its neighbour (a banner, a usage line), and the version regex reads the constant alone.

### Measured effect

- Closed-source bench (13 vendor images, `bench/closed-source`): identical to the pre-build-out baseline
  (759/759 truth rows found, 7 version errors, 12 false identities). The build-out found and fixed the three
  regressions it first caused: a versionless rule that took ownership of a file and hid the version-string
  release, and two rules that duplicated an existing signature under a new id.
- Held-out domain corpus (12 images, AGL, OpenWrt, ESP32/nRF EVSE and IoT firmware; no rule was written from
  it): on the images whose extraction was comparable in both runs, the rules added hwclock, rfkill and
  elfutils libelf (AGL Yocto images), esp32-evse, SmartEVSE, WLED, Tasmota and MicroOcpp 1.2.0 (version agrees
  with the vendor truth), and lost no component. MicroOcpp, SmartEVSE, Tasmota and WLED were also positives of
  round-1 lanes, so those four are not independent. The truth lists record packages, not every bundled
  library, so most additions have no truth row either way. The AGL x86-64 image hit the 30-minute extraction
  limit at different depths in the two runs and is not comparable.

## Exporting firmbom's signatures

`firmbom yara export -o firmbom.yar` writes the signatures that translate exactly (anchored version banners) as
YARA rules, for use with other YARA tools.
