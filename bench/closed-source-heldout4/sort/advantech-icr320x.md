# advantech-icr320x: sorting of firmbom's errors (held-out set 4, h4-main run)

Inputs: score.json `advantech-icr320x` (6 false identities, 16 wrong versions, 0 unsupported), firmbom
`ho2-runs\h4-main\advantech-icr320x\sbom.cdx.json`, truth `advantech-icr320x.cdx.json`/`.md`, image `x\root` (JFFS2 root).
Paths below are relative to `x\root`. Offsets are file offsets.

firmbom never reads `usr/share/license/firmware/<name>-<version>.txt` (no SBOM component or scan.json entry refers to that
directory). For every version error the "Version source" column says whether **the binary itself** states the release
or **only the licence file name** does.

| List | Item | Category | Truth entry | Evidence |
|---|---|---|---|---|
| false | json-c@- | truth-gap | (none) | json-c is statically linked into the vendor binary `usr/bin/cbox`. cbox's NEEDED list has no libjson-c, and there is no json-c .so on disk. cbox contains json-c's own code strings: `json-c aborts with error: %s` @0x7d580, `json_object_array_shrink called with negative empty_slots` @0x7d650, `_JSON_C_STRERROR_ENABLE` with the `undef_E*` strerror-override table @0x7dcb8 (these are what firmbom fingerprinted), and dynsym names `json_object_userdata_to_json_string` and `json_c_shallow_copy_default` @0x427d. The image states no version. The truth should add json-c @ not stated, file `usr/bin/cbox`. firmbom is right about the identity. |
| false | glibc@- | duplicate | glibc @ 2.35 | firmbom gives a second, unversioned glibc component (version_floor 2.4 from ELF version nodes) for `lib/libanl.so.1`, `libcrypt.so.1`, `libdl.so.2`, `libm.so.6` and others. glibc@2.35 is already matched on the same files. The scorer counts a duplicate only when the second copy has the exact version, so this unversioned copy is scored as a false identity. |
| false | libmnl@- | truth-gap | (none; LANE.md left it out) | libmnl is statically linked into `sbin/ip` and `sbin/tc`. The NEEDED lists hold only libdl.so.2 and libc.so.6, and there is no libmnl.so on disk. Both binaries carry 55 libmnl symbol names in their dynamic string table, for example `mnl_attr_nest_start` @0x463f, `mnl_nlmsg_ok` and `mnl_nlmsg_batch_current` @0x4795 in sbin/ip. The lane's note "no mnl_* code in any ELF" is wrong. The version is only in the licence file name `libmnl-1.0.5.txt`; firmbom's fingerprint gives possible versions 1.0.3 to 1.0.5. The truth should add libmnl 1.0.5 (medium confidence), files sbin/ip and sbin/tc. |
| false | kmod-lrdmwl_sdio@11.171.0.24-10.3.0.16-20160105 | duplicate | lrdmwl @ 11.171.0.24-P39-20190123 | `lrdmwl_sdio.ko` is the SDIO bus glue of the same Laird driver. Its modinfo says `depends=lrdmwl` and `description=Laird 60 Series Wireless SDIO Network Driver` @0x4334, and it is listed in the truth lrdmwl entry's files. Its own modinfo version string `version=11.171.0.24-10.3.0.16-20160105` @0x430d is what firmbom reported. kmod-lrdmwl@11.171.0.24-P39-20190123 already matched the truth entry. firmbom makes one component per .ko and does not fold a module into the module it `depends=` on. |
| false | liboath@- | duplicate | oath-toolkit @ 2.6.7 | `usr/lib/liboath.so.0.1.3` triggered YARA rule `fb_l0110_liboath` ("Liboath unknown error"). oath-toolkit@2.6.7 already matched and includes the same file. liboath is the library of oath-toolkit, and the truth does not list it as an alias. The YARA lane emits a second, unversioned component that firmbom does not merge into the signature component covering the same file. |
| false | google-authenticator-libpam@- | duplicate | google-authenticator-libpam @ 1.09 | `usr/lib/security/pam_google_authenticator.so` matched YARA rule `fb_l122_google_authenticator`, which matched only on the string "pam_google_authenticator.so". google-authenticator-libpam@1.09 (from usr/bin/google-authenticator) is already matched. These are two components with the same name: the versioned one comes from the binary and the unversioned one from the PAM module. They were not merged. |
| wrong_version | libnetfilter_conntrack@1.0.1 -> @- | version-unread | libnetfilter_conntrack 1.0.1 | **Licence file name only** (`libnetfilter_conntrack-1.0.1.txt`). The library is static in usr/sbin/conntrack. The '1.0.1' @0x12588 in conntrack is conntrack-tools' own version (it precedes "Command line interface for the connection tracking"), not the library's. |
| wrong_version | libnfnetlink@1.0.1 -> @- | version-unread | libnfnetlink 1.0.1 | **Licence file name only** (`libnfnetlink-1.0.1.txt`). The library is static in conntrack, and the binary has no libnfnetlink version string. |
| wrong_version | libnl@3.2.29 -> @- | version-unread | libnl 3.2.29 | **Licence file name only** (`libnl-3.2.29.txt`). '3.2.29' appears in none of hostapd, wpa_supplicant, iw or sbin/jool. |
| wrong_version | linux-pam@1.6.0 -> @- | version-unread | linux-pam 1.6.0 | **Licence file name only** (`Linux-PAM-1.6.0.txt`). '1.6.0' is not in libpam/libpamc/libpam_misc, unix_chkpwd, faillock or pam_unix/pam_faillock. The binaries give only a floor: the symbol version LIBPAM_MODUTIL_1.4.1. |
| wrong_version | odhcp6c@2016.02 -> @- | version-unread | odhcp6c 2016.02 | **Licence file name only** (`odhcp6c-2016.02.txt`). It is not in usr/sbin/odhcp6c. |
| wrong_version | opendoas@6.8.1 -> @- | version-unread | opendoas 6.8.1 | **Licence file name only** (`opendoas-6.8.1.txt`). It is not in usr/bin/doas. |
| wrong_version | shadow@4.15.1 -> @- | version-unread | shadow 4.15.1 | **Licence file name only** (`shadow-4.15.1.txt`). It is not in usr/bin/passwd or usr/sbin/chpasswd. |
| wrong_version | xinetd@2.3.15.4 -> @- | version-unread | xinetd 2.3.15.4 | **Binary states it.** usr/sbin/xinetd has '2.3.15.4' as a bare string @0x21fec, next to "%s started with no options compiled in.", and again in .data @0x26028. The licence file is xinetd-2.3.15.4.txt. firmbom's `xinetd` signature identified the component but has no version pattern for the bare string. |
| wrong_version | libpwquality@1.4.5 -> @- | version-unread | libpwquality 1.4.5 | **Binary states it, weakly.** `usr/lib/security/pam_pwquality.so` RUNPATH @0x6fa: `.../ltib-RBv3/rpm/RBv3/BUILD/libpwquality-1.4.5/src/.libs`. This is the only BUILD path in the image. libpwquality.so.1.0.2 itself has no version. The licence file is libpwquality-1.4.5.txt. firmbom has no libpwquality signature; it emitted the library as an unattributed soname group (confidence 0.04). |
| wrong_version | ndp-proxy@20170227 -> @- | version-unread | ndp-proxy 20170227 | **Licence file name only** (`ndp-proxy-20170227.txt`). firmbom has only an unattributed file group. |
| wrong_version | net-snmp@5.9.5.2 -> @- | version-unread | net-snmp 5.9.5.2 | **Binary states it.** `usr/lib/libnetsnmp.so.45.0.0` has '5.9.5.2' as a bare string @0x520bc, after the SHA-512 auth-type names (netsnmp_get_version). It is not in snmpd or snmpget. firmbom identified net-snmp only by the file name `snmpd`, and its net_snmp signature does not read the bare version string. |
| wrong_version | pam_script@1.1.8 -> @- | version-unread | pam_script 1.1.8 | **Licence file name only** (`pam_script-1.1.8.txt`). firmbom has only an unattributed soname group. |
| wrong_version | pam_tacplus@1.6.1 -> @- | version-unread | pam_tacplus 1.6.1 | **Licence file name only** (`pam_tacplus-1.6.1.txt`). It is not in pam_tacplus.so or libtac.so.3.1.0. firmbom has only an unattributed soname group. |
| wrong_version | totd@1.5.3 -> @- | version-unread | totd 1.5.3 | **Binary states it, plainly.** usr/sbin/totd @0x125d1: `Trick or Treat Daemon (totd) version 1.5.3`. firmbom has no totd signature; the name comes only from the unattributed file group (confidence 0.04). |
| wrong_version | wl18xx-ti-utils@1.1 -> wlconf@- | version-unread (and naming) | wl18xx-ti-utils 1.1 | **Licence file name only** (`wl18xx-ti-utils-1.1.txt`). It is not in usr/sbin/wlconf. firmbom names the unattributed file "wlconf"; the scorer matched it through the truth file list. |
| wrong_version | pam_radius@20181211 -> pam_radius_auth@- | version-unread (and naming) | pam_radius 20181211 | **Licence file name only** (`pam_radius-20181211.txt`). It is not in pam_radius_auth.so. firmbom has only the unattributed file group "pam_radius_auth". |

## Counts

| Category | false | wrong_version | Total |
|---|---|---|---|
| firmbom-error | 0 | 0 | 0 |
| truth-gap | 2 (json-c, libmnl) | 0 | 2 |
| duplicate | 4 (glibc@-, kmod-lrdmwl_sdio, liboath, google-authenticator-libpam@-) | 0 | 4 |
| naming | 0 | 0 (2 version errors also have a naming side: wlconf, pam_radius_auth) | 0 |
| version-unread | - | 16 | 16 |
| unclear | 0 | 0 | 0 |

The 16 version-unread items split by where the version is stated:
- **Licence file name only: 12.** libnetfilter_conntrack, libnfnetlink, libnl, linux-pam, odhcp6c, opendoas, shadow, ndp-proxy, pam_script, pam_tacplus, wl18xx-ti-utils (wlconf), pam_radius.
- **Binary states it: 4.** totd (plain banner), xinetd (bare string), net-snmp (bare string in libnetsnmp), libpwquality (build path in pam_pwquality.so's RUNPATH; weak).

## firmbom-error patterns that look general (most important first)

1. **firmbom ignores licence and manifest files that name `<name>-<version>`.** This image's only package list is
   `usr/share/license/firmware/*.txt`. These 39-byte files are a stand-in for a package database. Reading it, with the
   name mapped onto an already-detected component, would fix 12 of 16 version errors. The fix should not create new
   identities from it: libmnl, wireless-regdb and u-boot are listed there but are not all present or confirmed. Other
   vendors' "open-source licence" directories would hit the same gap.
2. **Unversioned duplicates are not merged into the versioned component.** glibc@- (an ELF version-node floor),
   liboath@- (YARA hit on a file that oath-toolkit@2.6.7 already covers) and google-authenticator-libpam@- (a YARA hit
   on the PAM module beside the versioned binary hit) are all cases where a second detector emits a versionless twin
   of a component already found. The scorer counts these as false identities. A post-pass should fold an unversioned
   component into a versioned one with the same name or an overlapping file set.
3. **Kernel modules become one component each.** lrdmwl_sdio.ko (`depends=lrdmwl`, same directory, same author)
   became a second driver with its own sub-module version string. Modules whose `depends=` sits in the same
   out-of-tree directory should be folded into the parent.
4. **Signatures find the component but read no version when the version is a bare string.** Examples: xinetd
   '2.3.15.4', net-snmp '5.9.5.2' in libnetsnmp, and totd's plain "version 1.5.3" banner, where firmbom has no totd
   signature at all. Bare version strings next to a component's own unique strings, and build/RUNPATH paths like
   `BUILD/<name>-<ver>/`, are readable evidence firmbom does not use.
5. **Unattributed file groups are named after the file, not the project** (wlconf for wl18xx-ti-utils,
   pam_radius_auth for pam_radius). This is a lower-priority naming gap.

Not firmbom errors: json-c (static in cbox) and libmnl (static in ip/tc) are real. Both should be added to the truth.
