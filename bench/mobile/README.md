# Mobile app bench (Android APK, iOS IPA)

Nine open-source apps, each assessed by hand into a "truth" SBOM, and a scorer that compares a firmbom scan with
it. The apps are real releases (see `SAMPLES.md` for URL, SHA-256 and the source tag); the binaries are not in the
repository (`fetch.py DEST` downloads them and checks the hashes).

| app | what | kind |
|---|---|---|
| tusky | Tusky 33.1, Mastodon client | Android, Kotlin, AndroidX, R8-minified, OkHttp/Retrofit/Glide, Conscrypt (native) |
| aegis | Aegis Authenticator 3.4.3 | Android, Java, AndroidX, un-minified libraries, AboutLibraries data |
| openvpn | OpenVPN for Android 0.7.69 | Android, native OpenVPN 2 and OpenVPN 3 cores with static OpenSSL 4.1, LZ4, LZO, asio, 4 ABIs |
| saber | Saber 1.37.1 | Android, Flutter (Dart AOT snapshot, engine, Rust crates, PDFium) |
| jitsi | Jitsi Meet 26.5.0 | Android, React Native (plain Metro bundle), WebRTC, Fresco, media3 |
| sidestore | SideStore 0.7.0-alpha | iOS, SwiftPM packages and Rust crates linked statically, OpenSSL framework |
| altstore | AltStore 2.3 | iOS, CocoaPods framework, Rust crates, libcurl, provisioning profile |
| delta | Delta 1.5 | iOS, CocoaPods linked statically (class-name evidence only), emulator cores |
| livecontainer | LiveContainer 3.8.0 | iOS, bundles inside bundles, SwiftPM product frameworks, two OpenSSL releases |

## Files

- `corpus.json`, `fetch.py DEST` - the download list and downloader. `SAMPLES.md` - provenance of every sample.
- `specs/<app>.json` - what the assessor wrote: the primary component (package or bundle id and version), the
  dependency versions from the app's own source at the release tag, each with the evidence found in the binary
  (`basis`, and `checks` that `mktruth.py` verifies against the sample before it writes anything).
- `mktruth.py SAMPLES_DIR` - writes `truth/<app>.cdx.json` from the specs. It adds the rows that are read from
  the binary itself: `META-INF/<group>_<artifact>.version` files (AndroidX, Material, Dagger, kotlinx), Cargo
  registry paths (crate and release), and Dart `package:` URIs (versions from the app's `pubspec.lock`, stored in
  `sources/`). `sources/` holds only derived data, no upstream files.
- `truth/<app>.cdx.json` - the truth, CycloneDX with `truth:` properties, the same as `bench/closed-source`:
  `class` (`vendor` = the app itself and its own extensions and frameworks, `third-party`), `files`,
  `version_basis`, `confidence`, `aliases`, `version_alternatives`, `detectable=false` (present, but nothing in
  the binary shows it) and `version_detectable=false` (the release is only in the source, not in the binary).
- `evaluate.py SCANS_DIR [-v]` - `bench/closed-source/evaluate.py` unchanged, with this directory's `truth/` as
  the default. SCANS_DIR holds `<app>/sbom.cdx.json` per app.
- `ADJUDICATION.md` - every change made to the truth after the first scan, with the evidence for it.

## What is scored

- **recall**: third-party components of the truth (those with `detectable` true) that firmbom names.
- **version**: of those with a release, the share where firmbom states the truth's release. Rows marked
  `version_detectable=false` need no release (stating a wrong one is still an error).
- **false IDs**: components firmbom reports that are in neither the third-party nor the vendor truth.
- **vendor**: the share of the app's own files (the application, its extensions and frameworks) that some
  component lists.

## Truth rules

The truth is what a reviewer can establish from the sample: a dependency is a row when the source at the tag
declares it and the binary shows it (class package in `classes.dex`, a native library, a version file, a symbol
or string, a Swift module name in the executable, a class prefix). A declared dependency with no trace in the
binary (R8 removed or renamed everything) is a row marked `detectable=false`; it is not required and not an error
when found. The release comes from the source (`libs.versions.toml`, `build.gradle`, `Podfile.lock`,
`Package.resolved`, `pubspec.lock`) and is marked `version_detectable=false` when the binary does not state it.
Truth changes only with evidence from the binary, never because a scan said so (`ADJUDICATION.md`).

The assessor and the author of the firmbom changes are the same agent, so the scores measure agreement with a
careful assessment, not an independent audit; the truth was written before the first scan and each later change
is logged.

## Results

Scored on the truth as it stands (truth rows added after the first scan are listed in `ADJUDICATION.md`; "before"
is the code at the start of this round, re-scored on that truth). Recall counts third-party rows firmbom names;
"ver" is the share of its matched components with a release whose release is exact; FP is false identities.

| app | before | after |
|---|---|---|
| aegis | 78/85 (92%), ver 91%, FP 1 | 85/85 (100%), ver 100%, FP 0 |
| altstore | 60/63 (95%), ver 98%, FP 0 | 63/63 (100%), ver 100%, FP 0 |
| delta | 2/20 (10%), ver 100%, FP 1 | 20/20 (100%), ver 100%, FP 0 |
| jitsi | 79/83 (95%), ver 100%, FP 3 | 83/83 (100%), ver 100%, FP 1 |
| livecontainer | 95/101 (94%), ver 97%, FP 4 | 101/101 (100%), ver 100%, FP 0 |
| openvpn | 65/69 (94%), ver 98%, FP 2 | 67/69 (97%), ver 100%, FP 0 |
| saber | 90/232 (39%), ver 99%, FP 1 (the original code crashed: see below) | 232/232 (100%), ver 100%, FP 0 |
| sidestore | 73/85 (86%), ver 99%, FP 0 | 85/85 (100%), ver 100%, FP 0 |
| tusky | 107/112 (96%), ver 100%, FP 2 | 112/112 (100%), ver 100%, FP 0 |
| **total** | **649/850, 14 version errors, 14 false identities** | **848/850, 1 version error, 1 false identity** |

Left over: `asio` and `openvpn3` in OpenVPN's `libovpn3.so` (their C++ symbols are in the file but neither in the dynamic symbol table nor
reached by the string markers); `lz4` in Jitsi (a "likely" tier sighting from partial code
matching, with no `LZ4_` string or symbol in the file); `libjpeg` 6b in Saber (the JPEG API version string
that libjpeg-turbo keeps; the truth gives no release because the binary states none).

Saber's first scan did not finish: `compose._drop_other_projects_literals` raised `AttributeError` on a literal
that an earlier step had already withdrawn (fixed in this round); the "before" row is the scan with that one fix.

The truth was written, and the firmbom changes made, by the same agent: the scores show agreement with a careful
assessment of nine apps, not a held-out measurement. Every Android APK here is a build F-Droid made, and every
app is open source; a proprietary or protected (FairPlay, DexGuard, Hermes bytecode) app would show other gaps.

## Not covered

- Xamarin / .NET MAUI (`assemblies.blob`) and React Native npm package names: no sample had them (the Jitsi bundle
  is plain Metro JavaScript and names no packages).
- Compact DEX in vdex/OAT is read by `extract/handlers/cdex.py` (string pool, type ids and class names; code items are
  not decoded). A real vdex with compact dex was not found: the handler is tested on synthetic files only, built
  from the layout in AOSP's `compact_dex_file.h` and vdexExtractor's reader (`data_off` is relative to the file).
- No Xamarin / .NET MAUI or Unity sample was added.

## Round 2: independent audit

A second pass re-derived the dependencies of openvpn, aegis, livecontainer and delta from the source at the tag and
the binary, before looking at any scan (`ADJUDICATION.md`, "Independent audit"). It found 21 real components missing
from the truth (openvpn 9, aegis 4, livecontainer 2, delta 2, jitsi 4 once a scan pointed at them; all present in
the binary, none removed or re-versioned); four aegis rows carry the release the app's own AboutLibraries data states.

| code and truth | recall | version errors | false identities |
|---|---|---|---|
| main at d05f4df5, the truth as the first round left it | 849/850 | 3 | 9 |
| main at d05f4df5, audited truth | 849/867 (97.9%) | 3 | 9 |
| after this round's fixes, audited truth | 870/871 (99.9%) | 1 | 6 |

(The first-round table above, 848/850 with 1 and 1, did not hold on main at d05f4df5: later signature waves added
the `libpsl`, `libusbmuxd`, `libunwind`, `aom`, `libsrtp` and `google-glog` sightings, and the OpenVPN release was read
from message text.)

Fixes: header-only C++ libraries (asio, OpenVPN 3's `openvpn::ClientAPI`) are found by the namespace of their weak
symbols (`elf_facts["cxx_namespaces"]`, signature field `namespaces`); the OpenVPN YARA rule read a release from
"requires OpenVPN 1.5 or higher" and "OpenVPN 2.8 will remove" (it now needs the banner shape
`OpenVPN 2.x <triplet> [`); `java_packages.json` gained androidx.collection, arch.core, concurrent.futures,
resourceinspection and annotation, JetBrains annotations, jspecify, error-prone and kotlinx-collections-immutable;
signatures for litehook, GLideN64, VBA-M and AltSign's Swift module.

Left: `lz4` in Jitsi (the code matcher counts `LZ4_compress_destSize`, `_fast_extState` and `_fast_extState_fastReset`
as three functions although they share one inner loop; the library files hold no `LZ4_` string or symbol), `libpsl` in
Tusky, Jitsi and OpenVPN (the YARA rule matches OkHttp's public-suffix data, not the library), `libusbmuxd` in
SideStore (its rule hits `/var/run/usbmuxd` text of the Rust `idevice` crate), `libunwind` in Saber (a weak generic
string rule), `libjpeg-turbo` 6b in Saber, and `listenablefuture` in OpenVPN (one stub class, below MIN_CLASSES).
