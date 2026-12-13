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
