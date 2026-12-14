# Adjudication log

Changes to the truth after the first scan, each on evidence from the sample. The first truth was written from the
apps' own source (dependency files at the release tag) and the evidence found by hand in the binaries; scanning
showed components that were really in the binary and that the first pass had not listed (and nothing was removed
because firmbom reported or missed it). The evidence in each line was looked up in the sample itself, not in a
scan.

- **tusky**: added `boringssl`. `lib/*/libconscrypt_jni.so` exports `CRYPTO_BUFFER_new`, `CRYPTO_BUFFER_data`,
  `CRYPTO_BUFFER_free` (BoringSSL-only API); Conscrypt links BoringSSL statically. No release is stated.
- **tusky**: added `libc++`. `lib/*/libconscrypt_jni.so` carries `std::__ndk1` symbols (`_ZNSt6__ndk15mutex4lockEv`),
  the NDK libc++ linked statically. No release is stated.
- **tusky**: `media3-exoplayer` aliases `media3-common`, and `media3-ui` 1.10.1 added. `classes.dex` defines
  `androidx/media3/exoplayer/` and `androidx/media3/ui/` classes and the constant `[AndroidXMedia3/1.10.1]` (the
  version constant lives in media3-common, which is why the release is stated once for all three).
- **aegis**: `aboutlibraries-core-android` aliases `aboutlibraries-core`. The classes are `com/mikepenz/aboutlibraries/`
  and `res/M7.json` lists `com.mikepenz:aboutlibraries-core-android 11.2.3`. `res/M7.json` also lists test-only
  libraries (robolectric 4.14.1, icu4j, hamcrest, junit ...); none has a class in the APK, so they are not rows.
- **jitsi**: added `gson`, `guava`, `kotlin-stdlib` (no release stated): `com/google/gson/` (5 classes),
  `com/google/common/` (36), `kotlin/` (105) in `classes.dex`.
- **jitsi**: added `media3-exoplayer` 1.8.0 and `media3-ui` 1.8.0: 578 and 82 classes in `classes.dex` and the
  constant `AndroidXMedia3/1.8.0`. react-native-video, not the app, pulls it in.
- **altstore**: added `curl` 7.40.0. The executable holds `libcurl 7.40.0`, `curl 7.40.0` and libcurl's
  `CURLOPT_*` error text (libcurl comes in through libimobiledevice).
- **altstore**: added `KeychainAccess`. `Frameworks/AltStoreCore.framework/AltStoreCore` has 22 distinct
  `14KeychainAccess...` Swift symbols; the SwiftPM pin in the repository belongs to AltServer, so no release.
- **saber**: added `icu` 78 (`icudt78l` data header in libflutter.so and libpdfium.so), `libpng` 1.6.58 and `zlib`
  1.3.1 (libflutter.so error strings with the release literals), `zlib` without a release (libpdfium.so),
  `expat` (XML_GetBuffer error text), `freetype` (FT_Init_FreeType, FREETYPE_PROPERTIES in libpdfium.so),
  `libjpeg-turbo` (the JPEG library string `6b  27-Mar-1998` is the API version libjpeg-turbo keeps, not its
  release; so no release), `rust-std` (`/rustc/8bab26f4.../library/` paths), `flutter_embedding` (the
  `io/flutter/embedding` classes) and `sbn` as the app's own package (a pubspec path dependency).
- **saber**: `flutter` and `flutter_localizations` are not Dart rows; they are the Flutter SDK, found as
  `flutter-engine`.
- **sidestore**: `com.SideStore.SideStore.SideBackup`'s file is `SideBackup.ipa` (an IPA inside the IPA), not `.app`.
- **sidestore**: added `boringssl` (swift-crypto vendors it: 135 `CryptoBoringSSL_*` symbols and the
  `swift-crypto_CCryptoBoringSSL.bundle`) and `rust-std` (`/rustc/<commit>/library/` paths), `CodeSignKit` and
  `GSACryptoKit` (Swift modules in the executable; Package.resolved pins them by revision, so no release).
- **delta**: `snes9x` and `genesis-plus-gx` are `detectable=false`. The executable holds one string each
  (`Snes9x`, `GPGX`): present, but not enough to name the component.
- **delta**: `ZIPFoundation` states `0.9.11` with `0.9.15` as an accepted alternative. Podfile.lock pins 0.9.11 and
  Package.resolved 0.9.15 (DeltaCore); which one is linked cannot be told from the binary.
- **livecontainer**: vendor rows added for the app's own nested bundles (`com.SideStore.SideStore`,
  `AltStoreCore`, `TweakLoader`, `TestJITLess`, `SideBackup`); third-party rows added for the SwiftPM packages
  inside `SideStoreApp.framework` (`MarkdownKit`, `Nuke`, `Starscream`, `ZIPFoundation`: their Swift modules and
  resource bundles) and for `ZSign` (`Frameworks/ZSign.dylib`, the repository's vendored zsign; its 1.0.0 is
  Xcode's default dylib version, not zsign's release).
- **livecontainer**: `KeychainAccess` and `SemanticVersion` are SwiftPM product frameworks
  (`KeychainAccess_2B8FF55066FFBF8C_PackageProduct.framework`); their `Info.plist` version is the SideStore app's
  `0.6.4-20260714.406+ddf08f58`, so they have no release.

## Independent audit (round 2)

Re-derived without looking at firmbom's output: openvpn, aegis (Android), livecontainer, delta (iOS), and the
jitsi rows a first scan then pointed at. Sources at the release tags (`libs.versions.toml`, `app/build.gradle`,
`.gitmodules`, `Podfile.lock`) plus the binary (`META-INF/*.version`, classes *defined* in `classes*.dex`, Mach-O
symbols and strings, cargo registry paths). Every row below is new; none was removed and no version was changed.
Checked and left alone: openvpn `lz4` 1.9.4 (submodule 5ff8396 = tag v1.9.4), all 90 cargo rows of livecontainer
(each registry path is in a Mach-O), OpenSSL 3.3.3 / 3.6.2 banners, aegis `dagger-lint-aar`/`viewbinding`
(META-INF files), ElleKit (already the `CydiaSubstrate` row: its Info.plist is `libellekit.dylib`).
Looked for and not found, so not rows: openvpn `fmt` (linked in CMake, but no `fmt::` symbol or message text in any
`libovpn3.so`), livecontainer `fishhook` (submodule, but no `rebind_symbols`).

- **openvpn**: added `annotation` 1.10.0 (declared in `libs.versions.toml`; 80 `androidx/annotation/*` classes
  defined, no META-INF file), `collection` (`androidx/collection/ArrayMap`, `ScatterMap`, `LruCache` ... defined),
  `core-runtime` (17 `androidx/arch/core/*` classes; `META-INF/androidx.arch.core_core-runtime.version` exists but
  holds a Gradle error text, `task ':arch:core:core-runtime:writeVersionFile' property 'version'`, not a release),
  `concurrent-futures` (20 classes), `resourceinspection-annotation` (3), `listenablefuture`
  (`com/google/common/util/concurrent/ListenableFuture`), `annotations` (org.jetbrains: 30 `org/jetbrains/annotations`
  + 27 `org/intellij/lang/annotations` classes), `jspecify` (4), `error_prone_annotations` (26). All
  `version_detectable=false`.
- **aegis**: added `collection`, `core-runtime` (same Gradle-error META-INF file), `concurrent-futures` (13 classes),
  `kotlinx-collections-immutable` (38 `kotlinx/collections/immutable` classes defined).
- **livecontainer**: added `AltSign` (301 `$s7AltSign...` symbols in `SideStoreApp.framework/SideStore`, the ALT*
  classes in `AltStoreCore`) and `litehook` (`.gitmodules`; `__litehook_apply_global_rebind` and 24 more litehook
  symbols in `LiveContainerShared`). `minimuxer` (SideStore's own Rust crate, 91 mentions) was not added.
- **delta**: added `GLideN64` (10 strings in the executable, `[GLideN64]: error - unknown ucode!!!`; N64DeltaCore
  ships `GLideN64.ini`) and `vba-m` (`VBA-M: GameID in ROM is: %@`; GBADeltaCore in `Podfile.lock`).
- **jitsi**: added `aom` (`aom_codec_enc_init`, `aom_codec_enc_config_default`, "Film grain test vectors" in
  `libjingle_peerconnection_so.so`), `libsrtp` ("libsrtp log handler, err=", "crypto kernel" in the same file) and
  `google-glog` (`Check failed: log && log == log->self()` in `libjsi.so` and `libreactnative.so`). A scan reported
  them; the strings above were then found in the files, so they are real and the first truth had missed them.
- **jitsi `lz4`** stays out of the truth: the libraries have no `LZ4_` string or symbol, so there is no evidence it is
  present (a false identity, see README).
- **aegis**: the four rows added above carry the releases that the app's own AboutLibraries data (`res/M7.json`) states: collection (collection-jvm) 1.4.2, concurrent-futures 1.1.0, core-runtime 2.2.0, kotlinx-collections-immutable 0.3.7.
- **jitsi**: added `concurrent-futures` (androidx/concurrent/futures classes defined in classes.dex; a scan reported it, the classes are there).
