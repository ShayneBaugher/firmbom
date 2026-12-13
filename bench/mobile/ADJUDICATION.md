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
