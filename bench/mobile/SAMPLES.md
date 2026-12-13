# Samples

Nine open-source apps, every one a public release. The binaries are not in the repository: `python
bench/mobile/fetch.py DEST` downloads each from the URL in `corpus.json` and checks the SHA-256 below.

| app | kind | file | size | sha256 | source at the release |
|---|---|---|---:|---|---|
| tusky | android | `com.keylesspalace.tusky_145.apk` | 22491280 | `8154cabe67374f2e1f477fc4de8a44bbefe3cafdfa1b05495a6a9f762c6efd7d` | https://codeberg.org/tusky/Tusky tag v33.1 |
| openvpn | android | `de.blinkt.openvpn_225.apk` | 39458110 | `6d2d6dc8b84bd3c6628427d8dee5139eb48bd729d4a97442b441187e9899f698` | https://github.com/schwabe/ics-openvpn tag v0.7.69 |
| saber | android | `com.adilhanney.saber_1370103.apk` | 42034634 | `bfda6d5a75d54418b2fce0c7124dcacaaa0241f9fae862c81f5e574a806f8745` | https://github.com/saber-notes/saber tag v1.37.1 |
| aegis | android | `com.beemdevelopment.aegis_82.apk` | 6869856 | `0eecec45de0da3ff1358004b51e2960d9178551643a6ed44f6496ea9ec999c19` | https://github.com/beemdevelopment/Aegis tag v3.4.3 |
| jitsi | android | `org.jitsi.meet_26050004.apk` | 23778479 | `ca02ce307bd5ef1c2bd6aa1891039173e0eb5653f4303c43ef588b1c03458267` | https://github.com/jitsi/jitsi-meet commit e0283162fc03b3c1ffdde0556ca19e3c9ff2988c |
| sidestore | ios | `SideStore.ipa` | 27770821 | `e334f86e6ceeab2e0d886c07611246533f474bb18838cf13ebc09ed1f0d622b5` | https://github.com/SideStore/SideStore tag 0.7.0-alpha |
| altstore | ios | `AltStore_Classic_Notarized_2_3.ipa` | 40616419 | `3cffaf3045f34a6728f51f1462fa14de7555130a4342c62837604563bdabef34` | https://github.com/rileytestut/AltStore tag v2.3 |
| delta | ios | `Delta_1_5.ipa` | 47114236 | `5768b4e1991de9ad102d417111af4a3484f6572c5e0a6bce44ce94537dd7fe63` | https://github.com/rileytestut/Delta tag v1.5 |
| livecontainer | ios | `LiveContainer+SideStore.ipa` | 35403538 | `97dc0fd2202fd4460efcab389943b8d5fdbb4988efff76b116b92b84a4662425` | https://github.com/LiveContainer/LiveContainer tag 3.8.0 |

Notes

- The Android APKs are F-Droid's reproducible rebuilds (F-Droid signature), not the upstream project's own
  signed release. `saber` and `jitsi` are the x86_64 ABI splits F-Droid publishes under the highest version code,
  the other three carry all four ABIs.
- The iOS IPAs are the projects' own GitHub release assets (AltStore, Delta, LiveContainer, SideStore are
  distributed for sideloading, so they are not FairPlay-encrypted: `LC_ENCRYPTION_INFO` cryptid is 0).
  An App Store IPA is encrypted per account and cannot be a sample here.
- No macOS `.app` bundle is in this bench: the iOS side already has four real IPAs with frameworks, static
  CocoaPods and SwiftPM packages, Rust crates and nested bundles.
- Source references are the release tag (or, for Jitsi, the commit F-Droid's metadata builds). Where a tag
  could not be fetched the entry says so in the spec's `source` field.
