# Knowledge packs

A knowledge pack is a file of facts a scan looks up: which package installed a file with this hash, which
project a set of features belongs to, which compiled functions come from which release. Packs are data, not
code. A scan without packs works; packs make it name more, and more exactly.

## Kinds

| Kind | Format | What a scan asks it | Loaded by default |
|---|---|---|---|
| `known-files` | `firmbom-kb/2` (SQLite `.kb`) or `firmbom-known-files/1` (JSON) | the SHA-256, build ID and symlinks of each file: the package name, version and distribution that installed exactly these bytes | yes |
| `fingerprints` | `firmbom-fp/2` (SQLite `.fp`) or JSON | the strings and symbols of a binary: which upstream project it is built from | bundled core only (store packs: `--fingerprint-pack`) |
| `code` | `firmbom-code-pack/1` | normalised function hashes of a stripped or static binary | no (listed as skipped) |
| `patch` | `firmbom-patch-pack/1` | whether a CVE's fix is compiled into a function | no |
| `openwrt-index` | `firmbom-openwrt-index/1` | file lists of OpenWrt packages | no |
| `sdk` | `firmbom-sdk-map/1` | vendor SDK path and name patterns | no |

## The store

`firmbom kb pull <pack set>` installs packs into the store (`FIRMBOM_PACK_DIR`, else `%LOCALAPPDATA%\firmbom\packs`
on Windows, `~/.local/share/firmbom/packs` elsewhere). The store index `store.json` lists name, kind, version,
SHA-256, size, distribution and source of every pack; it holds no machine path and no time, so the same packs
give the same index. The pack set the store came from is kept in `.pulled-from` for `kb pull --update`.

```
firmbom kb pull https://example.org/firmbom-kb/packset.json --pubkey kb-signing.pub [--only debian- ubuntu-]
firmbom kb list
firmbom kb verify
firmbom kb add my-vendor.kb --kind known-files     # a pack built locally
firmbom kb pull --update --pubkey kb-signing.pub
```

A pack set (`firmbom-packset/1`) is written by `tools/make_packset.py DIR -o packset.json [--sign-key PEM]`. It
depends only on the packs' names and bytes. Signing writes `packset.json.sig` (`ed25519 <hex>` over the manifest's
bytes). With `--pubkey`, `kb pull` refuses a manifest whose signature is missing or does not verify, and installs
nothing. Without it the result says `unsigned: not verified`.

## How a scan chooses packs

- **Database packs (`.kb`) are asked by key, whatever the image's os-release says.** A pack that explains none of
  the image's files costs one indexed query and names nothing. This is what lets packs work on vendor firmware
  that carries no os-release, or a wrong one.
- **JSON packs** are loaded whole, so they are loaded only when they describe the image: the same namespace and
  release as the image's os-release, and an architecture the image's ELF files have. The others are listed as
  skipped with the reason.
- **A file whose bytes several distributions ship** (Debian and Ubuntu, Debian and Raspbian) is resolved to the
  namespace that explains most of the image's other hash-matched files, when that namespace has at least 60% of
  them (`firmbom:namespace_basis`). Otherwise the component is named by package name only, with
  `firmbom:namespace_candidates` and `firmbom:possible_versions`; no distribution or release is guessed.
- **A file whose bytes two different packages ship** names neither.
- `--no-packs` turns the store off; `--known-files FILE ...` adds packs for one scan.

Every scan records in `info.packs` each pack used (name, kind, version, SHA-256, how it was selected and how many
of the image's keys it found) and each pack skipped, with the reason.

## Building the exact layer

`tools/build_kb_all.py --root DIR` builds every target in `tools/kb_targets.json` into `DIR/packs/<name>.kb`, one
after another, from the distributions' own package archives (`firmbom.knowledge.distro_pool`). The per-target state in
`DIR/state/<name>` makes a rerun resume: packages already read are not fetched again. `--retry-failed` rebuilds
only the targets whose last run failed, stopped, or had downloads rejected. Every package is checked by the hash
chain `Release` -> index -> package (`InRelease`, else `Release`); the OpenPGP signature on `Release` is not checked
yet, and each target's manifest says so. `tools/kb_check.py --root DIR` lists each target's acceptance: pack present
and readable, packages and rows, downloads failed or rejected (a target is accepted under 0.1%).

| Source | Target fields | Notes |
|---|---|---|
| Debian, Ubuntu | `distro`, `release` (code name), `arch`; `archive: true` for releases moved to `archive.debian.org` | security and updates pockets included |
| Raspbian | `distro: raspbian`, `release`, `arch: armhf` | an ARMv6 rebuild: its hashes are not Debian's |
| Alpine | `release` (`3.22`), `arch` | `main` and `community` |
| OpenWrt | `release` (point release), `arch` (package architecture), `target`; `feeds: []` reads only the target feed | a point release's target feed (kernel, kmods, base) is frozen; the package feeds roll per branch |
| Entware | `distro: entware`, `release: rolling`, `arch` (feed directory, e.g. `mipselsf-k3.4`) | one rolling feed per architecture |

Building some targets only:

```
python tools/build_kb_all.py --root D:\kb --only debian-bookworm- raspbian-
```

A private pack from your own package archive or firmware: `firmbom kb build <packages or tree> -o mine.json`, then
`firmbom kb convert mine.json -o mine.kb` and `firmbom kb add mine.kb --kind known-files`.

## Measuring

Pack-dependent scores are recorded three ways: packs off, packs on, and leave-release-out (the store without the
image's own distribution release), so a pack is credited only for what it adds beyond the image it was built from.
Items whose exact files are in a pack are reported in a separate "exact-known" column.

## Source terms

Before any pack is published, each source's terms for bulk download and for redistributing derived data
(package names, versions, file hashes) are read and recorded here. First reading, 2026-12-12, of the public policy
pages only (not legal advice; packs are built and used locally until this is settled). **No page read states a
rule on redistributing file hashes or package name/version tables, either way.**

| Source | Pages read | Bulk / automated download | Derived data | Open points |
|---|---|---|---|---|
| Debian | debian.org/mirror, mirror/ftpmirror, legal, deb.debian.org, distrib/archive | rules address mirror operators only (ftpsync, a nearby mirror); no rate limit or User-Agent rule for clients | nothing stated | trademark page not read ("Debian" is an SPI trademark) |
| snapshot.debian.org | front page and news | no written policy; news mentions HTTP-layer rate limiting | nothing stated | machine API not read; file identities are SHA-1 |
| Ubuntu | canonical.com/legal/intellectual-property-policy, /terms | nothing on automated download in what was read | unmodified redistribution allowed; trademark use in product names needs written permission; hashes not addressed | page text partly read through a summary: re-read before relying on it |
| Launchpad | Launchpad policies page (migrated doc) | scripts allowed if identified in the User-Agent; may throttle frequent requesters | bug data reusable with attribution; hashes not addressed | API docs not reachable (login); the builder sends User-Agent `firmbom-kb-builder` and pauses 1 s between API calls |
| Raspbian | raspbian.org, RaspbianMirrors | mirror-operator rules only | nothing stated | not affiliated with the Raspberry Pi Foundation |
| Alpine | alpinelinux.org, mirrors.alpinelinux.org (partly) | nothing in the part read | nothing stated | rest of the mirror page unread |
| OpenWrt | downloads.openwrt.org (openwrt.org blocked the fetch) | nothing stated | nothing stated | openwrt.org policy pages unread |
| Entware | bin.entware.net, Readme, GitHub repo | nothing stated | nothing stated | repository licence files unread |

Before publishing: ask the projects directly (or their legal contacts) about redistributing hash tables, and read
the open points above.
