# Known-file databases, packs and build IDs

Identities by exact content: see also [KNOWLEDGE_PACKS.md](KNOWLEDGE_PACKS.md) for pack kinds and how a scan chooses packs.

*Moved from the README on 2026-12-13; the README links here.*

## Known-file database

Many binaries state no release of their own: nothing inside libX11 or libpam says which version it is. A
package database does, for the exact bytes it installed, and so does a package file for its payload.
`firmbom kb build` learns those pairs from images that have their package database, or from a directory of
package files (an apt cache, one pool directory); `scan --known-files` gives the same identity to the same bytes in an image
that has none (a product image stripped of `/var/lib/dpkg`, a library copied out of its distribution):

```
firmbom kb build base-image.tar -o known-files.json        # sha256 of each package-owned binary -> package, version
firmbom kb build another.img -o known-files.json --append
firmbom kb build /var/cache/apt/archives -o known-files.json --append   # package files
firmbom scan product.img --known-files known-files.json
```

A directory holding only `.deb`/`.ipk` files is read directly, package by package; any other input (an image,
a tree with subdirectories, `.rpm` files) is scanned like a firmware image, which is much slower.

The match is on content alone, so it is exact or absent: a rebuilt or patched binary has another hash and is
left to the other detectors. Programs, libraries and scripts (with interpreted modules) are recorded; data and
configuration are not. Content that several packages or releases install is kept with all its candidates and
resolved per file: by the name the file is installed under, then by the file's modification time (each
package build stamps its files with its own release date, which tar archives and extracted trees keep; such
components carry `firmbom:release_basis`), then by the release at which the same source package is identified
exactly elsewhere in the image. When the tree keeps build stamps (many distinct file times over more than a
day) and none of a component's files carries the stamp of the release its bytes name, the files come from a
build the database does not record: the package is named without a version and `firmbom:recorded_versions`
lists what the database knows. A package known by hash owns exactly the files recorded for it; it never takes
unlisted binaries of the same name, or their versions. When the bytes in the image exist unchanged in several
releases and nothing else in the image decides, the component is named without a version and
`firmbom:possible_versions` lists every candidate (the list is never shortened; the matcher abstains on long
lists); no release is guessed. A component's evidence names the database key that matched each file
(`firmbom:known_file_keys`: `sha256` for content, `build-id` for an ELF build ID, `link` for a symlink a package
installs) and, apart from it, the file's measured hash. The database is plain JSON (`firmbom-known-files/1`).

### Packs

A JSON database is loaded whole; a distribution suite is tens of megabytes of it. `firmbom kb convert` writes the
same records to an indexed SQLite pack (`.kb`, `firmbom-kb/2`), about a quarter of the size, and a scan asks a pack
only for the hashes, build IDs and symlinks of the image in front of it. `--known-files` takes JSON databases and
packs in any mix; the answers are the same either way (the test suite runs every known-file test through a pack).

```
firmbom kb convert debian12.json ubuntu2404.json -o distro.kb
firmbom kb info distro.kb
firmbom scan product.img --known-files distro.kb more.json
```

Packs are distributed with a pack set (`firmbom-packset/1`: name, path or URL, SHA-256, size, kind, distribution and,
for `.kb` packs, row and package counts), optionally signed with an Ed25519 key (`<manifest>.sig`). `kb pull` installs
them into the pack store, which a scan uses by default: every pack is fetched and checked for size, SHA-256 and kind
before any is installed; with `--pubkey` the manifest's signature must verify first. `kb pull --update` reads the same
pack set again and fetches only packs whose hash changed. `kb pull` also reads the older `firmbom-kb-manifest/1`.

```
python tools/make_packset.py packs/ -o packs/packset.json --sign-key kb-signing.pem
firmbom kb pull https://example.org/firmbom-kb/packset.json --pubkey kb-signing.pub
firmbom kb verify                                          # rehash the store
firmbom kb pull --update --pubkey kb-signing.pub           # later: new and changed packs only
```

`kb fetch`, `kb update` and `kb verify-manifest` (a plain directory instead of the store) still work for this release
and print a notice. Each component a pack names carries `firmbom:kb_pack` (the pack's file name and build time).
See [KNOWLEDGE_PACKS.md](KNOWLEDGE_PACKS.md) for the pack kinds, how a scan chooses packs and how to build your own.

Feature fingerprints have the same split. The bundled fingerprint pack is JSON and loaded whole; `firmbom kb
fp-convert` writes it (or a larger one from `tools/build_fingerprints.py`) as a SQLite database (`firmbom-fp/2`) that
a scan queries per binary. `scan --fingerprint-pack FILE` (or `FIRMBOM_FP_PACK`) uses it instead of the bundled pack;
the matcher's answers are the same from either form.

```
firmbom kb fp-convert big-pack.json.xz -o projects.fp
firmbom scan product.img --fingerprint-pack projects.fp
```

### Build IDs

Most ELF files carry a GNU build ID, a hash the linker writes over the code, and distributions index their
debug symbols by it. That identifies a binary whose bytes were never seen (stripped differently, or from a
release no local package file covers) and whose code states no release. The database also records build IDs:

```
firmbom kb build Packages.xz -o ids.json --namespace ubuntu   # a ddebs index: every dbgsym's Build-Ids field
firmbom kb build dbg-packages/ -o ids.json --append            # -dbg packages: their .build-id/xx/....debug paths
firmbom scan product.img --known-files ids.json
```

Where the indexes are: Ubuntu publishes `ddebs.ubuntu.com/dists/<suite>[-updates|-proposed]/<component>/debug/
binary-<arch>/Packages.xz` (its security pocket has no debug index); Debian publishes
`deb.debian.org/debian-debug/dists/<suite>-debug/main/binary-<arch>/Packages.xz`, `<suite>-proposed-updates-debug`
for stable point releases, and `deb.debian.org/debian-security-debug/dists/<suite>-security-debug/...`. The
`-dbg` packages (glibc, binutils, python, krb5, db) sit in the main archive of both, not in the debug indexes.
On a Debian trixie image without its package database (360 packages that ship ELF files), these sources plus
`debuginfod.debian.net` identify every package with its release; on Ubuntu noble (435), the same.

Package files read by `kb build` add the build IDs of their own ELF files too. A `-dbgsym` package names its
binary package; a hand-made `-dbg` package that covers several of its source's packages (`libkrb5-dbg`) names
the source package. `--namespace` stamps the distribution (the purl namespace) on entries that lack one.

`scan --debuginfod https://debuginfod.ubuntu.com [--debuginfod-cache FILE]` asks a distribution's debuginfod
server instead: it answers a build ID with the package archive the debug file comes from, which names the
binary package and its exact release (without the epoch, which archive file names leave out; files a
known-file database already names are not asked about). Only response headers are read. **This sends the
image's build IDs to the server**: use it for public distribution builds only, never for confidential firmware.
