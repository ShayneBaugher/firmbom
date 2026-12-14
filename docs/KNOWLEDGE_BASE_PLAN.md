# firmbom: knowledge base at scale (plan)

Written 2026-12-10 against `main` at `24f44f19`. Sizes and durations marked "estimate" are not measured.

## 1. Where the knowledge base is today

firmbom already has every matching layer except function-level matching. Each one is small.

| Layer | Code | Built by | Today |
|---|---|---|---|
| Exact file hash and build ID | `known_files.py`, `distro_pool.py`, `debuginfod.py` | `firmbom kb build`, `tools/build_distro_pool_kb.py` | Debian and Ubuntu only, a ranked budget of packages per suite, one JSON file, built by the user and not shipped |
| Feature fingerprints (strings and symbol names, IDF-weighted) | `analyze/detectors/fingerprints.py` | `tools/build_fingerprints.py` | 63 projects, hand-listed in `PROJECTS`, amd64 Debian packages plus some Alpine; reports a project but never a version |
| Hand signatures | `analyze/rules/index.py`, `data/signatures.json` | by hand | 1,970 entries |
| OpenWrt file lists | `analyze/openwrt_index.py` | `tools/build_openwrt_index.py` | bundled pack |
| Vendor SDK maps | `analyze/sdk_map.py` | `tools/build_sdk_maps.py` | public SDK tarballs only |

So the work is scaling, not inventing. Four things block scale:

1. **Storage.** Every pack is a JSON document loaded whole into memory. That stops working at tens of millions of rows.
2. **Hand-listed projects.** Each fingerprint project is a hand-written entry with package-name regexes. 63 took effort; 2,000 will not happen that way.
3. **Constants tuned for a small pack.** `MAX_PROJECTS_PER_FEATURE = 4`, `MIN_FEATURES = 18`, the plain-phrase rule and the sibling-family rule all assume "a pack of a few dozen projects" (the code comments say so).
4. **No version from fingerprints.** The pack holds one distribution's releases, so a match only lists `possible_versions`. Most of the value for vulnerability matching is in the version.

## 2. Targets

Measured on the existing bench, held-out split, with the knowledge base on. Current values are the latest tuning numbers in `bench/ledger.jsonl`.

| Metric | Now | Target |
|---|---|---|
| A (distro image, database removed): name+version recall | 0.71 | 0.90 |
| A: wrong rate | 0.104 | 0.03 |
| B (OpenWrt, Buildroot): name+version recall | 0.83 | 0.90 |
| B: wrong rate | 0.065 | 0.02 |
| C (static stripped): component recall / exact version | 0.87 / 0.69 | 0.92 / 0.75 |
| C: false components per 100 binaries | 0 | stays 0 |
| D (RTOS): module recall | 0.66 | 0.70 |
| Closed-source bench (13 vendor images) | 735/735, self-built truth | unchanged after an independent audit |
| Scan time added by the knowledge base | n/a | under 20% on the E corpus |

## 3. Phases

### Phase 0: measurement first (about 1 week)

The knowledge base will be built from the same distributions corpus A is drawn from. Without care, A becomes a lookup test and tells nothing.

- Run the held-out gate once now, to fix the baseline.
- Report every identification metric twice: knowledge base off and on.
- Add a leakage rule to `bench/README.md`: a corpus item whose exact package files are in the knowledge base is scored in a separate "exact-known" column. The headline is the rest.
- Add corpus A2: the corpus A images' packages rebuilt from source with a different compiler version and flags (hashes and build IDs differ, strings stay). This is what vendor firmware looks like and it is what the fingerprint layer must win on.
- Add metrics: `KB.exact_share` (binaries named by hash or build ID), `KB.fingerprint_share`, `KB.fingerprint_wrong`, `KB.lookup_ms_per_file`.

Gate: baseline recorded in the ledger; A2 exists with truth from the build.

### Phase 1: storage and distribution (about 2 weeks)

- New pack format `firmbom-kb/2`: one SQLite file per layer and source (for example `hash-debian.kb`, `fp-core.kb`).
  - Hash table: `sha256 (16-byte prefix) -> package row id`, plus `build_id -> package row id`. Ambiguous content keeps its alternatives, as `known_files.py` does now.
  - Fingerprint tables: `feature_hash -> (project, df)` and `project_release -> feature set` (delta-encoded against the project core, as the JSON pack does now).
- Readers behind the existing interfaces: `known_files.candidates` and `fingerprints` query the pack; the scan batches all its hashes into one query per pack.
- `firmbom-known-files/1` JSON stays readable. `firmbom kb convert` turns it into a pack.
- `firmbom kb fetch`, `kb update`, `kb info`, `kb verify`: download packs from a release location, check their SHA-256 against a signed manifest, show versions and row counts. Same model as `firmbom vulndb update`.
- Packs leave the wheel. Only the small ones (signatures, the 63-project fingerprint core) stay bundled, so an offline install still works.
- Every component still records which pack and which row named it (`firmbom:kb_pack`), so a result is reproducible.

Gate: converting today's packs changes no scan output on the full test suite; lookup of 100,000 hashes takes under 2 seconds.

### Phase 2: exact layer at mirror scale (about 3 weeks, mostly machine time)

Extend `distro_pool.py` from "a ranked budget of names" to "everything that ships code".

| Order | Source | What | Notes |
|---|---|---|---|
| 1 | Debian 9 to 13, security and updates pockets | amd64, arm64, armhf, armel, mipsel, i386 | `snapshot.debian.org` for versions that have left the mirrors |
| 2 | Ubuntu LTS 16.04 to 24.04 | amd64, arm64, armhf | `old-releases.ubuntu.com` for end-of-life suites |
| 3 | Alpine 3.8 to current | x86_64, aarch64, armv7, armhf, mips where published | needs an `.apk` index reader beside the `.deb` one |
| 4 | OpenWrt 15.05 to current, all targets | `.ipk` | the file-list index exists; add content hashes |
| 5 | Debian and Ubuntu debug indexes | build IDs | already supported; run for every suite above |
| 6 | Fedora, Rocky, Alma, openSUSE | `.rpm` | lower priority: rare in firmware |

- Keep the trust chain `distro_pool.py` already uses (release file, index hash, package hash). Add signature checking of the release file where a verifier is available, and record in the manifest whether it was checked.
- Resumable per package, as now. One manifest per source with every ingested package and its hash.
- Record only code files, as `known_files.is_code` does now.

Size (estimate): tens of millions of distinct code files; 10 to 20 GB of packs in total, split so a user downloads only the families they need. Several terabytes pass through during the build; nothing is kept but the rows. D: has about 1 TB free, which is enough because packages are deleted after reading.

Gate: on corpus A the exact-known share is above 0.95 with zero wrong; on A2 and the closed-source bench the exact layer makes no claim it should not (a rebuilt binary must miss).

### Phase 3: fingerprints at scale (about 6 weeks; this is the main work)

**3a. Generate the project list instead of writing it.**
- Derive projects from Debian's source-to-binary package mapping: one source package is one project; its library and development packages are found from the index, not from hand-written regexes.
- Name, CPE and licence come from the existing data (`cpe_map.json.xz`, `aliases.json`, the signature pack); a project with no CPE is still built and reported without one.
- First cut: every source package that appears in an OpenWrt, Buildroot or Yocto package list, or already has a signature. Estimate: 1,500 to 2,500 projects.
- `PROJECTS` stays as an override table for the cases generation gets wrong.

**3b. Features from source as well as from binaries.**
- Debian's binaries give one build configuration and only the releases Debian packaged. Vendors ship other releases and other options.
- Add an extractor over upstream release tarballs: string literals from C and C++ sources (after concatenation of adjacent literals), and function names defined at file scope. Same normaliser and `feature_hash` as today.
- Source features are marked as such, since a string in source may not be compiled in. They add weight when found and never count as a penalty when absent.
- Release lists come from the upstream download index or the git tags, pinned in a sources file like `fingerprint_sources.json`.

**3c. Re-tune the matcher for a large pack.**
- Replace the fixed `MAX_PROJECTS_PER_FEATURE = 4` with document frequency over the whole pack; a feature's weight already uses it.
- Family handling becomes data: forks and bundles (OpenSSL, LibreSSL, BoringSSL; BusyBox and toybox applets; zlib copies inside everything) are declared as families, and a claim needs features of its own, as the sibling rule does now.
- Tune `MIN_SCORE`, `MIN_WEIGHT`, `MIN_MARGIN`, `MIN_FEATURES` on the tuning split only, at 250, 1,000 and full size, and record each step in the ledger. The wrong rate must not rise at any step.
- An inverted index on disk, queried per binary, replaces the in-memory dictionary.

**3d. Versions from fingerprints.**
- With upstream releases in the pack, the release set is no longer one distribution's. Allow a version when exactly one release explains the binary's features and the neighbouring releases do not; otherwise keep `possible_versions` and report the range.
- A version from fingerprints is always the lowest tier of version evidence and never overrides a version string, a package database or a hash.
- Feed the range to the vulnerability matcher: a CVE that affects every candidate release is reported as affected; one that affects some stays `under_investigation`, as it does now.

Gate: the A2, B and C targets in section 2; C false components stay at 0; held-out wrong rate at or below the tuning one.

### Phase 4: vendor code (about 3 weeks, then continuous)

No public archive names Broadcom, Qualcomm, Realtek or MediaTek SDK code. The source is firmware itself.

- Scan the E corpus and the closed-source corpus; collect every executable that stays unidentified, with its hash, build ID, soname, strings and the vendor and chipset of the image.
- Cluster: the same file hash, or the same fingerprint, across images from different vendors is a shared SDK component. Rank clusters by how many images carry them.
- Name the top clusters by hand, with evidence (copyright strings, SDK path names, public SDK drops where one exists). Each named cluster becomes an `sdk_map` entry or a signature.
- Grow the corpus: a crawler over public vendor download sites, recording URL, hash and date in a manifest. Only hashes and features leave the build machine; no firmware is redistributed.

Gate: the share of executable bytes left unexplained on the E corpus falls by half. The baseline needs measuring first (the identification-coverage report merged on 2026-12-10 gives it).

### Phase 5: function-level matching (decide after Phase 3)

Only worth building if, after Phase 3, a meaningful share of misses are stripped binaries with too few strings. Measure that share on A2, C and the closed-source bench before deciding.

If built: compile each pack release for ARM, AArch64, MIPS and x86 at `-O2` and `-Os`, hash normalised basic blocks or functions (capstone is already a dependency), and match by set overlap. Expect this to be the most expensive layer by an order of magnitude in build time and pack size.

### Phase 6: operations (runs from Phase 2 on)

- A weekly job re-reads every source index, ingests what is new and publishes dated packs with a manifest. The ledger records each pack's row counts and the bench result against it.
- A regression check before publishing: the new pack must not lower any gated metric on the tuning split.
- Hosting: GitHub Releases takes files up to 2 GB, which fits packs split per family. Anything larger needs object storage.

## 4. Risks

| Risk | Handling |
|---|---|
| A bigger pack raises wrong identifications (shared code, forks, bundled copies) | Wrong rate is gated at every size step in 3c; families are declared; the exact layer never yields to fingerprints |
| The bench stops measuring detection (truth and knowledge base share a source) | Phase 0: off/on reporting, exact-known column, corpus A2 |
| Backports make a distribution binary look like a newer release | Distribution binaries are named by hash with their package version; fingerprint versions come from upstream releases only |
| Scan time and memory | On-disk index, one batched query per pack, budget in section 2 |
| Mirror load and terms of use | Rate limits, resumable runs, snapshot and archive mirrors as intended for bulk use; read each archive's usage policy before Phase 2 |
| Redistribution | Packs hold hashes, hashed features and package names, not file content. Confirm this is acceptable for each source before publishing; this plan has not checked any licence terms |
| Build IDs sent to public servers | Unchanged: `--debuginfod` stays opt-in; local packs remove the need |

## 5. Decisions needed

1. **Where packs are published**, and whether they are public like the repository.
2. **Which architectures matter first.** The plan assumes ARM and MIPS firmware; dropping i386 and the rpm families saves about a third of Phase 2.
3. **Whether fingerprint versions may reach the SBOM as a version**, or only as a range. The plan assumes a single version only when one release fits.
4. **Phase 5**: decide after the Phase 3 numbers.

## 6. Order and size

About 15 weeks of work for one person through Phase 4 (estimate), with Phases 2 and 4 partly waiting on machine time. Phases 0 and 1 come first and are small. Phase 3 is where the identification numbers move; Phase 2 is the cheapest large gain for images built from stock distributions.

## 7. Implementation status (branch `kb/scale`)

What is built, and what still waits on machine time or a decision. Each line names the code.

| Phase | Built | Waiting |
|---|---|---|
| 0 | Off/on reporting (`FIRMBOM_BENCH_KB`, `FIRMBOM_BENCH_FP`, runs labelled `+kb-`, `+fp-`, `+th-`); exact-known column and `KB.*` metrics (`bench/kb.py`, `bench/scorers/A.py`); leakage rule (`bench/README.md`, rule 4) | Corpus A2 (needs Docker or WSL, both unresponsive on this machine and shared with other sessions); the baseline held-out gate run (tried 2026-12-10: corpus A's scorer runs the Syft and Trivy baselines in Docker, so it stopped before any held-out metric was computed and wrote nothing to the ledger) |
| 1 | `firmbom-kb/2` packs (`kbpack.py`), `kb convert/info/manifest/fetch/verify` (`kbdist.py`, Ed25519-signed manifests); scans ask a pack only for the image's keys; every known-file test re-runs through a pack. Measured: debian12.json 65.5 MB became a 17.8 MB pack; 120,000 lookups in 0.33 s | Moving packs out of the wheel (they are not published yet: decision 1) |
| 2 | `distro_pool.py`: every package (budget 0), archive mirrors, Alpine `.apk` and APKINDEX, OpenWrt feeds with host fallback, reverse-dependency ranking; `tools/kb_targets.json` (49 targets, ARM and MIPS first); `tools/build_kb_all.py` | The full build (`D:\firmbom-work\packs\kb2`), then the Phase 2 gate on corpus A |
| 3 | `firmbom-fp/2` database packs, `kb fp-convert`, `scan --fingerprint-pack`; generated projects (`tools/gen_fp_projects.py`: 852 from bookworm); source features (`tools/fp_source_features.py`, `tools/fingerprint_upstream.json`); family-aware feature cap (`tools/fingerprint_families.json`, `--df-share`); source-only features weigh but never penalise; a single surviving release of a complete upstream list is the lowest-tier version (`firmbom:fingerprint_version`, applied last in compose); threshold overrides for tuning (`FIRMBOM_FP_THRESHOLDS`) | The 250 / 1,000 / full pack builds (`D:\firmbom-work\fp`), the tuning runs at each size, the threshold choice, then the Phase 3 gate |
| 4 | Unidentified records carry SHA-256; `tools/kb_vendor_clusters.py` (hash and name clusters across vendors, also from finished bench runs with `--runs`); `tools/vendor_crawl.py` (corpus manifest, robots.txt honoured). First run on corpus E (104 images; AVM, MikroTik, TP-Link share files): 215 clusters holding 227 MB of 2.05 GB unidentified executable bytes. Top: uClibc 0.9.33 libraries left to a file-name lead "libc" instead of the uClibc signature (a compose issue, not a knowledge-base one), and the Qualcomm Atheros Wi-Fi tools (`wlanconfig`, `wifitool`, `athstats`, `apstats`, `pktlogconf`) | Naming the top clusters by hand; the closed-source corpus |
| 2 (measured) | `debian-bookworm-arm64.kb` (every package of the architecture, 81 MB): all 888 ELF files of corpus A's debian12-arm64 image, in 138 packages, found by exact hash. This is the in-distribution case and only shows the pipeline works end to end; the gain to report is on images built from other releases. `PackWriter` uses a 1 GiB page cache (a full architecture's merge took 40 minutes with the default cache) | The other 48 targets |
| 3 (250 projects) | `D:\firmbom-work\fp\fp-250.fp`: 313 projects (63 hand-written, 250 generated), 4,867 releases, 2.8 million features; build 29 minutes, 25 MB as JSON-xz, 155 MB as a database. First tuning run on corpus C made recall worse (0.873 to 0.738) and gained nothing: corpus C programs are static, glibc (now a pack project) matched as well as the library itself, and the margin rule named neither. The matcher now names every component of a file whose matches are disjoint (`RIVAL_OVERLAP`, `_identify_all`); xz still needs `MIN_FEATURES` below 18 with this pack (15 matched features after glibc) | Re-run at `b5536193` on corpus C: with the pack, recall back to 0.873 (equal to without); with `MIN_FEATURES` 14, exact version 0.691 to 0.708 (five xz items), false components 0 throughout. The same threshold with the bundled pack changes nothing on C. The four xz features the new pack lost were noise (`normal` and three byte runs), so 18 was set against a noisier pack. cjson and lz4 match no feature in either pack: stripped static programs carry almost no strings of theirs. Corpus A (pack on, `MIN_FEATURES` 14, baselines off): recall 0.777, wrong 0.110, phantoms 0.46 per 100 binaries; the off run at the same label is still scanning (corpus A images took one to two hours each on the loaded build machine; two timed out at the 2-hour limit, now `FIRMBOM_BENCH_TIMEOUT`). Database packs up to 512 MiB are read into memory (lookups were random disk reads). With source features: `fp-250s.fp`, 2.87 million features. Full size: all 915 projects resolved and fetched (`sources-full.json`) | Full-size runs; the compose fix below; then the threshold to commit |
| 3 (corpus A, 250) | Off/on at one label (`d8821a0e8d`, baselines off): recall 0.7804 to 0.7774, wrong 0.1056 to 0.1098, phantoms 0.453 to 0.458 per 100 binaries (scan-file variant 0.98 to 1.43). Gained 39 package-images (libnftnl, libssh2, libunistring, jq, libxtables: projects only the generated list has); lost 49. The losses are a compose interaction, not wrong names: the pack names krb5, libtirpc and cyrus-sasl correctly in their own libraries, but as a versionless sighting beside the versioned component that the changelog and soname give; with two components of the project in the image, the project-member join (which used to attach libk5crypto, libkrb5support and libgssapi_krb5 to the one krb5) no longer fires, and the files end as unversioned file-name leads. Fix: a versionless fingerprint sighting whose files are all the project's member files joins the project's single versioned component (static copies elsewhere stay apart). The new phantoms are closed-world errors, a related project named because the real owner is not in the pack: GPGME in gnupg's programs, nss in p11-kit, libssh in OpenSSH's ssh, rpm in Berkeley DB, glibc in musl's loader, libgtop in busybox, knot in ngtcp2; tdb in libext2fs is a real embedded copy. The full list adds p11-kit and ngtcp2; programs (gnupg, OpenSSH, BusyBox) need the builder to read executables, not only libraries. With source features (`fp-250s`) corpus C is unchanged. The compose fix is in (`e0293e59`, `516ce6d6`); checked on debian12-amd64: krb5 1.20.1 again holds its five libraries, cyrus-sasl both | |
| 3 (full size) | `fp-full.fp`: 905 projects, 5.6 million features, 50 MB as JSON-xz, 272 MB as a database (read into memory); build about 2.5 hours on the loaded machine | Corpus A off/on and corpus C at `516ce6d6` |
| 3 (measured) | Source features against the binary-derived pack: 78% of libgcrypt's core features and 70% of bzip2's are found in the upstream tarballs | |
| 1 (added) | `kb update` (from the recorded manifest; stale packs reported, kept); components carry `firmbom:kb_pack`; `bench compare` prints a label pair side by side | |
| 5 | Not started, by design: decided after the Phase 3 numbers | |
| 6 | `tools/kb_refresh.py`: re-ingest, dated release with manifest and row counts, regression check of every gated tuning metric against the previous release | Registering the weekly job (a scheduled task on the build machine) |
