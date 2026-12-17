# Shared component properties

The `firmbom:*` properties one part of firmbom writes and another reads: the contract between the detection
engine, the labeler, the vulnerability engine and the writers (rule A4 of [RULES.md](RULES.md)). Keys used
inside one part only are private to it and not listed.

Generated from `src/firmbom/core/properties.py` by `python tools/gen_properties.py`; edit the registry, not
this page. `tests/test_properties.py` fails when a key crosses a boundary undeclared, when a declared key is
no longer used, or when this page is out of date.

| Property | Meaning |
|---|---|
| `firmbom:also_in_images` | comma-separated nested images that hold the same component, folded into this entry |
| `firmbom:also_seen_as` | comma-separated other names the component was seen under |
| `firmbom:arch` | the package's architecture as its database states it |
| `firmbom:build_recipe` | the build recipe a binary's build paths name; labeling uses it and removes it |
| `firmbom:category` | a kind of software that labeling and the pipeline treat apart ("toolchain", "rtos", ...) |
| `firmbom:changelog_cves` | space-separated CVE ids the package's changelog says are fixed |
| `firmbom:crypto_properties` | JSON of cryptographic assets found (algorithms, keys, certificates), for CBOM |
| `firmbom:deb_source` | a dpkg status entry's Source field as written ("name (version)") |
| `firmbom:declared` | "true": the component was declared by a shipped SBOM or manifest |
| `firmbom:declared_in` | path of the shipped SBOM or manifest that declared the component |
| `firmbom:distro_package` | the distribution package a component was matched to |
| `firmbom:embedded` | "true": the sighting is a copy compiled into another program, not a package of its own |
| `firmbom:file_hints` | comma-separated file-name hints of the signature, for deciding which file a sighting is; labeling drops it before output |
| `firmbom:fingerprint` | "true" for a fingerprint sighting; an os-release fingerprint string for an OS |
| `firmbom:fingerprint_family` | the fingerprint family that matched |
| `firmbom:fingerprint_literal_near` | "true": a release literal sits next to the fingerprint's features |
| `firmbom:fingerprint_margin` | score lead over the next candidate family, three decimals |
| `firmbom:fingerprint_matched` | number of features matched |
| `firmbom:fingerprint_score` | fraction of the fingerprint's features matched, three decimals |
| `firmbom:fingerprint_shared` | "true": only features a sibling family shares matched (a lead) |
| `firmbom:fingerprint_unique` | number of matched features unique to the family |
| `firmbom:fingerprint_version` | the single release the fingerprint's features allow |
| `firmbom:grouping` | the kind of group compose formed the component from ("project", "static-library", "code-directory", ...); RPM debug-link confirmation reads it |
| `firmbom:host_release` | release of the host SDK (ESP-IDF) a firmware image states, not of the component |
| `firmbom:identity_basis` | how the identity was established ("own-banner", a package index, a pack); read by labeling, knowledge, the pipeline and SBOM tools |
| `firmbom:image` | the image (or nested image) the component was found in |
| `firmbom:input_mtime` | modification time of the scanned input (seconds), for reproducible document times |
| `firmbom:kb_pack` | comma-separated knowledge packs whose rows named the component's files (written by the pipeline; known-file reconciliation carries them to the component a claim is folded into) |
| `firmbom:kernel_module` | name of the kernel module the file is |
| `firmbom:listed_files_confirmed` | comma-separated files an update bundle lists that the image contains |
| `firmbom:nested_if_owned` | "true": when a package owns the file, nest the sighting under that package |
| `firmbom:only_if_unowned` | "true": report the sighting only when no package owns the file |
| `firmbom:origin` | open-source, proprietary or unknown, as written to the SBOM |
| `firmbom:origin_basis` | why the origin is what it is (distribution policy, unattributed binaries, ...) |
| `firmbom:os_id` | operating-system id (os-release ID, or an SBOM's operating-system component name) |
| `firmbom:package_type` | type an update bundle states |
| `firmbom:part_number` | part number an update bundle states |
| `firmbom:pkg_depends` | a package database's declared dependencies of the package |
| `firmbom:pkg_provides` | a package database's declared provides of the package |
| `firmbom:pkg_scope` | a package database's scope of the package (runtime, development, ...) |
| `firmbom:platforms` | comma-separated platforms the image targets (root component), read by applicability |
| `firmbom:possible_versions` | comma-separated releases the evidence allows when it does not settle on one |
| `firmbom:purl` | a package URL the detector read from the image (Go stdlib, container images, ...) |
| `firmbom:recorded_versions` | comma-separated releases a known-files table records for the file |
| `firmbom:release_label` | release label an update bundle states |
| `firmbom:rpm_sourcerpm` | an RPM header's SOURCERPM file name |
| `firmbom:secure_boot` | the secure-boot scheme the image uses ("mcuboot", "VBF signature", ...) |
| `firmbom:signature` | id of the signature entry (data/signatures/) that produced the sighting |
| `firmbom:source_package` | the distribution source package or recipe a binary package was built from |
| `firmbom:source_version` | the source package's version when the database records it apart (RPM: with the release); the purl's upstream qualifier and tracker lookups use it |
| `firmbom:supplier_email` | supplier contact e-mail, written to CycloneDX supplier.contact |
| `firmbom:supplier_url` | supplier URL, written to CycloneDX supplier.url |
| `firmbom:tier` | confirmed or lead (firmbom/tiers.py); a lead gets no vulnerability findings |
| `firmbom:upstream_version` | the upstream release a distribution or snapshot version stands for; keys the CPE |
| `firmbom:vermagic` | the module's vermagic string (kernel release and build options) |
| `firmbom:version_ambiguous` | "true": the signature saw more than one release string |
| `firmbom:version_basis` | how the version was established (a banner, a release file, a package database, ...) |
| `firmbom:version_conflict` | why two sources of the version disagree |
| `firmbom:version_floor` | the oldest release the binary's symbol versions allow |
| `firmbom:version_floor_basis` | the symbol or version node that sets the floor |
