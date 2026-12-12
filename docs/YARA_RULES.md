# YARA rules

firmbom runs YARA rules over every file it analyses, beside its own signatures (`src/firmbom/data/signatures.json`).
A rule that matches names a component, with the release its matched strings state. Everything after detection
(composition, CPEs and PURLs, vulnerability matching, SBOM output) treats a YARA hit exactly like a signature hit.

## Where rules come from

| Source | How |
|---|---|
| Bundled | `src/firmbom/data/rules/*.yar` (shipped with firmbom) |
| Pack store | `firmbom kb add rules.yar --kind yara`, or a pack set listing `.yar` files (`firmbom kb pull`); used by every scan unless `--no-packs`; each file is rehashed per scan and skipped if it changed |
| One scan | `firmbom scan IMAGE --yara-rules FILE_OR_DIR ...` |

The rule files a scan used are listed in `info.packs.used` (kind `yara`, with their SHA-256).

## Writing a rule

```yara
rule acmezip {
  meta:
    name = "acmezip"                       // component name (required, unless extends)
    license = "Zlib"                       // SPDX expression (default NOASSERTION)
    origin = "open-source"                 // open-source | proprietary | unknown (default unknown)
    cpe = "cpe:2.3:a:acme:acmezip"         // optional: vendor:product prefix, the version is filled in
    purl_type = "generic"                  // optional
    version = "AcmeZip v?(?P<version>\\d+\\.\\d+\\.\\d+)"  // Python regex, searched in the text around each match
    requires_version = "false"             // true: report nothing when no match states a release
  strings:
    $banner = /AcmeZip v?[0-9]+\.[0-9]+\.[0-9]+/
    $table  = "acmezip_inflate_fast"
  condition:
    $banner and $table
}
```

- The **condition** decides whether the file holds the component; any YARA feature can be used (counts,
  offsets, the `elf` and `pe` modules).
- **version**: a Python regex applied to the run of printable characters around each matched string (up to 200
  characters). Its `version` group (else group 1) is the release. Several releases in one file are each reported.
- **id**: the signature id (default `yara:<rule identifier>`).
- **extends = "<signature id>"**: the rule's matches count as hits of an existing firmbom signature, which keeps
  that signature's name, CPE, members and composition rules. Use it to add a detection to a known project.
- A rule without `name` or `extends` is a helper (for other rules' conditions) and names nothing.

## Precision

A rule is a claim that the matched bytes are the component. Before a rule ships in a pack it must pass the same
gates as a signature: no new false component on the closed-source bench and corpus C, no loss elsewhere. Rules
generated from the knowledge base (`tools/kb_yara_rules.py`) use only strings that occur in exactly one project,
and every rule also needs one string that names the project (or one of its packages): code a project vendors has
unique strings too, but never its host's name.

## Exporting firmbom's signatures

`firmbom yara export -o firmbom.yar` writes the signatures that translate exactly (anchored version banners) as
YARA rules, for use with other YARA tools.
