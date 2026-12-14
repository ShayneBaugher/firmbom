# Audit: hardening and credentials

Findings about the image beyond its component list.

*Moved from the README on 2026-12-13; the README links here.*

## Binary hardening

Every ELF program and library is checked for exploit mitigations (checksec semantics: NX, PIE, RELRO, stack
canary, FORTIFY, TEXTREL, insecure RPATH; CET/BTI/PAC where the architecture has them). Components carry their
counts (`firmbom:binary_hardening`); `scan.json` (`hardening`) and the report give the image totals for programs
and libraries and list the programs missing mitigations with their component. ELF files of an architecture with
fewer than a tenth as many binaries as the image's main one (a GPU or DSP firmware) are left out by that frequency
rule alone; `hardening.excluded_architectures` names each architecture left out and how many files it had, so a
minority user-space ABI left out with them is visible. The `--require-hardening` gate counts every binary, not
only the listed examples.

## Accounts and credentials

Each root filesystem's `/etc/passwd` and `/etc/shadow` are read, together with any SSH `authorized_keys` files.
`scan.json` (`credentials`) and the report list:

- login accounts with an empty password;
- passwords preset in the image, with their hash scheme (DES and MD5 crypt are reported as weak);
- additional UID-0 accounts;
- preset SSH keys.

Hashes and keys are never output: an account shows only its hash scheme, and a key only its type and SHA-256
fingerprint. Certificates and private keys found anywhere in the image are reported as `cryptographic-asset`
components, with weak signatures, short keys and unencrypted private keys flagged.
