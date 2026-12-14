# Audit: hardening and credentials

Findings about the image beyond its component list.

*Moved from the README on 2026-12-13; the README links here.*

## Binary hardening

Every ELF program and library is checked for exploit mitigations (checksec semantics: NX, PIE, RELRO, stack
canary, FORTIFY, TEXTREL, insecure RPATH; CET/BTI/PAC where the architecture has them). Components carry their
counts (`firmbom:binary_hardening`); `scan.json` (`hardening`) and the report give the image totals for programs
and libraries and list the programs missing mitigations with their component. ELF images for a co-processor (a
GPU or DSP firmware in another architecture) are left out.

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
