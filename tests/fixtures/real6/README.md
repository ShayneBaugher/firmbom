# Fixtures of round 6, lane u6/real

Built or cut from public data; nothing private. All small.

| File | How it was made |
|---|---|
| `cbfs-payloads.rom.gz` | Debian `coreboot-utils` 4.15~dfsg-4 (`cbfstool`) in WSL: `head -c 40000 /usr/bin/ls > code.bin` (a Debian `coreutils` ELF), `data.bin` = `(b"Acme payload segment " + bytes(range(256))) * 40`; `cbfstool t.rom create -m x86 -s 0x20000; cbfstool t.rom add-flat-binary -f code.bin -n fallback/payload -l 0x1000000 -e 0x1000000 -c lzma; cbfstool t.rom add-flat-binary -f data.bin -n payload.lz4 -l 0x2000000 -e 0x2000000 -c lz4`, then `gzip -9n`. A 128 KiB CBFS holding two payloads (one LZMA segment, one LZ4 frame segment). `cbfstool extract` turns each payload back into an ELF; the decoded segments here equal the files given to `cbfstool` (SHA-256 in the test). |
