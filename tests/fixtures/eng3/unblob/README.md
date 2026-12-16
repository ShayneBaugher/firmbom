# Sample inputs from the unblob project

Small test inputs copied unchanged from `tests/integration/**/__input__/` of the unblob repository
(https://github.com/onekey-sec/unblob, MIT licence; the samples are generated lorem-ipsum style content, no vendor
firmware). `expected.json` holds, for each copied input, the sha256 of every file unblob 26.11.26 wrote when it
extracted that input (its `__output__/<input>_extract` tree, without its `.unknown` and `.padding` carved pieces); the
tests require each of those hashes among the blobs firmbom stores.

| copied file | unblob path (below `tests/integration/`) |
|---|---|
| trx_v1.trx, trx_v2.trx | archive/netgear/trx/trx_v1, trx_v2 `sample.trx` |
| hdr1.bin, hdr2.bin | archive/xiaomi/hdr/hdr1, hdr2 `sample.bin` |
| sample.bdl, sample.ipkg | archive/hp/bdl, archive/hp/ipkg |
| instar.pkg | archive/instar/instar_hd `sample.pkg` |
| lorem.qca_lzma | compression/qca_lzma |
| uzip_zlib.uzip, uzip_lzma.ulzma, uzip_zstd.uzst | compression/uzip/{zlib,lzma,zstd} `myfs.img.*` |
| bvx-, bvx1, bvx2, bvxn, empty `.lzfse` | compression/lzfse_handler/lzfse |
| qnx_lzo.deflated, qnx_ucl.deflated | compression/qnx_deflate/{lzo,ucl}_compression |
| foo.erofs.img.par2, foo.erofs.img.vol00+01.par2 | archive/par2 |
| cromfs_little.cromfs, cromfs_big.cromfs | filesystem/cromfs/{little,big} `sample.cromfs` |
| qnap_nas.img, qnap_net.img | archive/qnap/qnap_nas, qnap_networking |
| alpha_v1.enc, alpha_v2.bin | archive/dlink/alpha_encimg/alpha_encimg_v1, v2 |
| autel_ecc.bin | archive/autel/ecc `output.bin` |

`expected.json` was written by a short script that walks those output trees (the script is not kept: it is a loop over
the table above).
