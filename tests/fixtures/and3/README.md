# and3 fixtures (round 3, lane u3/android)

All names are invented (Acme). Built in WSL (Debian, `apksigner` 33 from the distro archive, OpenJDK `keytool`);
scripts are not kept in the repository, the commands are:

* `acme_rsa_v2v3.apk`, `acme_ec_v3.apk`: a 3-member zip made with `zip -0 -X` (members `AndroidManifest.xml` (12 bytes
  of text, not real binary XML), `classes.dex` (8 bytes), `res.txt` (a line repeated 40 times)), signed with
  `apksigner sign --min-sdk-version 24 --v1-signing-enabled false` and
  * RSA-2048 key (`keytool -genkeypair -keyalg RSA -keysize 2048 -dname "CN=Acme Test,O=Acme"`),
    `--v2-signing-enabled true --v3-signing-enabled true`;
  * EC P-256 key (`-keyalg EC -groupname secp256r1 -dname "CN=Acme EC,O=Acme"`), `--v2-signing-enabled false
    --v3-signing-enabled true`.

  The signing keys exist only for these test files.

* `acme_initrd_bootconfig.gz`: a gzip'd newc archive (one file, `init`) with `acme_bootconfig.conf` applied by the
  kernel's own tool, built from the Linux tree (`tools/bootconfig`, `make`): `bootconfig -a acme_bootconfig.conf
  <initrd.gz>`. `bootconfig -l` lists it as `kernel.console = "ttyS0,115200"` ... (see `tests/test_and3_boot.py`).
* `acme_vendor_boot_v4.img`: AOSP `mkbootimg.py --header_version 4 --pagesize 4096 --vendor_boot ... --vendor_cmdline
  "console=ttyS0 androidboot.selinux=permissive" --dtb <8-byte stub> --ramdisk_type PLATFORM --ramdisk_name platform
  --vendor_ramdisk_fragment <initrd.gz> --ramdisk_type DLKM --ramdisk_name dlkm --vendor_ramdisk_fragment <initrd.gz>
  --vendor_bootconfig acme_vendor_bootconfig.conf`; `unpack_bootimg.py` shows the table (platform 122 bytes, dlkm 122
  bytes) that the test compares with.
* `acme_cros_kernel_x86.bin`: `futility vbutil_kernel --pack ... --keyblock kernel.keyblock --signprivate
  kernel_data_key.vbprivk --version 7 --vmlinuz acme_mini_bzimage.bin --bootloader <15-byte stub> --config <one-line
  command line> --arch x86` (vboot_reference built from the `main` archive of
  https://chromium.googlesource.com/chromiumos/platform/vboot_reference/, `make USE_FLASHROM=0 futil`; the keys are the
  repository's public `tests/devkeys`). `futility vbutil_kernel --verify` reports the values the test checks (data key
  sha1 d6170aa4..., kernel version 7, body size 0x6000). `acme_mini_bzimage.bin` is a hand-built x86 boot image: a
  5-sector setup header (`HdrS`, setup_sects 4, syssize 512 paragraphs) and 8192 seeded pseudo-random bytes.
* `acme_cros_kernel_arm.bin`: the same tool with `--version 2 --vmlinuz <40960-byte stand-in starting with the device
  tree magic> --arch arm` (no vmlinuz header). A 14.9 MB real bzImage from the Ubuntu `linux-image-6.8.0-31-generic`
  package was packed the same way during development; the rebuilt vmlinuz equalled the package's image byte for byte
  (up to the signature the package appends).
