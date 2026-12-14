// firmbom YARA rules, lane 319: Wave 3 version depth: release versions for existing signatures (filesystem, compression, storage)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l319_cifs_utils {
  meta:
    extends = "cifs_utils"
    version = "^(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\x00{1,8}%s version: %s/ ascii
    $s1 = "To display the version number of the mount helper:" ascii
    $s2 = "This can happen if the server does not support the SMB version you are trying to use." ascii
    $s3 = "The default SMB version recently changed from SMB1 to SMB2.1 and above." ascii
    $s4 = "mount.cifs" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_drbd_utils {
  meta:
    extends = "drbd_utils"
    version = "drbdadm/(?P<version>9\\.[0-9]+\\.[0-9]+) \\("
  strings:
    $v  = /User-Agent: drbdadm\/[0-9]+\.[0-9]+\.[0-9]+ \(%s; %s; %s; %s\)/ ascii
    $s1 = "DRBD version, to usage.drbd.org." ascii
    $s2 = "DRBDADM_API_VERSION=%u" ascii
    $s3 = "drbdadm: Nonexistent or empty arguments array, aborting." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_f2fs_tools {
  meta:
    extends = "f2fs_tools"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+\x00{1,8}mkfs\.f2fs/ ascii
    $s1 = "F2FS-tools: mkfs.f2fs Ver: %s (%s)" ascii
    $s2 = "Usage: mkfs.f2fs [options] device [sectors]" ascii
    $s3 = "Info: Overprovision ratio = %.3lf%%" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_fuse_exfat {
  meta:
    extends = "fuse-exfat"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+\x00{1,8}FUSE exfat %s \(libfuse%d\)/ ascii
    $s1 = "exFAT file system is not found" ascii
    $s2 = "unsupported exFAT version: %hhu.%hhu" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_libburn {
  meta:
    extends = "libburn"
    version = "LIBBURN4_(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /LIBBURN4_[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Wrong Input Sheet Version '%.4000s'. Expected '0.7T'." ascii
    $s2 = "Cannot write medium, unsupported medium version" ascii
    $s3 = "burn_version" ascii
    $s4 = "libburn" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_libburn_cdrskin {
  meta:
    extends = "libburn"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+\x00{1,4}cdrskin version/ ascii
    $s1 = "cdrskin: FATAL : libburn version too old: %d.%d.%d . Need at least: %d.%d.%d ." ascii
    $s2 = "libburn in use    :  %d.%d.%d" ascii
    $s3 = "libburn on standard i/o" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_libmirage {
  meta:
    extends = "libmirage"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+\x00{1,8}MirageWriter/ ascii
    $s1 = "Writer '%s' not found!" ascii
    $s2 = "Failed to open plugin directory '%s'!" ascii
    $s3 = "Invalid filter type '%s' in filter chain!" ascii
    $s4 = "Failed to create filter type '%s': %s!" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_libnbd {
  meta:
    extends = "libnbd"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,2}%s: no subprocess exists/ ascii
    $s1 = "connection is not in a connected state" ascii
    $s2 = "no in-flight command has completed yet" ascii
    $s3 = "libnbd: debug: %s: %s: %s" ascii
    $s4 = "LIBNBD_DEBUG" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_lsscsi {
  meta:
    extends = "lsscsi"
    version = "(?P<version>[0-9]+\\.[0-9]+)  20[0-9][0-9]/[0-9][0-9]/[0-9][0-9] \\[svn: r[0-9]+\\]"
  strings:
    $v  = /[0-9]+\.[0-9]+  20[0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] \[svn: r[0-9]+\]/ ascii
    $s1 = "LSSCSI_LUNHEX_OPT" ascii
    $s2 = "Usage: lsscsi" ascii
    $s3 = "version_descriptor=%s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_lziprecover {
  meta:
    extends = "lziprecover"
    version = "^(?P<version>[0-9]+\\.[0-9]+(?:-pre[0-9]+)?)"
  strings:
    $h  = "Lziprecover home page: http://www.nongnu.org/lzip/lziprecover.html" ascii
    $v  = /[0-9]+\.[0-9]+(-pre[0-9]+)?\x00/ ascii
    $s1 = "Lziprecover is a data recovery tool and decompressor for files in the lzip" ascii
    $s2 = "Repaired copy of '%s' written to '%s'" ascii
    $s3 = "Member %s of %s already damaged  (failure pos = %s)" ascii
  condition:
    $h and $v and 2 of ($s*)
}


rule fb_l319_lzop {
  meta:
    extends = "lzop"
    version = "lzop version: v(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /lzop version: v[0-9]+\.[0-9]+/ ascii
    $s1 = "lzop and the LZO library are free software" ascii
    $s2 = "http://www.oberhumer.com/opensource/lzop/" ascii
    $s3 = "this file is a split lzop file" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_pixz {
  meta:
    extends = "pixz"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,8}pixz: Parallel Indexing XZ/ ascii
    $s1 = "pixz: Parallel Indexing XZ compression, fully compatible with XZ" ascii
    $s2 = "pixz only supports CRC-32 checksums" ascii
    $s3 = "https://github.com/vasi/pixz" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_xfsprogs {
  meta:
    extends = "xfsprogs"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]+\.[0-9]+\x00{1,4}extra arguments/ ascii
    $s1 = "V4 filesystems are deprecated and will not be supported by future versions." ascii
    $s2 = "ascii-ci filesystems are deprecated and will not be supported by future versions." ascii
    $s3 = "%s version %s" ascii
    $s4 = "Please try an older xfsprogs." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l319_xxhash {
  meta:
    extends = "xxhash"
    version = "(?P<version>0\\.[0-9]+\\.[0-9]+)[\\s\\S]{0,8}%s %s by %s"
  strings:
    $v  = /0\.[0-9]\.[0-9]+\x00{0,8}%s %s by %s/ ascii
    $s1 = "Create or verify checksums using fast non-cryptographic algorithm xxHash" ascii
    $s2 = "%s: no properly formatted xxHash checksum lines found" ascii
    $s3 = "read xxHash checksum from [files] and check them" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l319_zutils {
  meta:
    extends = "zutils"
    version = "^(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?(?:-rc[0-9]+)?)"
  strings:
    $h  = "Zutils home page: http://www.nongnu.org/zutils/zutils.html" ascii
    $v  = /[0-9]+\.[0-9]+(\.[0-9]+)?(-rc[0-9]+)?\x00/ ascii
    $s1 = "Report bugs to zutils-bug@nongnu.org" ascii
    $s2 = "%s (zutils) %s" ascii
  condition:
    $h and $v and 1 of ($s*)
}

