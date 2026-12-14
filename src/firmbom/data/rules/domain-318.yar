// firmbom YARA rules, lane 318: Wave 3 version depth: release versions for existing signatures (system, filesystem)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l318_autofs {
  meta:
    extends = "autofs"
    version = "^(?P<version>5\\.1\\.[0-9]{1,2})$"
  strings:
    $v  = /5\.1\.[0-9][0-9]?/
    $s1 = "Linux automount version %s" ascii
    $s2 = "Starting automounter version %s, master map %s" ascii
    $s3 = "mount -t autofs -s  -o %s automount %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_erofs_utils {
  meta:
    extends = "erofs_utils"
    version = "^(?P<version>1\\.[0-9]{1,2}(\\.[0-9]{1,2})?)$"
  strings:
    $v  = /1\.[0-9]\.?[0-9]?/
    $s1 = "<E> erofs: invalid UUID %s" ascii
    $s2 = "<E> erofs: invalid gid %s" ascii
    $s3 = "<E> erofs: failed to parse exclude path: %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_exfat_utils {
  meta:
    extends = "exfat_utils"
    version = "^(?P<version>1\\.[0-9]\\.[0-9])$"
  strings:
    $v  = /1\.[0-9]\.[0-9]/
    $n  = "exFAT file system is not found" ascii
    $s1 = "Copyright (C) 2011-2018  Andrew Nayenko" ascii
    $s2 = "zero clusters count passed" ascii
    $s3 = "zero difference passed" ascii
  condition:
    $v and $n and 2 of ($s*)
}

rule fb_l318_exfatprogs {
  meta:
    extends = "exfatprogs"
    version = "^(?P<version>1\\.[0-9]\\.[0-9])$"
  strings:
    $v  = /1\.[0-9]\.[0-9]/
    $s1 = "exfatprogs version : %s" ascii
    $s2 = "exFAT format complete!" ascii
    $s3 = "Bad fs_name in boot sector, which does not describe a valid exfat filesystem" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_genromfs {
  meta:
    extends = "genromfs"
    version = "^(?P<version>0\\.5\\.[0-9]{1,2})$"
  strings:
    $v  = /0\.5\.[0-9]/
    $n  = "genromfs %s" ascii
    $s1 = "Create a romfs filesystem image from a directory" ascii
    $s2 = "Align has to be at least 16 bytes and a power of two" ascii
    $s3 = "Report bugs to chexum@shadow.banki.hu" ascii
  condition:
    $v and $n and 2 of ($s*)
}


rule fb_l318_hfsprogs {
  meta:
    extends = "hfsprogs"
    nameless = "true"
    version = "^(?P<version>540\\.[0-9]+)"
  strings:
    $v  = /540\.[0-9]\.?[a-zA-Z0-9-]{0,8}/
    $s1 = "QUICKCHECK ONLY; NO HFS SIGNATURE FOUND" ascii
    $s2 = "%s/Library/Logs/fsck_hfs.log" ascii
    $s3 = "%s: fsck_hfs run at %s" ascii
    $s4 = "%s: UNEXPECTED INCONSISTENCY; RUN fsck_hfs MANUALLY." ascii
    $s5 = "Checking Journaled HFS Plus volume." ascii
    $s6 = "Checking non-journaled HFS Plus Volume." ascii
    $s7 = "I can't understand this version of HFS Plus" ascii
    $s8 = "HFS wrapper volume needs repair" ascii
    $s9 = "fsck_hfs: Volume is journaled.  No checking performed." ascii
  condition:
    $v and 5 of ($s*)
}
rule fb_l318_inotify_tools {
  meta:
    extends = "inotify_tools"
    version = "^(?P<version>3\\.[0-9]{2}(\\.[0-9]{1,2}){0,2})$"
  strings:
    $v  = /3\.[0-9][0-9]/
    $s1 = "Couldn't open /dev/null: %s" ascii
    $s2 = "versions of inotifywait is now turned on by default." ascii
    $s3 = "Couldn't initialize inotify.  Are you running Linux 2.6.13 or later, and was the" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_jfsutils {
  meta:
    extends = "jfsutils"
    nameless = "true"
    version = "^(?P<version>1\\.1\\.[0-9]{1,2})$"
  strings:
    $v  = /1\.1\.[0-9][0-9]/
    $s1 = "The superblock does not describe a correct jfs file system." ascii
    $s2 = "If device %s is valid and contains a jfs file system," ascii
    $s3 = "jfs_fsck cannot access file system description file to determine mount" ascii
    $s4 = "status and file system type of device %s.  jfs_fsck will continue." ascii
    $s5 = "%s is mounted and the file system is not type JFS." ascii
    $s6 = "Running jfs_fsck on a mounted file system" ascii
    $s7 = "or on a file system other than JFS" ascii
    $s8 = "The type of file system for the device is JFS." ascii
    $s9 = "JFS_LOGDUMP: The current JFS log has been dumped into ./jfslog.dmp" ascii
  condition:
    $v and 5 of ($s*)
}


rule fb_l318_mhddfs {
  meta:
    extends = "mhddfs"
    version = "^(?P<version>0\\.1\\.[0-9]{1,2})$"
  strings:
    $v  = /0\.1\.[0-9][0-9]/
    $s1 = "mhddfs version: %s" ascii
    $s2 = "mhddfs: can not stat '%s': %s" ascii
    $s3 = "mhddfs: directory '%s' added to list" ascii
    $s4 = "mhddfs: move size limit %lld bytes" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_mtools {
  meta:
    extends = "mtools"
    version = "^(?P<version>4\\.0\\.[0-9]{1,2})$"
  strings:
    $v  = /4\.0\.[0-9][0-9]?/
    $s1 = "Mtools version %s, dated %s" ascii
    $s2 = "/etc/default/mtools.conf" ascii
    $s3 = "mtools_fat_compatibility=%d" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_nilfs_utils {
  meta:
    extends = "nilfs_utils"
    version = "^(?P<version>2\\.2\\.[0-9]{1,2})$"
  strings:
    $v  = /2\.2\.[0-9][0-9]?/
    $n  = "nilfs-utils" ascii
    $s1 = "Error: invalid feature set option: %s" ascii
    $s2 = "Error: too few blocks per segment: %d" ascii
    $s3 = "Error: too small reserved segments percentage: %d" ascii
  condition:
    $v and $n and 2 of ($s*)
}


rule fb_l318_ntfs_3g {
  meta:
    extends = "ntfs_3g"
    version = "^(?P<version>20[0-9]{2}\\.[0-9]{1,2}\\.[0-9]{1,2}(AR\\.[0-9]+)?)$"
  strings:
    $v  = /20[0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}/
    $s1 = "Please see the details in the manual (type: man ntfs-3g)." ascii
    $s2 = "Example: ntfs-3g /dev/sda1 /mnt/windows" ascii
    $s3 = "HINT: You should be root, or make ntfs-3g setuid root, or load the FUSE" ascii
    $s4 = "WARNING: blksize option is ignored because ntfs-3g must calculate it." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l318_sleuthkit {
  meta:
    extends = "sleuthkit"
    version = "^(?P<version>4\\.[0-9]{1,2}\\.[0-9]{1,2})$"
  strings:
    $v  = /4\.[0-9][0-9]?\.[0-9]/
    $s1 = "The Sleuth Kit ver %s" ascii
    $s2 = "Error creating Sleuth Kit error string (Errno: %d)" ascii
    $s3 = "See http://wiki.sleuthkit.org/index.php?title=YAFFS2 for help on Yaffs2 configuration" ascii
  condition:
    $v and 2 of ($s*)
}

