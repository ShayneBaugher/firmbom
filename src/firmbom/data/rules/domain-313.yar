// firmbom YARA rules, lane 313: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l313_libfuse {
  meta:
    extends = "libfuse"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00+(--help|modules=%s)/
    $s1 = "FUSE library version %s" ascii
    $s2 = "fuse: unsupported protocol version: %u.%u" ascii
    $s3 = "fuse: failed to exec fusermount3" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l313_libgtop {
  meta:
    extends = "libgtop"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00+Libgtop %s server version/
    $s1 = "Libgtop %s server version %s (%u,%u,%u,%u)." ascii
    $s2 = "server version is not %s" ascii
    $s3 = "Requested %u bytes but got %u." ascii
    $s4 = "libgtop-2.0.so.11" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l313_libqb {
  meta:
    extends = "libqb"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]\.[0-9]\.[0-9]{1,2}\x00+reclaim_fn/
    $s1 = "couldn't create circular mmap on %s" ascii
    $s2 = "Wrong file header version. Expected %d got %d" ascii
    $s3 = "libqb.so.100" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l313_libubox {
  meta:
    extends = "libubox"
    version = "libubox-(?P<version>[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{8})/"
  strings:
    $v = /libubox-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]{8}\/[a-z0-9_]{1,12}\.c/
    $s1 = "BUG: inactive task added without run() callback" ascii
    $s2 = "dest && targsize > 0" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l313_linux_quota {
  meta:
    extends = "linux_quota"
    version = "(?P<version>4\\.[0-9]{2})"
  strings:
    $v = /4\.[0-9]{2}\x00+Compiled with:/
    $s1 = "Disk quotas for %s %s (%cid %u): %s" ascii
    $s2 = "Over block quota on" ascii
    $s3 = "File limit reached on" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l313_lm_sensors {
  meta:
    extends = "lm_sensors"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
  strings:
    $v = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "Undeclared bus id referenced" ascii
    $s2 = "Allocating new elements" ascii
    $s3 = "libsensors.so.5" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l313_lsof {
  meta:
    extends = "lsof"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /[0-9]\.[0-9]{1,2}\.[0-9]\x00+(%s %s|\{"lsof_version)/
    $s1 = "https://github.com/lsof-org/lsof" ascii
    $s2 = "%s: WARNING: can't lstat(" ascii
    $s3 = "%s: unknown protocol name (%s) in: -i " ascii
    $s4 = "%s: unknown host name (%s) in: -i " ascii
    $s5 = "%s: TCP=%d and UDP=%d %s ports conflict;" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l313_lxcfs {
  meta:
    extends = "lxcfs"
    version = "\"(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\""
  strings:
    $v = /\x00\x22[0-9]+\.[0-9]+\.[0-9]+\x22\x00/
    $s1 = "Specifying -o multiple times is unsupported" ascii
    $s2 = "Both --debug and --forgreound specified" ascii
    $s3 = "lxcfs is a FUSE-based proc, sys and cgroup virtualizing filesystem" ascii
  condition:
    $v and 2 of ($s*)
}

