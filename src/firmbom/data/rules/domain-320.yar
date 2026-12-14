// firmbom YARA rules, lane 320: Wave 3 version depth: release versions for existing signatures (storage, iot, wireless)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l320_bottlerocket {
  meta:
    extends = "bottlerocket"
    version = "(?P<version>[0-9]+\\.[0-9]+b[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]{2}b[0-9]{1,2}[\x00]{1,8}BottleRocket version %s/
    $s1 = "BottleRocket version %s" ascii
    $s2 = "Usage: %s [<options>][<housecode>(<list>) <native command> ...]" ascii
    $s3 = "You are not authorized to change the X10 port!" ascii
    $s4 = "House code must be in range [A-P]" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l320_ddcutil {
  meta:
    extends = "ddcutil"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]\.[0-9]\.[0-9]{1,2}\x00{1,8}General Build Options:/
    $s1 = "Starting.  ddcutil version %s" ascii
    $s2 = "ddcutil version: %s" ascii
    $s3 = "Show ddcutil version" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l320_flashprog {
  meta:
    extends = "flashprog"
    version = "v(?P<version>1\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v  = /\x00v1\.[0-9]{1,2}(\.[0-9]{1,2})?\x00/
    $s1 = "Run flashprog -L to view the hardware supported in this flashprog version." ascii
    $s2 = "Note: flashprog can never write if the flash chip isn't" ascii
    $s3 = "Unexpected firmware version %d.%d.%d!" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l320_hidapi {
  meta:
    extends = "hidapi"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00/
    $s1 = "Couldn't create udev context" ascii
    $s2 = "open failed (%s): %s" ascii
    $s3 = "read failed (%s): %s" ascii
    $s4 = "%s/device/report_descriptor" ascii
    $s5 = "libhidapi-hidraw.so" ascii
  condition:
    $v and 3 of ($s*)
}

rule fb_l320_hwinfo {
  meta:
    extends = "hwinfo"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]{2}\.[0-9]{2}[\x00]{1,8}%s\[0x%x/
    $s1 = "libhd version %s%s (%s) [%ld]" ascii
    $s2 = "%s end -----" ascii
    $s3 = "hwinfo" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l320_mt_st {
  meta:
    extends = "mt_st"
    nameless = "true"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}[\x00]{1,8}mt-st v\. %s/
    $s1 = "mt-st v. %s" ascii
    $s2 = "usage: mt [-v] [--version] [-h] [ -f device ] command [ count ]" ascii
    $s3 = "mt: not a character device." ascii
    $s4 = "mt: The tape is write-protected." ascii
    $s5 = "mt: Command not supported by this kernel." ascii
    $s6 = "mt: The device is offline (not powered on, no tape ?)" ascii
    $s7 = "mt: unknown command \"%s\"" ascii
    $s8 = "Tape block size %ld bytes. Density code 0x%x (%s)." ascii
  condition:
    $v and 5 of ($s*)
}

rule fb_l320_open_isns {
  meta:
    extends = "open_isns"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]{1,3}[\x00]{1,8}Open-iSNS version %s/
    $s1 = "Open-iSNS version %s" ascii
    $s2 = "Usage: isnsd [options]" ascii
    $s3 = "Unable to create keystore %s" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l320_partclone {
  meta:
    extends = "partclone"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]\.[0-9]\.[0-9]{1,2}\x00/
    $s1 = "Image created with Partclone v%s" ascii
    $s2 = "Partclone v%s http://partclone.org" ascii
    $s3 = "This is not partclone image." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l320_sdparm {
  meta:
    extends = "sdparm"
    version = "(?P<version>[0-9]+\\.[0-9]+) [0-9]{8} \\[svn: r[0-9]+\\]"
  strings:
    $v  = /[0-9]+\.[0-9]+ [0-9]{8} \[svn: r[0-9]+\]/
    $s1 = "Available vendors:" ascii
    $s2 = "<< for more usages, see 'sdparm -hh' >>" ascii
    $s3 = "requires lk 2.4 (sg driver) or lk 2.6" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l320_testdisk {
  meta:
    extends = "testdisk"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[A-Z][a-z]+ 20[0-9]{2}[\x00]{1,8}[0-9]\.[0-9]{1,2}\x00/
    $s1 = "TestDisk %s, Data Recovery Utility, %s" ascii
    $s2 = "Please quit TestDisk and reboot your computer before trying to fix the MFT." ascii
    $s3 = "Use it ONLY IF TestDisk and Windows failed to access this filesystem." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l320_tgt {
  meta:
    extends = "tgt"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x001\.0\.[0-9]{1,2}\x00/
    $s1 = "Linux SCSI Target framework daemon, version %s" ascii
    $s2 = "-V, --version           print version and exit" ascii
    $s3 = "tgtd" ascii
  condition:
    $v and 2 of ($s*)
}

