// firmbom YARA rules, lane 117: Wave 1 embedded Linux userspace: utils
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l117_base16384 {
  meta:
    id = "yara:fb_l117_base16384"
    name = "base16384"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "Base16384 (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\("
  strings:
    $v  = /Base16384 [0-9]+\.[0-9]+\.[0-9]+ \(/
    $s1 = "Copyright (c) 2022-2023 Fumiama Minamoto." ascii
    $s2 = "base16384 [-edt] [inputfile] [outputfile]" ascii
    $s3 = "show spend time" ascii
    $s4 = "spend time: %lums" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l117_bluelog {
  meta:
    id = "yara:fb_l117_bluelog"
    name = "bluelog"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Bluelog is a Bluetooth site survey tool, designed to tell you how" ascii
    $s2 = "Starting Bluelog Live..." ascii
    $s3 = "Another instance of Bluelog is already running!" ascii
    $s4 = "Scan window is out of range. See README." ascii
    $s5 = "Unable to kill Bluelog process. Check permissions." ascii
    $s6 = "Device %s discovered with no name, will retry" ascii
  condition:
    3 of ($s*)
}


rule fb_l117_e2tools {
  meta:
    id = "yara:fb_l117_e2tools"
    name = "e2tools"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Usage: e2tools <command> [OPTION...]" ascii
    $s2 = "e2tools command not implemented" ascii
    $s3 = "Usage: e2ls [-acDfilnrtZ][-d dir] file" ascii
    $s4 = "Usage: e2ln [-vfs] source destination" ascii
    $s5 = "Error creating regular expression for %s" ascii
    $s6 = "Error encountered copying files" ascii
  condition:
    3 of ($s*)
}


rule fb_l117_fatcat {
  meta:
    id = "yara:fb_l117_fatcat"
    name = "fatcat"
    license = "MIT"
    origin = "open-source"
    version = "fatcat v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+),"
  strings:
    $v  = /fatcat v[0-9]+\.[0-9]+\.[0-9]+, Gregwar/
    $s1 = "Usage: fatcat disk.img [options]" ascii
    $s2 = "Searching for damaged files & directories" ascii
    $s3 = "Writing next cluster of %u from %u to %u" ascii
    $s4 = "There is no orphaned chains, disk seems clean!" ascii
    $s5 = "Running the recursive differential analysis..." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l117_fatresize {
  meta:
    id = "yara:fb_l117_fatresize"
    name = "fatresize"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "fatresize (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /fatresize [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Resize an FAT16/FAT32 volume non-destructively:" ascii
    $s2 = "You must specify exactly one existing device." ascii
    $s3 = "%s is not valid FAT16/FAT32 partition." ascii
    $s4 = "Partition %s is being used.  You must unmount it before you modify it with Parted." ascii
    $s5 = "Resizing file system." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l117_setserial {
  meta:
    id = "yara:fb_l117_setserial"
    name = "setserial"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "setserial version (?P<version>[0-9]+\\.[0-9]+),"
  strings:
    $v  = /setserial version [0-9]+\.[0-9]+, [0-9]{2}-[A-Za-z]{3}-[0-9]{4}/
    $s1 = "setserial: unable to check cardctl (fork)" ascii
    $s2 = "Multiport config for irq %d:" ascii
    $s3 = "Valid keywords after set_multiport are:" ascii
    $s4 = "Wild interrupts found: " ascii
    $s5 = "Cannot scan for wild interrupts" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l117_tini {
  meta:
    id = "yara:fb_l117_tini"
    name = "tini"
    license = "MIT"
    origin = "open-source"
    version = "tini version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /tini version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Tini is not running as PID 1 and isn't registered as a child subreaper." ascii
    $s2 = "Zombie processes will not be re-parented to Tini, so zombie reaping won't work." ascii
    $s3 = "Failed to register as child subreaper: %s" ascii
    $s4 = "Child was dead when forwarding signal" ascii
    $s5 = "PR_SET_CHILD_SUBREAPER is unavailable on this platform. Are you using Linux >= 3.4?" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l117_watchdog {
  meta:
    id = "yara:fb_l117_watchdog"
    name = "watchdog"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "WATCHDOG PANIC: still alive after sleeping %d seconds" ascii
    $s2 = "WATCHDOG PANIC: failed to reboot, trying hard-reset" ascii
    $s3 = "trying watchdog time-out success for %d" ascii
    $s4 = "Warning: watchdog now set to %d seconds, should be more than double interval = %d" ascii
    $s5 = "hardware watchdog identity: %s" ascii
    $s6 = "cannot get watchdog identity (errno = %d = '%s')" ascii
  condition:
    3 of ($s*)
}

