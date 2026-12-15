// firmbom YARA rules, lane 111: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l111_inadyn {
  meta:
    extends = "inadyn"
    upstream = "https://github.com/troglobit/inadyn"
    version = "inadyn/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) https://github\\.com/troglobit/inadyn/issues"
  strings:
    $v  = /inadyn\/[0-9]+\.[0-9]+\.[0-9]+ https:\/\/github\.com\/troglobit\/inadyn\/issues/
    $s1 = "Cannot guarantee DDNS server won't lock you out for excessive updates." ascii
    $s2 = "Failed setting up %s DDNS provider, skipping." ascii
    $s3 = "Cannot find an DDNS plugin for provider '%s'" ascii
    $s4 = "Communication with checkip server %s failed, run again with 'inadyn -l debug' if problem persists" ascii
    $s5 = "Guessing DDNS plugin '%s' from '%s'" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l111_iucode_tool {
  meta:
    name = "iucode-tool"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    upstream = "https://gitlab.com/iucode-tool/iucode-tool"
    version = "iucode_tool (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l111_iucode_tool"
  strings:
    $v  = /iucode_tool [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "%s: microcode scan: found %lu microcode block(s) with %lu microcode(s), total size: %zu bytes" ascii
    $s2 = "%s: warning: All microcodes in %s were skipped, file unchanged" ascii
    $s3 = "%s: No valid microcodes were selected, nothing to do..." ascii
    $s4 = "%s: Writing microcode firmware file(s) into %s" ascii
    $s5 = "%s: aborting microcode processing..." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l111_janus_gateway {
  meta:
    name = "janus-gateway"
    license = "GPL-3.0-only"
    origin = "open-source"
    upstream = "https://github.com/meetecho/janus-gateway"
    id = "yara:fb_l111_janus_gateway"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
    version_strings = "$ver"
  strings:
    $ver = /[0-9]\.[0-9]\.[0-9]{1,2}\x00+[A-Za-z]{3} [A-Za-z]{3} [ 0-9]{2} [0-9:]{8} UTC [0-9]{4}\x00+not-a-git-repo/
    $n  = "Janus WebRTC Server" ascii
    $s1 = "Janus version: %d (%s)" ascii
    $s2 = "Running Janus as a daemon" ascii
    $s3 = "Invalid Janus API request - %s(%d,%d): %s" ascii
    $s4 = "Forcing Janus to use a TURN server is not allowed" ascii
    $s5 = "Public name of this Janus instance (default=MyJanusInstance)" ascii
    $s6 = "Error launching Janus (error code %d), check the logs for more details" ascii
  condition:
    $n and 2 of ($s*) and ($ver or true)
}


rule fb_l111_jbig2dec {
  meta:
    name = "jbig2dec"
    license = "AGPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l111_jbig2dec"
  strings:
    $n  = "jbig2dec" ascii
    $s1 = "Usage: jbig2dec [options] <file.jbig2>" ascii
    $s2 = "unable to process jbig2 page stream" ascii
    $s3 = "unable to read jbig2 global stream" ascii
    $s4 = "jbig2dec WARNING could not duplicate message" ascii
    $s5 = "print the structure of the jbig2 file" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l111_jhead {
  meta:
    name = "jhead"
    license = "LicenseRef-public-domain"
    origin = "open-source"
    version = "Jhead version: (?P<version>[0-9]+\\.[0-9]+)"
    id = "yara:fb_l111_jhead"
  strings:
    $v  = /Jhead version: [0-9]+\.[0-9]+/
    $s1 = "Jhead is a program for manipulating settings and thumbnails in Exif jpeg headers" ascii
    $s2 = "Thumbnail removed with Jhead 1.3 or earlier" ascii
    $s3 = "jhead -cmd \"mogrify -quality 80 &i\" *.jpg" ascii
    $s4 = "Example: jhead -ts2001:01:01-12:00:00 foo.jpg" ascii
    $s5 = "Use jhead -h for list of arguments" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l111_jimtcl_jimsh {
  meta:
    name = "jim-tcl"
    license = "BSD-2-Clause"
    origin = "open-source"
    upstream = "https://github.com/msteveb/jimtcl"
    id = "yara:fb_l111_jimtcl"
  strings:
    $n  = "jimsh version %d.%d" ascii
    $s1 = "proc _jimsh_init {} {" ascii
    $s2 = "initjimsh.tcl" ascii
    $s3 = "set jim::exe [file join [pwd] $jim::argv0]" ascii
    $s4 = "if {[exists jim::argv0]} {" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l111_jimtcl_lib {
  meta:
    name = "jim-tcl"
    license = "BSD-2-Clause"
    origin = "open-source"
    upstream = "https://github.com/msteveb/jimtcl"
    id = "yara:fb_l111_jimtcl"
  strings:
    $n  = "Welcome to Jim version %d.%d" ascii
    $s1 = "upvar jim::defer v" ascii
    $s2 = "if {[exists ::jim::exe]} {" ascii
    $s3 = "%s: invalid open mode '%s'" ascii
    $s4 = "jim::lineedit" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l111_jitterentropy {
  meta:
    name = "jitterentropy-library"
    license = "BSD-3-Clause OR GPL-2.0-only"
    origin = "open-source"
    upstream = "https://github.com/smuellerDD/jitterentropy-library"
    id = "yara:fb_l111_jitterentropy"
  strings:
    $n  = "libjitterentropy.so.3" ascii
    $s1 = "\"JENT_DISABLE_MEMORY_ACCESS\": %s," ascii
    $s2 = "\"JENT_FORCE_INTERNAL_TIMER\": %s," ascii
    $s3 = "\"JENT_FORCE_FIPS\": %s," ascii
    $s4 = "\"JENT_NTG1\": %s," ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l111_kexec {
  meta:
    extends = "kexec_tools"
    origin = "open-source"
    version = "kexec-tools (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l111_kexec"
  strings:
    $v  = /kexec-tools [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Usage: kexec [OPTION]... [kernel]" ascii
    $s2 = "kexec_file_load failed: %s" ascii
    $s3 = "There is kexec kernel loaded, make sure you are in kexeced kernel." ascii
    $s4 = "kexec can only decompress gziped, lzma and zstd images" ascii
    $s5 = "--load-jump-back-helper not supported with kexec_file_load" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l111_nbd_client {
  meta:
    extends = "nbd"
    upstream = "https://github.com/NetworkBlockDevice/nbd"
    version = "nbd (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /nbd [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Couldn't resolve the nbd netlink family, make sure the nbd module is loaded and your nbd driver supports the netlink interface." ascii
    $s2 = "It looks like you're trying to connect to an oldstyle server. This is no longer supported since nbd 3.10." ascii
    $s3 = "Unknown reply to NBD_OPT_GO received, ignoring" ascii
    $s4 = "Warning: unknown option '%s' found in nbdtab file" ascii
    $s5 = "Usage: nbd-client -name|-N name host [port] nbd_device" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l111_pianod {
  meta:
    name = "pianod"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "pianod version (?P<version>[0-9]+\\.[0-9]+)"
    id = "yara:fb_l111_pianod"
  strings:
    $v  = /pianod version [0-9]+\.[0-9]+/
    $s1 = "pianod: CA file/path not found(%d): %s" ascii
    $s2 = "pianod: CA parse error(-0x%x) for '%s'" ascii
    $s3 = "Usage: %s [-v] [-n user] [-g groups]  [-p port] [-i startscript] [-u userfile] [-c clientdir]" ascii
    $s4 = "pianod 174.09-sc. Welcome!" ascii
    $s5 = "user '%s' not found when invoking pianod as root." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l111_progress {
  meta:
    name = "progress"
    license = "MIT"
    origin = "open-source"
    upstream = "https://github.com/Xfennec/progress"
    id = "yara:fb_l111_progress"
  strings:
    $n  = "progress - Coreutils Viewer" ascii
    $s1 = "Shows progress on file manipulations (cp, mv, dd, ...)" ascii
    $s2 = "Multiple options allowed for: -a -c -p -i. Use PROGRESS_ARGS for permanent arguments." ascii
    $s3 = "Unable to parse PROGRESS_ARGS environment variable." ascii
    $s4 = "Usage: %s [-qdwmM] [-W secs] [-c command] [-p pid]" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l111_pthsem {
  meta:
    name = "GNU Pth"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    upstream = "https://www.gnu.org/software/pth/"
    id = "yara:fb_l111_pthsem"
  strings:
    $m1 = "**Pth** SCHEDULER INTERNAL ERROR: no more thread(s) available to schedule!?!?" ascii
    $m2 = "| Thread Queue RUNNING:" ascii
    $f1 = "pth_msgport_reply" ascii
    $f2 = "pth_uctx_make" ascii
    $f3 = "pth_cancel_state" ascii
  condition:
    $m1 and ($m2 or 2 of ($f*))
}

