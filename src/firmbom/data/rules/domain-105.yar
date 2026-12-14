// firmbom YARA rules, lane 105: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l105_arpwatch {
  meta:
    name = "arpwatch"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n = "From: arpwatch (Arpwatch %s)" ascii
    $a = "reused old ethernet address" ascii
    $b = "changed ethernet address" ascii
    $c = "%s sent wrong arp op %d" ascii
    $d = "Link layer type %d not ethernet or fddi" ascii
    $e = "/var/lib/arpwatch" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_curlftpfs {
  meta:
    name = "curlftpfs"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "curlftpfs" ascii
    $a = "in read/write mode we cannot read from a file that has already been written to" ascii
    $b = "CurlFtpFS cache options:" ascii
    $c = "curlftpfs %s libcurl/%s fuse/%u.%u" ascii
    $d = "ftpfs_flush: check filesize problem" ascii
    $e = "unrecognized ftp file method '%s', using default" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_cwiid_lib {
  meta:
    id = "yara:fb_l105_cwiid"
    name = "cwiid"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "libcwiid.so.1" ascii
    $a = "Nintendo RVL-CNT-01" ascii
    $b = "Received unexpected extension report" ascii
    $c = "Handshake expected, non-handshake received" ascii
    $d = "Unsupported report type received (interleaved data)" ascii
    $e = "Non-successful handshake" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_cwiid_wminput {
  meta:
    id = "yara:fb_l105_cwiid"
    name = "cwiid"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "libcwiid.so.1" ascii
    $a = "wminput is a program that allows you to use a wiimote as a standard input device" ascii
    $b = "Put Wiimote in discoverable mode now (press 1+2)..." ascii
    $c = "Automatically try reconnect after wiimote disconnect." ascii
    $d = "Error on wiimote disconnect" ascii
    $e = "Unable to load plugin exec function: not callable" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_dahdi {
  meta:
    name = "dahdi"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s = "/sys/bus/dahdi_devices/devices" ascii
    $a = "Unable to create 'dahdi_cfg' mutex" ascii
    $b = "Failed to wait for 'dahdi_cfg' mutex after creating dynamic spans" ascii
    $c = "  -S <spanno>       -- Only configure specified span" ascii
    $d = "  -C <chan_list>    -- Only configure specified channels" ascii
    $e = "Notice: Configuration file is %s" ascii
  condition:
    $s and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_darkhttpd {
  meta:
    name = "darkhttpd"
    license = "ISC"
    origin = "open-source"
    version = "darkhttpd/(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /darkhttpd\/[0-9]+\.[0-9]+/
    $a = "/path/to/wwwroot [flags]" ascii
    $b = "Locks server into wwwroot directory for added security." ascii
    $c = "Do not serve listing if directory is requested." ascii
    $d = "Files with unknown extensions are served as this mimetype." ascii
    $e = "Parses specified file for extension-MIME associations." ascii
  condition:
    $v and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_dc3dd {
  meta:
    name = "dc3dd"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $n = "dc3dd" ascii
    $a = "%lu occurrences while reading %s from sector %lu to sector %lu %s" ascii
    $b = "%12lu bytes ( %3s ) hashed ( %2.0f%% ), %4.0f s, %s/s %s" ascii
    $c = "cannot combine wipe= or hwipe= and of=, hof=, ofs= or hofs=" ascii
    $d = "hof=, hofs=, or hwipe= specified without hash algorithm(s) selection" ascii
    $e = "cannot specify ofsz= when output is stdout" ascii
    $f = "cannot combine app=on and ofs= or hofs=" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e,$f)
}


rule fb_l105_dcron {
  meta:
    name = "dcron"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "dillon's cron daemon (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /dillon's cron daemon [0-9]+\.[0-9]+/
    $a = "unable to parse timestamp (user %s job %s)" ascii
    $b = "unable to prod for user %s: no crontab" ascii
    $c = "unable to create mail file %s: cron output for user %s %s to /dev/null" ascii
    $d = "failed parsing crontab for user %s: writing timestamp requires job %s to be named" ascii
    $e = "/var/run/dcron.pid" ascii
  condition:
    $v and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_dhcpdump {
  meta:
    name = "dhcpdump"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "dhcpdump (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /dhcpdump [0-9]+\.[0-9]+/
    $a = "    -t track DHCP sessions and their transactions" ascii
    $b = "-j and -t can not be combined" ascii
    $c = "    -j prints one JSON object per DHCP packet per line" ascii
    $d = "-Z: not privileged enough to become" ascii
    $e = "Can not capture from interface" ascii
  condition:
    $v and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_dieharder {
  meta:
    name = "dieharder"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "libdieharder.so.3" ascii
    $a = "Installed dieharder tests:" ascii
    $b = "# choose_rng(): Creating and seeding gennum %s" ascii
    $c = "dieharder [-a] [-d dieharder test number] [-f filename] [-B]" ascii
    $d = "-r 1 RGB Timing test (times the rng)" ascii
    $e = "Example Dieharder Test" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_dillo {
  meta:
    name = "dillo"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "Dillo/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /Dillo\/[0-9]+\.[0-9]+\.[0-9]+/
    $a = "Dillo: Good HTML!" ascii
    $b = "Dillo Save: File exists!" ascii
    $c = "Dillo: Detected HTML errors" ascii
    $d = "Dillo: error reading %s: %s" ascii
    $e = "Dillo: Save Link as File" ascii
    $f = "Dillo: normal exit!" ascii
  condition:
    $v and 2 of ($a,$b,$c,$d,$e,$f)
}


rule fb_l105_dlib {
  meta:
    name = "dlib"
    license = "BSL-1.0"
    origin = "open-source"
  strings:
    $n = "libdlib.so.19" ascii
    $a = "Two fatal errors have been detected, the first was inappropriately ignored." ascii
    $b = "terminated immediately and you should go fix this buggy program." ascii
    $c = "The error message from this fatal error was:" ascii
    $d = "error occurred in the base64 object" ascii
    $e = "USER_ERROR__inconsistent_build_configuration__see_dlib_faq_1_" ascii
    $f = "error occurred in the entropy_encoder object" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e,$f)
}


rule fb_l105_hwclock {
  meta:
    name = "hwclock"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "util-linux (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /util-linux [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n = "hwclock debug mask: 0x%04x" ascii
    $a = "Not adjusting drift factor because the --update-drift option was not used." ascii
    $b = "Clock drift factor was calculated as %f seconds/day." ascii
    $c = "Calculated Hardware Clock drift is %ld.%06ld seconds" ascii
    $d = "Calling settimeofday(NULL, %d) to set the kernel timezone." ascii
    $e = "in spite of a drift factor of %f seconds/day." ascii
  condition:
    $v and $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_iputils_arping {
  meta:
    extends = "iputils"
    version = "(?P<version>20[0-9]{6})"
  strings:
    $v = /20[0-9]{6}/ ascii
    $i = "iputils" ascii
    $a = "ARPING %s " ascii
    $b = "Interface \"%s\" is not ARPable (no ll address)" ascii
    $c = "no source address in not-DAD mode" ascii
    $d = "WARNING: interface is ignored" ascii
    $e = "For more details see arping(8)." ascii
  condition:
    $v and $i and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_ledctl {
  meta:
    name = "ledmon"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n = "/var/log/ledctl.log" ascii
    $a = "Intel(R) Enclosure LED Control Application %s %s" ascii
    $b = "Ledctl will change state only for given devices." ascii
    $c = "Led state: %s is already set for the slot." ascii
    $d = "Displays list of controllers detected by ledmon." ascii
    $e = "Bugs should be reported at: https://github.com/intel/ledmon/issues" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}


rule fb_l105_rdate {
  meta:
    name = "rdate"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Usage: %s [-46acnpsv] [ -b sec ] [-o port] [ -t msec ] host" ascii
    $s2 = "  -n: use SNTP instead of RFC868 time protocol" ascii
    $s3 = "  -o num: override time port with num" ascii
    $s4 = "Not enough valid responses received in time" ascii
    $s5 = "Inconsistent times received from NTP server" ascii
    $s6 = "Unable to get a reasonable time estimate" ascii
    $s7 = "Invalid NTP packet size, packet rejected" ascii
    $s8 = "Received NTP version %u, need %u or lower" ascii
    $s9 = "Ignoring NTP server with alarm flag set" ascii
    $s10 = "Invalid NTP server mode, packet rejected" ascii
  condition:
    6 of ($s*)
}


rule fb_l105_rfkill {
  meta:
    name = "rfkill"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "util-linux (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /util-linux [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $p = "/sys/class/rfkill/rfkill%u/%s" ascii
    $a = "Tool for enabling and disabling wireless devices." ascii
    $b = "wrong size of rfkill event: %zu < %zu" ascii
    $c = "Hard blocked: %s" ascii
  condition:
    $v and $p and 1 of ($a,$b,$c)
}


rule fb_l105_units {
  meta:
    name = "units"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $a = "unit '%s' in units file '%s' on line %d ignored.  It starts with a digit" ascii
    $b = "%s: function '%s' defined on line %d of '%s' has range with no units." ascii
    $c = "function '%s' defined on line %d of '%s' has domain interval without corresponding units." ascii
    $d = "GNU Units version %s" ascii
    $e = "    -s, --strict         suppress reciprocal unit conversion (e.g., Hz<->s)" ascii
    $f = "    -n, --nolists        disable conversion to unit lists" ascii
  condition:
    $a and 2 of ($b,$c,$d,$e,$f)
}

