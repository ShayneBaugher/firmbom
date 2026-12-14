// firmbom YARA rules, lane 120: Wave 1 embedded Linux userspace: support
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l120_fcgiwrap {
  meta:
    name = "fcgiwrap"
    license = "MIT"
    origin = "open-source"
    version = "fcgiwrap version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /fcgiwrap version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Invokes CGI scripts as FCGI." ascii
    $s2 = "fcgiwrap home page: <http://nginx.localdomain.pl/wiki/FcgiWrap>" ascii
    $s3 = "Failed to enable SO_REUSEADDR" ascii
    $s4 = "flushing CGI reply" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l120_fetchmail {
  meta:
    name = "fetchmail"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\W{0,2}IV\\W{0,2}Received"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\x00IV\x00Received/
    $s1 = "This is fetchmail release %s" ascii
    $s2 = "fetchmail: no other fetchmail is running" ascii
    $s3 = "starting fetchmail %s daemon" ascii
    $s4 = "Fetchmail comes with ABSOLUTELY NO WARRANTY" ascii
    $s5 = "fetchmail: can't find a password for %s@%s." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l120_genimage {
  meta:
    name = "genimage"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "GENIMAGE_ROOTPATH" ascii
    $s1 = "Generate filesystem, disk and flash images defined in the" ascii
    $s2 = "Mandatory 'image' option is missing!" ascii
    $s3 = "holes in partitions are only valid for implicit child images!" ascii
    $s4 = "sparse image with %u chunks and %u blocks" ascii
    $s5 = "GENIMAGE_GENISOIMAGE" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l120_glog {
  meta:
    name = "glog"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n = "libglog.so.2" ascii
    $s1 = "put a timestamp at the end of the log file name" ascii
    $s2 = "Write the file header at the start of each log file" ascii
    $s3 = "approx. maximum log file size (in MB). A value of 0 will be silently overridden to 1." ascii
    $s4 = "GLOG_stop_logging_if_full_disk" ascii
    $s5 = "GLOG_colorlogtostderr" ascii
    $s6 = "Check failed: IsGoogleLoggingInitialized() " ascii
  condition:
    $n and 3 of ($s*)
}

rule fb_l120_hddtemp {
  meta:
    name = "hddtemp"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]\\.[0-9]-beta[0-9]+)"
  strings:
    $v = /[0-9]\.[0-9]-beta[0-9]+/
    $s1 = "hddtemp: can't open %1$s: %2$s" ascii
    $s2 = "WARNING: If you are sure it has one, please contact me (hddtemp@guzu.net)." ascii
    $s3 = "================= hddtemp %s ==================" ascii
    $s4 = "/etc/hddtemp.db" ascii
    $s5 = "hddtemp version %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l120_idevicerestore {
  meta:
    name = "idevicerestore"
    license = "LGPL-3.0-only"
    origin = "open-source"
    version = "InetURL/1\\.0 idevicerestore/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /InetURL\/1\.0 idevicerestore\/[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "ERROR: Could not extract WTF" ascii
    $s2 = "ERROR: Unable to send iBEC" ascii
    $s3 = "ERROR: no ipsw file given" ascii
    $s4 = "ERROR: Could not update '%s'" ascii
    $s5 = "https://17.171.36.30/TSS/controller?action=2" ascii
    $s6 = "Bug Reports: <https://github.com/libimobiledevice/idevicerestore/issues>" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l120_ifmetric {
  meta:
    name = "ifmetric"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "ifmetric.c" ascii
    $s1 = "%s is a tool for setting the metrics of all IPv4 routes" ascii
    $s2 = "attached to a given network interface at once." ascii
    $s3 = "Usage: %s <iface> [metric]" ascii
    $s4 = "NETLINK: Received corrupt RTA_PRIORITY payload." ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l120_libusbgx {
  meta:
    name = "libusbgx"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $n = "libusbgx.so.3" ascii
    $s1 = "%s()  Unable to parse udcs " ascii
    $s2 = "%s()  unable to parse %s" ascii
    $s3 = "%s()  allocating function" ascii
    $s4 = "Entity is not empty." ascii
    $s5 = "%s/usb_gadget" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l120_links {
  meta:
    name = "links"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "Links \\((?P<version>[0-9]+\\.[0-9]+);"
  strings:
    $v = /Links \([0-9]+\.[0-9]+; /
    $s1 = "http://links.twibright.com/calibration.html" ascii
    $s2 = "http://links.twibright.com/user_en.html" ascii
    $s3 = "http://links.twibright.com/kalibrace.html" ascii
    $s4 = "toggle displaying of image links (text mode)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l120_log4cpp {
  meta:
    name = "log4cpp"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "liblog4cpp.so.5" ascii
    $s1 = "remote syslog appender" ascii
    $s2 = "daily roll file appender" ascii
    $s3 = "Unable to find category: " ascii
    $s4 = "Invalid appender name (" ascii
    $s5 = "%R %p %c %x: %m%n" ascii
    $s6 = "Unknown layout type '" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l120_multipathd {
  meta:
    name = "multipath-tools"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n = "multipathd" ascii
    $s1 = "%s: multipath map not found" ascii
    $s2 = "%s: path removed from map %s" ascii
    $s3 = "could not create uxsock: %d" ascii
    $s4 = "DM multipath kernel driver must be >= v%u.%u.%u" ascii
    $s5 = "multipath map %s removed externally" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l120_nuttcp {
  meta:
    name = "nuttcp"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "HELO nuttcp v%d.%d.%d" ascii
    $s2 = "nuttcp-data" ascii
    $s3 = "nuttcp6-data" ascii
    $s4 = "no nuttcp HELO message" ascii
    $s5 = "3rd party host '%s' too long" ascii
    $s6 = "stride %s not valid for IPv6" ascii
  condition:
    3 of them
}


rule fb_l120_pigs {
  meta:
    name = "pigpio"
    license = "Unlicense"
    origin = "open-source"
  strings:
    $n = "pigpio initialisation failed" ascii
    $s1 = "%s? unknown command, pigs h for help" ascii
    $s2 = "%s: bad parameter, pigs h for help" ascii
    $s3 = "pigs w 4 1         # set GPIO 4 high" ascii
    $s4 = "pigs r 5           # read GPIO 5" ascii
    $s5 = "PIGPV            Get pigpio library version" ascii
    $s6 = "pigs i2co 1 0x20 0 # get handle to device 0x20 on I2C bus 1" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l120_pimd {
  meta:
    name = "pimd"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Cannot reset PIM flag in kernel" ascii
    $s2 = "Tell a running pimd to reload its configuration" ascii
    $s3 = "Delete PIM neighbor %s on %s (holdtime timeout)" ascii
    $s4 = "All neighbor PIM routers on %s lost, we are the DR now." ascii
    $s5 = "https://github.com/troglobit/pimd/issues" ascii
    $s6 = "Received PIM packet too short (%u bytes) for IP header" ascii
  condition:
    3 of them
}

rule fb_l120_pptp {
  meta:
    name = "pptp-linux"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "pptp version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /pptp version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "pptp: call manager for %s" ascii
    $s2 = "Closing PPTP connection" ascii
    $s3 = "Available pptp options:" ascii
    $s4 = "  --quirks <quirk>	Work around a buggy PPTP implementation" ascii
    $s5 = "Packet timeout %s (%f) out of range: should be between 0.01 and 10 seconds" ascii
    $s6 = "/var/run/pptp/%s:%s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l120_read_edid {
  meta:
    name = "read-edid"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "This is read-edid version %s. Prepare for some fun." ascii
    $s2 = "get-edid, from read-edid %s. Licensed under the GPL." ascii
    $s3 = "Couldn't find an accessible EDID on this %s." ascii
    $s4 = "Your EDID is probably invalid." ascii
    $s5 = "%i-byte EDID successfully retrieved from i2c bus %i" ascii
  condition:
    2 of them
}


rule fb_l120_ulogd2 {
  meta:
    extends = "ulogd"
    nameless = "true"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\W{0,2}ulogd Version"
  strings:
    $v = /[0-9]\.[0-9]\.[0-9]\x00ulogd Version %s/
    $s1 = "registering plugin `%s'" ascii
    $s2 = "pushing `%s' on stack" ascii
    $s3 = "traversing plugin `%s'" ascii
    $s4 = "loading all plugins at %s" ascii
    $s5 = "%s instance already loaded" ascii
    $s6 = "load_plugin: '%s': %s" ascii
    $s7 = "calling stop for %s" ascii
    $s8 = "Input plugin, No keys" ascii
    $s9 = "Output plugin, No keys" ascii
  condition:
    $v and 5 of ($s*)
}

rule fb_l120_utempter {
  meta:
    name = "libutempter"
    license = "LGPL-2.1-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "[ppid=%ld] fcntl: %s" ascii
    $s2 = "[ppid=%ld] pututline: %s" ascii
    $s3 = "[ppid=%ld] parent process should not be init" ascii
    $s4 = "[ppid=%ld] cannot find a valid user with uid=%u" ascii
    $s5 = "[ppid=%ld] cannot find slave pty: %s" ascii
    $s6 = "[ppid=%ld] invalid device name" ascii
    $s7 = "[ppid=%ld] invalid descriptor mode" ascii
    $s8 = "[ppid=%ld] %s belongs to another user" ascii
    $s9 = "[ppid=%ld] invalid host name (contains %#x)" ascii
  condition:
    5 of them
}

