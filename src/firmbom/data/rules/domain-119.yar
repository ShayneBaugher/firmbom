// firmbom YARA rules, lane 119: Wave 1 embedded Linux userspace: support, utils
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l119_aoetools {
  meta:
    id = "yara:fb_l119_aoetools"
    name = "aoetools"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n  = "/usr/lib/debug/.dwz/arm-linux-gnueabihf/aoetools.debug" ascii
    $s1 = "usage: aoecfg [-c cmd] [-s cfgstr] [-t timeout] [shelf slot] [net]" ascii
    $s2 = "aoecfg Error: \"%s\" %s" ascii
    $s3 = "skipping %s, discover failure: %s" ascii
    $s4 = "is only capable of %d byte payloads" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l119_arptables {
  meta:
    id = "yara:fb_l119_arptables"
    name = "arptables"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Perhaps arptables or your kernel needs to be upgraded." ascii
    $s2 = "arptables: malloc failed" ascii
    $s3 = "arptables: calloc failed" ascii
    $s4 = "%s v%s (legacy)" ascii
  condition:
    3 of them
}


rule fb_l119_clinfo {
  meta:
    id = "yara:fb_l119_clinfo"
    name = "clinfo"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "clinfo version (?P<version>[0-9.]+)"
  strings:
    $v  = /clinfo version [0-9.]+/
    $s1 = "Display properties of all available OpenCL platforms and devices" ascii
    $s2 = "Usage: clinfo [options ...]" ascii
    $s3 = "NOTE:\tyour OpenCL library declares to support OpenCL %u.%u," ascii
    $s4 = "but some installed platforms support OpenCL %u.%u." ascii
    $s5 = "ICD loader Version" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l119_cpulimit {
  meta:
    id = "yara:fb_l119_cpulimit"
    name = "cpulimit"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "CPUlimit version %1.1f" ascii
    $s2 = "CPUlimit default HZ value %d" ascii
    $s3 = "cpulimit is run with admin rights." ascii
    $s4 = "Error: Process %d detected, but you don't have permission to control it" ascii
    $s5 = "Child process %ld done, cleaning up." ascii
    $s6 = "Usage: %s TARGET [OPTIONS...] [-- PROGRAM]" ascii
  condition:
    3 of them
}


rule fb_l119_curlpp {
  meta:
    id = "yara:fb_l119_curlpp"
    name = "curlpp"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "libcurlpp.so.1" ascii
    $s1 = "You are trying to set an unset option to a handle" ascii
    $s2 = "You are trying to retreive the value of an unset option" ascii
    $s3 = "You are trying to update an option to an incompatible option" ascii
    $s4 = "This option was not available at compile time." ascii
    $s5 = "cannot initialize curlpp" ascii
    $s6 = "unable to get the environnement string" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l119_dropwatch {
  meta:
    id = "yara:fb_l119_dropwatch"
    name = "dropwatch"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Unable to find NET_DM family, dropwatch can't work" ascii
    $s2 = "%d drops at location %p [software]" ascii
    $s3 = "%d drops at %s [hardware]" ascii
    $s4 = "drop reason: %s" ascii
    $s5 = "Truncation length: %u" ascii
  condition:
    3 of them
}


rule fb_l119_exempi {
  meta:
    id = "yara:fb_l119_exempi"
    name = "exempi"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "libexempi.so.8" ascii
    $s1 = "Exempi + XMP Core" ascii
    $s2 = "Host_IO::Seek, Invalid seek mode" ascii
    $s3 = "Invalid attribute for literal property element" ascii
    $s4 = "Invalid attribute for ParseTypeResource property element" ascii
    $s5 = "Invalid child of literal property element" ascii
  condition:
    $n and $s1 and 1 of ($s2, $s3, $s4, $s5)
}


rule fb_l119_fbset {
  meta:
    id = "yara:fb_l119_fbset"
    name = "fbset"
    license = "GPL-2.0-only"
    origin = "open-source"
    nameless = "true"
    version = "Linux Frame Buffer Device Configuration Version (?P<version>[0-9.]+) "
  strings:
    $v  = /Linux Frame Buffer Device Configuration Version [0-9.]+ / ascii
    $s1 = "Video mode database:" ascii
    $s2 = "Reading mode database from file `%s'" ascii
    $s3 = "Using current video mode from `%s'" ascii
    $s4 = "Setting video mode to `%s'" ascii
    $s5 = "(default is /etc/fb.modes)" ascii
    $s6 = "%s:%d: Duplicate mode name `%s'" ascii
    $s7 = "    -db <file>         : video mode database file" ascii
    $s8 = "    --test             : don't change, just test whether the mode is valid" ascii
  condition:
    $v and 5 of ($s*)
}

rule fb_l119_gpart {
  meta:
    id = "yara:fb_l119_gpart"
    name = "gpart"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "gpart v0.2.3-dev" ascii
    $s1 = "Guess PC-type hard disk partitions." ascii
    $s2 = " -E  Do not try to identify extended partition tables." ascii
    $s3 = "strange partition table magic 0x%04X" ascii
    $s4 = "partition(%s) contains strange flag" ascii
    $s5 = "partition table written, you should reboot now" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l119_hub_ctrl {
  meta:
    id = "yara:fb_l119_hub_ctrl"
    name = "hub-ctrl"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Send control message (REQUEST=%d, FEATURE=%d, INDEX=%d)" ascii
    $s2 = " INFO: individual power switching." ascii
    $s3 = " WARN: No power switching." ascii
    $s4 = " WARN: Port indicators are NOT supported." ascii
    $s5 = "Hub #%d at %s:%03d" ascii
    $s6 = "cannot read port %d status, %s (%d)" ascii
    $s7 = " Hub Port Status:" ascii
    $s8 = "Can't get hub descriptor" ascii
    $s9 = "[-P PORT] [{-p [VALUE]|-l [VALUE]}]" ascii
  condition:
    5 of them
}


rule fb_l119_joe {
  meta:
    id = "yara:fb_l119_joe"
    name = "joe"
    license = "GPL-1.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "*** JOE was aborted due to malloc returning NULL" ascii
    $s2 = "Buffers saved in DEADJOE" ascii
    $s3 = "Sorry, your terminal can't do absolute cursor positioning." ascii
    $s4 = "Send bug reports to: http://sourceforge.net/projects/joe-editor" ascii
    $s5 = "default joerc file is here /usr/local/etc/joe/joerc" ascii
    $s6 = "/.local/state/joe/" ascii
  condition:
    3 of them
}


rule fb_l119_lpc21isp {
  meta:
    id = "yara:fb_l119_lpc21isp"
    name = "lpc21isp"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
    version = "lpc21isp version (?P<version>[0-9.]+)"
  strings:
    $v  = /lpc21isp version [0-9.]+/
    $s1 = "Portable command line ISP" ascii
    $s2 = "for NXP LPC family and Analog Devices ADUC 70xx" ascii
    $s3 = "Example: lpc21isp test.hex com1 115200 14746" ascii
    $s4 = "hold EnableBootLoader asserted throughout programming sequence." ascii
    $s5 = "Whole sector contents is 0xFFs, skipping programming." ascii
    $s6 = "Program too large; running out of Flash sectors." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l119_ncat {
  meta:
    id = "yara:fb_l119_ncat"
    name = "ncat"
    license = "NPSL-0.94"
    origin = "open-source"
  strings:
    $n  = "https://nmap.org/ncat" ascii
    $s1 = "Automatically generated by Ncat. See https://nmap.org/ncat/." ascii
    $s2 = "Invalid proxy type \"%s\"; Ncat proxy server only supports \"http\"." ascii
    $s3 = "Proxy-Authenticate: Basic realm=\"Ncat\"" ascii
    $s4 = "Start a simple Ncat chat server" ascii
    $s5 = "A file of hosts allowed to connect to Ncat" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l119_ncdu {
  meta:
    id = "yara:fb_l119_ncdu"
    name = "ncdu"
    license = "MIT"
    origin = "open-source"
    version = "progver\":\"(?P<version>[0-9.]+)\""
  strings:
    $v  = /"progname":"ncdu","progver":"[0-9.]+"/
    $s1 = "Written by Yorhel <projects@yorhel.nl>" ascii
    $s2 = "https://dev.yorhel.nl/ncdu/" ascii
    $s3 = "Incompatible major format version" ascii
    $s4 = "error scanning %-32s" ascii
    $s5 = "some directory sizes may not be correct" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l119_ntpdate {
  meta:
    id = "yara:fb_l119_ntpdate"
    name = "ntpdate"
    license = "NTP"
    origin = "open-source"
    version = "ntpdate (?P<version>[0-9.]+p[0-9]+)@"
  strings:
    $v  = /ntpdate [0-9.]+p[0-9]+@[0-9.]+-o/
    $s1 = "usage: %s [-46bBdqsuv] [-a key#] [-e delay] [-k file] [-p samples] [-o version#] [-t timeo] server ..." ascii
    $s2 = "Exiting, name server cannot be used: %s (%d)" ascii
    $s3 = "no servers can be used, exiting" ascii
    $s4 = "no server suitable for synchronization found" ascii
    $s5 = "%s: Server dropped: strata too high" ascii
    $s6 = "%s rate limit response from server." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l119_stm32flash {
  meta:
    id = "yara:fb_l119_stm32flash"
    name = "stm32flash"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "stm32flash (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /stm32flash [0-9]+\.[0-9]+/
    $s1 = "Usage: %s [-bvngfhc] [-[rw] filename] [tty_device | i2c_device]" ascii
    $s2 = "This bootloader returns %d extra bytes in PID:" ascii
    $s3 = "Please see \"I2C.txt\" in the stm32flash source code." ascii
    $s4 = "Using Parser : %s" ascii
    $s5 = "http://stm32flash.sourceforge.net/" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l119_tio {
  meta:
    id = "yara:fb_l119_tio"
    name = "tio"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Usage: tio [<options>] <tty-device|profile|tid>" ascii
    $s2 = "Connect to TTY device directly or via configuration profile or topology ID." ascii
    $s3 = "tio_%s_%s.log" ascii
    $s4 = "Please enter which serial line number to toggle:" ascii
    $s5 = "Pulse duration: DTR=%d RTS=%d CTS=%d DSR=%d DCD=%d RI=%d" ascii
  condition:
    3 of them
}


rule fb_l119_xdg_dbus_proxy {
  meta:
    id = "yara:fb_l119_xdg_dbus_proxy"
    name = "xdg-dbus-proxy"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "xdg-dbus-proxy" ascii
    $s1 = "Filtering message due to arg0 %s, policy: %d (required %d)" ascii
    $s2 = "C%d: -> org.freedesktop.DBus fake GetNameOwner for %s" ascii
    $s3 = "Failed to start proxy for %s: %s" ascii
    $s4 = "usage: %s [OPTIONS...] [ADDRESS PATH [OPTIONS...] ...]" ascii
    $s5 = "Wrong protocol version: %d" ascii
  condition:
    $n and 2 of ($s*)
}

