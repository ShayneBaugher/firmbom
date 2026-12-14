// firmbom YARA rules, lane 108: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l108_flashbench {
  meta:
    id = "yara:fb_l108_flashbench"
    name = "flashbench"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "flashbench: internal error" ascii
    $s2 = "--scatter-span=N span each write across N blocks" ascii
    $s3 = "look through first N erase blocks (default: 6)" ascii
    $s4 = "find number of open erase blocks" ascii
    $s5 = "scatter across 2^N blocks" ascii
  condition:
    3 of them
}


rule fb_l108_fmtools {
  meta:
    id = "yara:fb_l108_fmtools"
    name = "fmtools"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "fmtools fm version %s" ascii
    $s2 = "Frequency %.1f MHz out of range (%.1f - %.1f MHz)" ascii
    $s3 = "Radio tuned to %2.2f MHz" ascii
    $s4 = "Setting volume to %.2f%%" ascii
    $s5 = "override frequency range limits of card" ascii
  condition:
    3 of them
}


rule fb_l108_fprobe {
  meta:
    id = "yara:fb_l108_fprobe"
    name = "fprobe"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "fprobe: a NetFlow probe. Version %s" ascii
    $s2 = "Usage: fprobe [options] remote:port[/[local][/type]] ..." ascii
    $s3 = "Uknown data link type %d. Use -K option." ascii
    $s4 = "collector #%d: %s:%u/%s/%c" ascii
    $s5 = "Real-time priority (0=disabled, %d..%d) [0]" ascii
  condition:
    3 of them
}


rule fb_l108_freeradius_client {
  meta:
    id = "yara:fb_l108_freeradius_client"
    name = "freeradius-client"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "freeradius:freeradius-client"
  strings:
    $s1 = "rc_send_server: no reply from RADIUS server %s:%u, %s" ascii
    $s2 = "rc_check_reply: received invalid reply digest from RADIUS server" ascii
    $s3 = "rc_map2id: can't find tty %s in map database" ascii
    $s4 = "usage: radiusclient [-f config_file] [-p nas_port] [-s | [-a] a1=v1 [a2=v2[...[aN=vN]...]]]" ascii
    $s5 = "/etc/radiusclient/radiusclient.conf" ascii
    $s6 = "libfreeradius-client.so.2" ascii
  condition:
    3 of them
}

rule fb_l108_freeswitch {
  meta:
    id = "yara:fb_l108_freeswitch"
    name = "freeswitch"
    license = "MPL-1.1"
    origin = "open-source"
  strings:
    $s1 = "Unable to get core pool statictics. Please rebuild FreeSWITCH with --enable-pool-debug" ascii
    $s2 = "FreeSWITCH Version %s (%s)" ascii
    $s3 = "/usr/share/freeswitch/grammar" ascii
    $s4 = "|   Paypal Donations Appreciated: paypal@freeswitch.org       |" ascii
  condition:
    3 of them
}

rule fb_l108_fscryptctl {
  meta:
    id = "yara:fb_l108_fscryptctl"
    name = "fscryptctl"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "ioctl not implemented.  Your kernel may be too old to support all the fscrypt ioctls.  Please upgrade to Linux 5.4 or later." ascii
    $s2 = "  fscryptctl set_policy <key identifier> <directory>" ascii
    $s3 = "  fscryptctl add_key <mountpoint>" ascii
    $s4 = "  fscryptctl remove_key <key identifier> <mountpoint>" ascii
    $s5 = "error: key was too short; it must be at least %d bytes" ascii
  condition:
    3 of them
}
rule fb_l108_microsocks {
  meta:
    id = "yara:fb_l108_microsocks"
    name = "microsocks"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "MicroSocks SOCKS5 Server" ascii
    $s2 = "client[%d] %s: connected to %s:%d" ascii
    $s3 = "error: failed to resolve %s" ascii
    $s4 = "usage: microsocks -1 -q -i listenip -p port -u user -P pass -b bindaddr -w ips" ascii
  condition:
    3 of them
}


rule fb_l108_mikrotik_btest {
  meta:
    id = "yara:fb_l108_mikrotik_btest"
    name = "mikrotik-btest"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "This is a bandwidth test client compatible with Mikrotik RouterOS." ascii
    $s2 = "Usage: mikrotik_btest [options] HOST[:PORT]" ascii
    $s3 = "Direction %s is not valid" ascii
    $s4 = "Port %s is not valid" ascii
  condition:
    2 of them
}


rule fb_l108_minisatip {
  meta:
    id = "yara:fb_l108_minisatip"
    name = "minisatip"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "/tmp/minisatip.log" ascii
    $s2 = "The LOG option has changed, please run ./minisatip -h" ascii
    $s3 = "* -O --satip-tcp Use RTSP over TCP instead of UDP for data transport" ascii
    $s4 = "%s was not compiled with netceiver client support, please change the Makefile" ascii
    $s5 = "* -R --document-root directory: document root for the minisatip web page and images" ascii
  condition:
    3 of them
}


rule fb_l108_mktorrent {
  meta:
    id = "yara:fb_l108_mktorrent"
    name = "mktorrent"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "mktorrent (?P<version>[0-9]+\\.[0-9]+) \\(c\\)"
  strings:
    $v  = /mktorrent [0-9]+\.[0-9]+ \(c\) 2007, 2009 Emil Renner Berthing/ ascii
    $s1 = "Usage: mktorrent [OPTIONS] <target directory or filename>" ascii
    $s2 = "That's %u pieces of %u bytes each." ascii
    $s3 = "Counted %ldd bytes, but hashed %ldd bytes. Something is wrong..." ascii
    $s4 = "created by13:mktorrent" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l108_nail {
  meta:
    id = "yara:fb_l108_nail"
    name = "nail"
    license = "NOASSERTION"
    origin = "open-source"
    cpe = "heirloom:heirloom_mailx"
    version = "@\\(#\\)mailx (?P<version>[0-9]+\\.[0-9]+) \\(gritter\\)"
  strings:
    $v  = /@\(#\)mailx [0-9]+\.[0-9]+ \(gritter\)/ ascii
    $s1 = "/etc/nail.rc" ascii
    $s2 = "Heirloom %s version %s.  Type ? for help." ascii
    $s3 = "This is a cache directory maintained by mailx(1). You should not change any" ascii
    $s4 = "Mail's idea of conditions is screwed up" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l108_natmap {
  meta:
    id = "yara:fb_l108_natmap"
    name = "natmap"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "Cannot assign requested address, Please check is another instance exists or wait a minute. More: https://github.com/heiher/natmap/issues/27" ascii
    $s2 = " natmap [options]" ascii
    $s3 = "%d: %64[0-9A-Fa-f]:%X %64[0-9A-Fa-f]:%X %X %lX:%lX %X:%lX %lX %d %d %lu %*s" ascii
  condition:
    3 of them
}


rule fb_l108_netifyd {
  meta:
    id = "yara:fb_l108_netifyd"
    name = "netifyd"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "This application uses nDPI v%s, API v%u" ascii
    $s2 = "Resetting Agent state files in" ascii
    $s3 = "/etc/netify.d/agent.uuid" ascii
    $s4 = "Generated a new Agent UUID: %s" ascii
    $s5 = "/etc/netifyd.conf" ascii
  condition:
    3 of them
}

