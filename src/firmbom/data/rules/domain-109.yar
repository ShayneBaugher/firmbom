// firmbom YARA rules, lane 109: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l109_fxload {
  meta:
    id = "yara:fb_l109_fxload"
    name = "fxload"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "FX2LP:  config = 0x%02x, %sconnected, I2C = %d KHz" ascii
    $s2 = "AN21xx:  no EEPROM config byte" ascii
    $s3 = "1st stage:  load 2nd stage loader" ascii
    $s4 = "2nd stage:  write external memory" ascii
    $s5 = "2nd stage:  write on-chip memory" ascii
    $s6 = "SKIP external RAM, %zd bytes at 0x%04x" ascii
    $s7 = "mark EEPROM as unbootable" ascii
    $s8 = "unable to completely download %s" ascii
    $s9 = "need 2nd stage loader and firmware %s" ascii
  condition:
    6 of them
}


rule fb_l109_gauche_lib {
  meta:
    id = "yara:fb_l109_gauche"
    name = "Gauche"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "(?P<version>0\\.9\\.[0-9]{1,2})"
  strings:
    $v  = /gauche-0\.9\.[0-9]{1,2}/ ascii
    $s1 = "libgauche ABI version mismatch: libgauche %s, expected %s" ascii
    $s2 = "WARNING: object %s(%p) is inadvertently collected" ascii
    $s3 = "A thread %S (%lu) died a lonely death with uncaught exception %S." ascii
    $s4 = "in definition of macro %S: a template contains repetition of constant form: %S" ascii
    $s5 = "user-defined exception handler returned on non-continuable exception %S" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l109_gesftpserver {
  meta:
    id = "yara:fb_l109_gesftpserver"
    name = "gesftpserver"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "green_end:gesftpserver"
  strings:
    $s1 = "Green End SFTP server version %s" ascii
    $s2 = "Green End SFTP server.  Not intended for interactive use!" ascii
    $s3 = "gesftpserver %s starting up" ascii
    $s4 = "%s/.gesftpserver.%ju" ascii
    $s5 = "badly encoded SFTP packet" ascii
    $s6 = "sftp_send_need: out of memory (%zu)" ascii
  condition:
    3 of them
}


rule fb_l109_gkrellmd {
  meta:
    id = "yara:fb_l109_gkrellm"
    name = "gkrellm"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "GKrellM Daemon %d.%d.%d: Exiting normally" ascii
    $s2 = "Starting GKrellM Daemon %d.%d.%d" ascii
    $s3 = "gkrellmd: setsockopt (IP_FREEBIND) failed" ascii
    $s4 = "gkrellmd: %s forgot to gkrellmd_set_serve_name()" ascii
    $s5 = "Connection not allowed from %s" ascii
    $s6 = "Client %s[%s] matches CIDR address %s" ascii
  condition:
    3 of them
}


rule fb_l109_gloox_lib {
  meta:
    id = "yara:fb_l109_gloox"
    name = "gloox"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    cpe = "camaya:gloox"
  strings:
    $v  = "http://camaya.net/gloox" ascii
    $s1 = "urn:xmpp:csi:0" ascii
    $s2 = "SASL GSSAPI is not supported on this platform. You should never see this." ascii
    $s3 = "Encryption finished, but chain broken" ascii
    $s4 = "Compression finished, but chain broken" ascii
    $s5 = "Server's certificate rejected!" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l109_opennds {
  meta:
    id = "yara:fb_l109_opennds"
    name = "openNDS"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "This is openNDS version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = "This is openNDS version " ascii
    $s1 = "NoDogSplash is installed, to continue please uninstall it and restart openNDS, exiting....." ascii
    $s2 = "openNDS is already running, status [ %d ]. Retry later..." ascii
    $s3 = "Pre-emptive Authentication: Client [%s] is on our subnet using interface [%s]" ascii
    $s4 = "Download quota exceeded, throttling: %s %s, connected: %lus, in: %llukB, out: %llukB, rate: %llukbits/s" ascii
    $s5 = "Timeout preauthenticated idle user: %s %s, inactive: %lus" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l109_opentracker {
  meta:
    id = "yara:fb_l109_opentracker"
    name = "opentracker"
    license = "BEERWARE"
    origin = "open-source"
  strings:
    $s1 = "V4 Tracker is V4 only!" ascii
    $s2 = "opentracker serving %zd torrents" ascii
    $s3 = "opentracker connections, %lu conns/s :: %lu success/s." ascii
    $s4 = "opentracker scrape stats, %lu scrape/s (tcp and udp)" ascii
    $s5 = "opentracker, %lu completed/h." ascii
    $s6 = "tracker.redirect_url" ascii
  condition:
    3 of them
}


rule fb_l109_ovsd {
  meta:
    id = "yara:fb_l109_ovsd"
    name = "ovsd"
    license = "GPL-2.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1  = "Failed to retrieve ovs bridges: %s" ascii
    $s2  = "Could not create bridge '%s': %s" ascii
    $s3  = "'%s' failed to add port '%s': %s" ascii
    $s4  = "'%s' failed to remove port '%s': %s" ascii
    $s5  = "Failed to get datapath ID for %s: %s" ascii
    $s6  = "ubus reconnect failed, retry in %ds" ascii
    $s7  = "Failed to register '%s' ubus object: %s" ascii
    $s8  = "created ovs %s" ascii
    $s9  = "reloaded ovs %s" ascii
    $s10 = "deleted ovs '%s'" ascii
  condition:
    6 of them
}


rule fb_l109_owipcalc {
  meta:
    id = "yara:fb_l109_owipcalc"
    name = "owipcalc"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Print amount of righ-hand prefixes that fit into base address" ascii
    $s2 = "Lower base address to previous prefix of give size" ascii
    $s3 = "Advance base address to next prefix of given size" ascii
    $s4 = "Calculate 6to4 prefix of given ipv4-address" ascii
    $s5 = "libowipcalc.so" ascii
  condition:
    3 of them
}

rule fb_l109_owntone {
  meta:
    id = "yara:fb_l109_owntone"
    name = "OwnTone"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "owntone/(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /owntone\/[0-9]+\.[0-9]+/ ascii
    $s1 = "OwnTone version %s taking off" ascii
    $s2 = "/usr/lib/owntone/owntone-sqlext.so" ascii
    $s3 = "/usr/share/owntone/htdocs" ascii
    $s4 = "/var/run/owntone.pid" ascii
    $s5 = "mdns-no-daap" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l109_pen {
  meta:
    id = "yara:fb_l109_pen"
    name = "pen"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "pen (?P<version>0\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /pen 0\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Pen status page" ascii
    $s2 = "use hash for initial server selection without save server" ascii
    $s3 = "stubborn selection, i.e. don't fail over" ascii
    $s4 = "As of 0.28.1 the server table is expanded dynamically," ascii
    $s5 = "-B host:port abuse server for naughty clients" ascii
  condition:
    $v and 2 of ($s*)
}
