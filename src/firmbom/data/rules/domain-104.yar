// firmbom YARA rules, lane 104: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l104_checkpolicy {
  meta:
    id = "yara:fb_l104_checkpolicy"
    name = "checkpolicy"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Can only generate policy.conf from binary policy" ascii
    $s2 = "[-b[F]] [-C] [-d] [-U handle_unknown (allow,deny,reject)] [-M]" ascii
    $s3 = "checkpolicy" ascii
    $s4 = "Writing policy versions between 20 and 23 as" ascii
  condition:
    $s1 and $s2 and ($s3 or $s4)
}


rule fb_l104_chipmunk {
  meta:
    id = "yara:fb_l104_chipmunk"
    name = "Chipmunk"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Aborting due to Chipmunk error: " ascii
    $s2 = "Chipmunk warning: " ascii
    $s3 = "Ignoring cpBBTreeSetVelocityFunc() call to non-tree spatial index." ascii
    $s4 = "Ignoring cpBBTreeOptimize() call to non-tree spatial index." ascii
  condition:
    $s1 and 1 of ($s2, $s3, $s4)
}


rule fb_l104_chocolate_doom {
  meta:
    id = "yara:fb_l104_chocolate_doom"
    name = "chocolate-doom"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "Chocolate Doom (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Chocolate Doom [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $n  = "chocolate-doom" ascii
    $s1 = " Chocolate Doom is free software, covered by the GNU General Public" ascii
    $s2 = "Version mismatch: server version is: " ascii
    $s3 = "Replacement string is longer than the maximum possible in doom.exe" ascii
  condition:
    $v and $n and 1 of ($s*)
}


rule fb_l104_cog {
  meta:
    id = "yara:fb_l104_cog"
    name = "cog"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Platform module name 'fdo' is deprecated, please use 'wl' instead." ascii
    $s2 = "Could not instantiate any WPE backend." ascii
    $s3 = "Instantiating default WPE backend as fall-back." ascii
    $s4 = "Whether this launcher is automated" ascii
    $n  = "com.igalia.Cog" ascii
  condition:
    $n and 2 of ($s1, $s2, $s3, $s4)
}


rule fb_l104_corkscrew {
  meta:
    id = "yara:fb_l104_corkscrew"
    name = "corkscrew"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "usage: corkscrew <proxyhost> <proxyport> <desthost> <destport> [authfile]" ascii
    $s2 = "Proxy could not open connection to %s: %s" ascii
    $s3 = "Couldn't establish connection to proxy: %s" ascii
    $s4 = "corkscrew %s (" ascii
  condition:
    $s1 and ($s2 or $s3) and $s4
}


rule fb_l104_cracklib {
  meta:
    id = "yara:fb_l104_cracklib"
    name = "cracklib"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $s1 = "it does not contain enough DIFFERENT characters" ascii
    $s2 = "it is based on a (reversed) dictionary word" ascii
    $s3 = "/var/cache/cracklib/cracklib_dict" ascii
    $s4 = "it is derivable from your password entry" ascii
  condition:
    2 of ($s1, $s2, $s4) and $s3
}


rule fb_l104_cramfs_cramfsck {
  meta:
    id = "yara:fb_l104_cramfs"
    name = "cramfs"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "warning: old cramfs format" ascii
    $s2 = "usage: %s [-hv] [-x dir] file" ascii
    $s3 = "directory inode has zero offset and non-zero size: %s" ascii
    $s4 = "fifo has non-zero size: %s" ascii
  condition:
    $s1 and 1 of ($s2, $s3, $s4)
}
rule fb_l104_cramfs_mkcramfs {
  meta:
    id = "yara:fb_l104_cramfs"
    name = "cramfs"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n  = "set name of cramfs filesystem" ascii
    $s1 = "usage: %s [-h] [-e edition] [-i file] [-n name] dirname outfile" ascii
    $s2 = "please increase MAX_INPUT_NAMELEN in mkcramfs.c and recompile" ascii
    $s3 = "very long (%u bytes) filename found: %s" ascii
  condition:
    $n and 1 of ($s*)
}


rule fb_l104_crda {
  meta:
    id = "yara:fb_l104_crda"
    name = "crda"
    license = "ISC"
    origin = "open-source"
  strings:
    $s1 = "COUNTRY environment variable must be an ISO ISO 3166-1-alpha-2 (uppercase) or 00" ascii
    $s2 = "No country match in regulatory database." ascii
    $s3 = "/lib/crda/regulatory.bin" ascii
    $s4 = "Failed to set regulatory domain: %d" ascii
  condition:
    2 of ($s1, $s2, $s4) and $s3
}


rule fb_l104_ctorrent {
  meta:
    id = "yara:fb_l104_ctorrent"
    name = "CTorrent"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "Enhanced CTorrent dnh(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Enhanced CTorrent dnh[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "-----> STOP NOW if you have not downloaded the whole torrent! <-----" ascii
    $s2 = "WARNING: THERE IS NO WARRANTY FOR CTorrent. USE AT YOUR OWN RISK!!!" ascii
    $s3 = "CTPEER %s %s %c%c%c%c %d %d %llu %llu %d" ascii
    $s4 = "Set Peer ID prefix (default" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l104_rtkrcv {
  meta:
    id = "yara:fb_l104_rtkrcv"
    name = "rtkrcv"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $a = "rtkrcv_%Y%m%d%h%M.trace" ascii
    $b = "rtkrcv_%Y%m%d%h%M.stat" ascii
    $d = "sendkeepalive: start" ascii
    $e = "rtklib version" ascii
  condition:
    $a and 2 of ($b, $d, $e)
}


rule fb_l104_rtl_ais {
  meta:
    id = "yara:fb_l104_rtl_ais"
    name = "rtl-ais"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "rtl_ais, a simple AIS tuner" ascii
    $s2 = "Use: rtl_ais [options] [outputfile]" ascii
    $s3 = "Receive AIS traffic,sent UDP NMEA sentences to 127.0.0.1 port 10110" ascii
    $s4 = "rtl_ais -n" ascii
  condition:
    2 of ($s1, $s2, $s3) or ($s1 and $s4)
}


rule fb_l104_rtpmidid {
  meta:
    id = "yara:fb_l104_rtpmidid"
    name = "rtpmidid"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "Real Time Protocol Music Instrument Digital Interface Daemon" ascii
    $s2 = "rtpmidid version {}" ascii
    $s3 = "Set RTP MIDI listen host to {}" ascii
    $s4 = "rtpmidi allows to use rtpmidi protocol to communicate with MIDI equipement" ascii
  condition:
    $s2 and 2 of ($s1, $s3, $s4)
}


rule fb_l104_sipcalc {
  meta:
    id = "yara:fb_l104_sipcalc"
    name = "sipcalc"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "sipcalc" ascii
    $s1 = "Usage: %s [OPTIONS]... <[ADDRESS]... [INTERFACE]... | [-]>" ascii
    $s2 = "Cisco wildcard" ascii
    $s3 = "Broadcast address" ascii
  condition:
    $n and $s1 and 1 of ($s2, $s3)
}

rule fb_l104_smartdns {
  meta:
    id = "yara:fb_l104_smartdns"
    name = "smartdns"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $s1 = "Online help: http://pymumu.github.io/smartdns" ascii
    $s2 = "stop smartdns by signal %d" ascii
    $s3 = "/etc/smartdns/smartdns.conf" ascii
    $s4 = "/var/run/smartdns.pid" ascii
    $s5 = "/var/log/smartdns/smartdns.log" ascii
  condition:
    2 of them
}

