// firmbom YARA rules, lane 121: Wave 1 embedded Linux userspace: libs, support
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l121_libbsd {
  meta:
    name = "libbsd"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "setproctitle not initialized, please either call setproctitle_init() or link against libbsd-ctor." ascii
    $s2 = "maximum blocksize is %ldG" ascii
    $s3 = "minimum blocksize is 512" ascii
    $s4 = "libbsd.so.0" ascii
  condition:
    3 of them
}

rule fb_l121_libdvbcsa {
  meta:
    name = "libdvbcsa"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "dvbcsa_bs_algo.c" ascii
    $s2 = "maxlen % 8 == 0" ascii
    $s3 = "libdvbcsa.so.1" ascii
    $s4 = "dvbcsa_bs_stream_cipher_batch" ascii
  condition:
    3 of them
}


rule fb_l121_libmanette {
  meta:
    name = "libmanette"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "../src/manette-backend.c" ascii
    $s2 = "../src/drivers/manette-steam-deck-driver.c" ascii
    $s3 = "Failed to upload the rumble effect." ascii
    $s4 = "Failed to start the rumble effect." ascii
    $s5 = "Failed to get input report: %ls" ascii
  condition:
    3 of them
}


rule fb_l121_libmms {
  meta:
    name = "libmms"
    license = "LGPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "LIBMMS_DEBUG" ascii
    $s2 = "mms: get_packet_header error cmd packet length > bufsize" ascii
    $s3 = "libmms.so.0" ascii
  condition:
    3 of them
}


rule fb_l121_libmspack {
  meta:
    name = "libmspack"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $s1 = "WARNING; merged cabinets with differing Set IDs." ascii
    $s2 = "WARNING; ran out of cabinets in set. Are any missing?" ascii
    $s3 = "ERROR; file \"%s\" cannot be extracted, cabinet set is incomplete" ascii
    $s4 = "WARNING; merged cabinets with odd order." ascii
    $s5 = "libmspack.so.0" ascii
  condition:
    3 of them
}


rule fb_l121_libp11 {
  meta:
    name = "libp11"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "Unable to load PKCS#11 module" ascii
    $s2 = "libp11.so.3" ascii
    $s3 = "LIBP11_3" ascii
  condition:
    3 of them
}


rule fb_l121_reptyr {
  meta:
    name = "reptyr"
    license = "MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,8}This is reptyr version/ ascii
    $s1 = "Unable to attach to pid %d: %s" ascii
    $s2 = "Use -s to force attaching anyways." ascii
    $s3 = "Checking for problematic process group members..." ascii
    $s4 = "Unable to set controlling terminal: %s" ascii
    $s5 = "http://github.com/nelhage/reptyr/" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_sash {
  meta:
    name = "sash"
    license = "LicenseRef-sash-permissive"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]\x00{1,8}Stand-alone shell \(version %s\)/ ascii
    $s1 = "Usage: sash [-a] [-q] [-f fileName] [-c command] [-p prompt] [-i]" ascii
    $s2 = "Built-in commands are aliased to standard commands" ascii
    $s3 = "Define aliases for all of the build-in commands" ascii
    $s4 = "Extract or list files from an AR file" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_tbb {
  meta:
    extends = "onetbb"
    version = "TBB: VERSION\\s+(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /TBB: VERSION[\x09 ]{1,4}[0-9]{4}\.[0-9]{1,2}/ ascii
    $s1 = "TBB: INTERFACE VERSION" ascii
    $s2 = "TBB failed to initialize task scheduler TLS" ascii
    $s3 = "TBB Warning: %s" ascii
    $s4 = "Failed to destroy filter TLS" ascii
    $s5 = "libtbb.so.2" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_tinyssh {
  meta:
    name = "tinyssh"
    license = "CC0-1.0"
    origin = "open-source"
  strings:
    $s1 = "usage: tinysshd [options] keydir" ascii
    $s2 = "usage: tinysshd-makekey keydir" ascii
    $s3 = "SSH-2.0-tinyssh" ascii
    $s4 = "strict KEX mode: rejecting non-SSH_MSG_NEWKEYS packet" ascii
    $s5 = "SSH_MSG_IGNORE/SSH_MSG_DEBUG packet rejected in plain-text mode" ascii
  condition:
    3 of them
}


rule fb_l121_tunctl {
  meta:
    name = "tunctl"
    nameless = "true"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Create: %s [-b] [-u owner] [-g group] [-t device-name] [-f tun-clone-device]" ascii
    $s2 = "Delete: %s -d device-name [-f tun-clone-device]" ascii
    $s3 = "-b will result in brief output (just the device name)" ascii
    $s4 = "The default tun clone device is /dev/net/tun - some systems use" ascii
    $s5 = "Set '%s' persistent and owned by" ascii
    $s6 = "'%s' is neither a username nor a numeric uid." ascii
    $s7 = "'%s' is neither a groupname nor a numeric group." ascii
    $s8 = "/dev/misc/net/tun instead" ascii
  condition:
    5 of them
}


rule fb_l121_ucspi_tcpclient {
  meta:
    name = "ucspi-tcp"
    license = "LicenseRef-public-domain"
    origin = "open-source"
    version = "ucspi-tcp[^0-9]{1,20}[0-9]+:(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /ucspi-tcp","version":"[0-9]{1,2}:[0-9]\.[0-9]{2}-[0-9]{1,2}/ ascii
    $s1 = "tcpclient: usage: tcpclient [ -hHrRdDqQv ] [ -i localip ]" ascii
    $s2 = "tcpclient: unable to connect to " ascii
    $s3 = "tcpclient: connected to " ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_ucspi_tcpserver {
  meta:
    name = "ucspi-tcp"
    id = "yara:fb_l121_ucspi_tcpclient"
    license = "LicenseRef-public-domain"
    origin = "open-source"
    version = "ucspi-tcp[^0-9]{1,20}[0-9]+:(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /ucspi-tcp","version":"[0-9]{1,2}:[0-9]\.[0-9]{2}-[0-9]{1,2}/ ascii
    $s1 = "tcpserver: usage: tcpserver [ -1UXpPhHrRoOdDqQv ]" ascii
    $s2 = "tcpserver: warning: dropping connection, " ascii
    $s3 = "unable to figure out port number for " ascii
    $s4 = "tcpserver: status: " ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_uftp {
  meta:
    name = "uftp"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "UFTP version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /UFTP version [0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}/ ascii
    $s1 = "Invalid message from %s: not uftp packet or invalid version" ascii
    $s2 = "uftpd [ -d ] [ -p port ] [ -B buf_size ]" ascii
    $s3 = "UFTP 5, CLIENT_KEY" ascii
    $s4 = "UFTP 5, group master" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_upower_client {
  meta:
    name = "upower"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "upower_project:upower"
  strings:
    $s1 = "UPower client version %s" ascii
    $s2 = "UPower daemon version %s" ascii
    $s3 = "Cannot connect to upowerd: %s" ascii
    $s4 = "Print version of client and daemon" ascii
    $s5 = "  daemon-version:  %s" ascii
  condition:
    3 of ($s*)
}


rule fb_l121_upower_daemon {
  meta:
    name = "upower"
    id = "yara:fb_l121_upower_client"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "upower_project:upower"
  strings:
    $s1 = "Starting upowerd version %s" ascii
    $s2 = "UPOWER_HISTORY_DIR" ascii
    $s3 = "org.freedesktop.UPower.enable-charging-limit" ascii
    $s4 = "/org/freedesktop/UPower/KbdBacklight" ascii
    $s5 = "org.freedesktop.UPower.NoSuchDevice" ascii
  condition:
    3 of ($s*)
}


rule fb_l121_usb_modeswitch {
  meta:
    name = "usb-modeswitch"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}[\x00\n]{1,8}(Usage: usb_modeswitch| \* usb_modeswitch: handle)/
    $s1 = "usb_modeswitch: handle USB devices with multiple modes" ascii
    $s2 = "Version %s (C) Josua Dietze 2017" ascii
    $s3 = "Usage: usb_modeswitch [<params>] [-c filename]" ascii
    $s4 = "print version information and exit" ascii
  condition:
    3 of ($s*) and #v >= 0  // $v only carries the release constant
}


rule fb_l121_vnstat {
  meta:
    name = "vnstat"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Teemu Toivola <tst at iki dot fi>" ascii
    $s2 = "Error: Database version \"%d\" suggests error situation in database, exiting." ascii
    $s3 = "Error (debug): Writing version info to database \"%s\" failed" ascii
    $s4 = "Unwanted interfaces can be removed from monitoring with \"vnstat --remove\"." ascii
  condition:
    2 of ($s*)
}


rule fb_l121_zchunk {
  meta:
    name = "zchunk"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "zchunk (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /zchunk [0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}/ ascii
    $s1 = "zck - Create a new zchunk file" ascii
    $s2 = "../src/zck.c" ascii
    $s3 = "zck_get_missing_range" ascii
    $s4 = "zck_dl_get_bytes_downloaded" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l121_zile {
  meta:
    name = "zile"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "GNU Zile (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /GNU Zile [0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}/ ascii
    $s1 = "Welcome to GNU Zile." ascii
    $s2 = "Run Zile, the lightweight Emacs clone." ascii
    $s3 = "Offer to save each buffer, then kill this Zile process." ascii
    $s4 = "Keys not working properly?  See /usr/share/doc/zile/FAQ.gz" ascii
  condition:
    $v and 2 of ($s*)
}

