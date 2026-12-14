// firmbom YARA rules, lane 130: Wave 1 embedded Linux userspace: daemons, dvb, filesystems, filter, gnome, ipv6 ...
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l130_fbi {
  meta:
    name = "fbi"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "fbi version (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /fbi version [0-9]+\.[0-9]+/
    $s1 = "This program displays images using the Linux framebuffer device." ascii
    $s2 = "WARNING: Running on framebuffer and can't manage access." ascii
    $s3 = "drm: output %s not found or disconnected" ascii
    $s4 = "using \"%s\", pixelsize=%.2lf file=%s" ascii
    $s5 = "trying drm: %s ..." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_greyfix {
  meta:
    name = "greyfix"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "greyfix (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /greyfix [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Expiring %s %s after %.0f seconds idle" ascii
    $s2 = "triplet effective IP: %s" ascii
    $s3 = "See http://www.kim-minh.com/pub/greyfix/ for more information." ascii
    $s4 = "Missing argument to --greylisted-action" ascii
    $s5 = "Berkeley DB 4.7.25: (May 15, 2008)" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l130_ifuse {
  meta:
    name = "ifuse"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "libimobiledevice:ifuse"
  strings:
    $s0 = "Usage: ifuse MOUNTPOINT [OPTIONS]" ascii
    $s1 = "Your device needs to be jailbroken and have the AFC2 service installed." ascii
    $s2 = "Failed to start AFC service '%s' on the device." ascii
    $s3 = "Bug Reports: <https://github.com/libimobiledevice/ifuse/issues>" ascii
    $s4 = "Homepage:    <https://libimobiledevice.org>" ascii
    $s5 = "ERROR: Device %s not found!" ascii
  condition:
    3 of them
}

rule fb_l130_libnetfilter_acct {
  meta:
    name = "libnetfilter_acct"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "netfilter:libnetfilter_acct"
  strings:
    $s1 = "<obj><name>%s</name><pkts>%.20llu</pkts><bytes>%.20llu</bytes>" ascii
    $s2 = ", quota = %.20llu, mode = %s, overquota = %s" ascii
    $s3 = ", \"quota\" : %llu, \"mode\" = \"%s\", \"overquota\" = %u" ascii
    $s4 = "libnetfilter_acct.so.1" ascii
    $s5 = "LIBNETFILTER_ACCT_1.1" ascii
  condition:
    3 of them
}

rule fb_l130_libnetfilter_cthelper {
  meta:
    name = "libnetfilter_cthelper"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "netfilter:libnetfilter_cthelper"
  strings:
    $s1 = "libnetfilter_cthelper.so.0" ascii
    $s2 = "LIBNETFILTER_CTHELPER_1.0" ascii
    $s3 = ".priv_data_len = %u," ascii
    $s4 = ".queuenum = %u," ascii
    $s5 = ".l3protonum = %u," ascii
  condition:
    3 of them
}

rule fb_l130_libnetfilter_cttimeout {
  meta:
    name = "libnetfilter_cttimeout"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "netfilter:libnetfilter_cttimeout"
  strings:
    $s1 = "libnetfilter_cttimeout.so.1" ascii
    $s2 = "LIBNETFILTER_CTTIMEOUT_1.1" ascii
    $s3 = "no array state name" ascii
    $s4 = "state %d does not exists" ascii
    $s5 = ".policy = {" ascii
  condition:
    3 of them
}


rule fb_l130_libnetfilter_log {
  meta:
    name = "libnetfilter_log"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "netfilter:libnetfilter_log"
  strings:
    $s1 = "libnetfilter_log.so.1" ascii
    $s2 = "<hour>%d</hour>" ascii
    $s3 = "<prefix>%s</prefix>" ascii
    $s4 = "<hook>%u</hook>" ascii
    $s5 = "</src></hw></error>" ascii
  condition:
    3 of them
}


rule fb_l130_lzip {
  meta:
    name = "lzip"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "lzip_project:lzip"
  strings:
    $s1 = "Lzip is a lossless data compressor." ascii
    $s2 = "Lzip home page: http://www.nongnu.org/lzip/lzip.html" ascii
    $s3 = "Report bugs to lzip-bug@nongnu.org" ascii
    $s4 = "Lzip replaces each named file with a (de)compressed version." ascii
    $s5 = "lzip file can be decompressed on 32-bit machines." ascii
  condition:
    3 of them
}

rule fb_l130_madplay {
  meta:
    name = "madplay"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "underbit:madplay"
    version = "madplay (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\("
  strings:
    $v  = /madplay [0-9]+\.[0-9]+\.[0-9]+ \(/
    $s1 = "invalid Replay Gain argument \"%s\"" ascii
    $s2 = "invalid hertz specification \"%s\"" ascii
    $s3 = "invalid display time argument \"%s\"" ascii
    $s4 = "unknown output format type for \"%s\"" ascii
    $s5 = "To inquire about alternate licensing, contact: %s" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_minisign {
  meta:
    name = "minisign"
    license = "ISC"
    origin = "open-source"
    cpe = "jedisct1:minisign"
    version = "minisign (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /minisign [0-9]+\.[0-9]+/
    $s1 = "The secret key was saved as %s - Keep it secret!" ascii
    $s2 = "The public key was saved as %s - That one can be public." ascii
    $s3 = "Legacy (non-prehashed) signature found" ascii
    $s4 = "Key encryption for [%s] is going to be removed." ascii
    $s5 = "Untrusted signature comment should start with \"untrusted comment: \"" ascii
    $s6 = "minisign encrypted secret key" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_mumudvb {
  meta:
    name = "MuMuDVB"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "MuMuDVB Version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+_[0-9]+_mumudvb[0-9]+)"
  strings:
    $v  = /MuMuDVB Version [0-9]+\.[0-9]+\.[0-9]+_[0-9]+_mumudvb[0-9]+/
    $s1 = "Built with support for DVB API Version %d.%d." ascii
    $s2 = "Latest version available from http://mumudvb.braice.net/" ascii
    $s3 = "MuMuDVB is a program who can redistribute stream from DVB on a network, in multicast or in http unicast." ascii
    $s4 = "========== End of configuration, MuMuDVB version %s is starting ==========" ascii
    $s5 = "/var/run/mumudvb/caminfo_adapter%d_tuner%d" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_ncftp {
  meta:
    name = "NcFTP"
    license = "Clarified-Artistic"
    origin = "open-source"
    cpe = "ncftp:ncftp"
    version = "@\\(#\\) NcFTP (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/"
  strings:
    $v  = /@\(#\) NcFTP [0-9]+\.[0-9]+\.[0-9]+\/[0-9]+/
    $s1 = "Set your EDITOR environment variable prior to running ncftp." ascii
    $s2 = "Ask your system administrator to try NcFTPd Server!" ascii
    $s3 = "Running ncftp_batch for %d job%s." ascii
    $s4 = "Sorry, the \"ncftpbatch\" program could not be found." ascii
    $s5 = "# NcFTP 3 preferences file" ascii
    $s6 = "Use ncftpget and ncftpput for command-line FTP and file URLs." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_nfacct {
  meta:
    name = "nfacct"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "netfilter:nfacct"
  strings:
    $s1 = "nfacct v%s: utility for the Netfilter extended accounting infrastructure" ascii
    $s2 = "nfacct v%s: Unknown command: %s" ascii
    $s3 = "{ pkts = %llu, bytes = %llu, quota = %llu, mode = %s } = %s" ascii
    $s4 = "  \"nfacct_counters\" : [" ascii
    $s5 = "Display version and disclaimer" ascii
  condition:
    3 of them
}

rule fb_l130_oidentd {
  meta:
    name = "oidentd"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "ojnk:oidentd"
    version = "oidentd (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /oidentd [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "(try running oidentd as root)" ascii
    $s2 = "Fatal: Unable to initialize kernel module: %s" ascii
    $s3 = "Refused to read %s during request for %s (owner is UID %lu)" ascii
    $s4 = "[%s] %d , %d : HIDDEN-USER (%s)" ascii
    $s5 = "Return \"UNKNOWN-ERROR\" for all errors" ascii
    $s6 = "Use the specified configuration file instead of the default" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_proj_lib {
  meta:
    name = "PROJ"
    license = "MIT"
    origin = "open-source"
    cpe = "osgeo:proj"
    version = "PROJ (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /PROJ [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "DeprecationWarning: PROJ_LIB environment variable is deprecated, and will be removed in a future release." ascii
    $s2 = "Attempt at accessing remote resource not authorized. Either set PROJ_NETWORK=ON" ascii
    $s3 = "Invalid value for PROJ_USE_PROJ4_INIT_RULES" ascii
    $s4 = "Cannot find geodetic CRS matching CRS" ascii
    $s5 = "cannot find linked_chunks.id = %d." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_pure_ftpd {
  meta:
    name = "Pure-FTPd"
    license = "ISC"
    origin = "open-source"
    cpe = "pureftpd:pure-ftpd"
    version = "pure-ftpd v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\[privsep\\]"
  strings:
    $v  = /pure-ftpd v[0-9]+\.[0-9]+\.[0-9]+ \[privsep\]/
    $s1 = "Please run pure-ftpd within a super-server (like tcpserver)" ascii
    $s2 = "Sorry, cleartext sessions and weak ciphers are not accepted on this server." ascii
    $s3 = "Damaged aliases file [/etc/pure-ftpd/pureftpd-dir-aliases]" ascii
    $s4 = "Unable to read the indexed puredb file (or old format detected) - Try pure-pw mkdb" ascii
    $s5 = "Sorry, but the upload/download ratio is %u:%u ." ascii
    $s6 = "Can't login as [%s]: account disabled (uid < %lu)" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_squeezelite {
  meta:
    name = "squeezelite"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    cpe = "squeezelite_project:squeezelite"
    version = "Squeezelite (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+-[0-9]+), Copyright"
  strings:
    $v  = /Squeezelite [0-9]+\.[0-9]+\.[0-9]+-[0-9]+, Copyright/
    $s1 = "The Squeezelite source code is available on github." ascii
    $s2 = "Set logging level, logs: all|slimproto|stream|decode|output|ir" ascii
    $s3 = "%s %s:%d unable to connect to server %u" ascii
    $s4 = "%s %s:%d No messages from server - connection dead" ascii
    $s5 = "squeezelite-R2 (c) Marco Curti 2015" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l130_tcsh {
  meta:
    name = "tcsh"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "tcsh_project:tcsh"
  strings:
    $s1 = "tcsh %d.%.2d.%.2d (%s) %s (%S-%S-%S) options %s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s" ascii
    $s2 = "Tcsh thinks your terminal has the" ascii
    $s3 = "See the tcsh(1) manual page for detailed information." ascii
    $s4 = "print the version shell variable and exit" ascii
    $s5 = "%s/C/LC_MESSAGES/tcsh.cat" ascii
  condition:
    3 of them
}

rule fb_l130_usbguard {
  meta:
    name = "USBGuard"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "usbguard_project:usbguard"
  strings:
    $s1 = "/etc/usbguard/usbguard-daemon.conf" ascii
    $s2 = "Failed to load IPC access control file " ascii
    $s3 = "USBGuard has been compiled without LDAP support" ascii
    $s4 = "Unable to setup seccomp" ascii
    $s5 = "RuleSet is not writable" ascii
    $s6 = "src/Daemon/RuleSetFactory.cpp" ascii
  condition:
    3 of them
}

rule fb_l130_w_scan {
  meta:
    name = "w_scan"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "# file automatically generated by w_scan" ascii
    $s2 = "# (http://wirbel.htpc-forum.de/w_scan/index2.html)" ascii
    $s3 = "<!DOCTYPE service_list SYSTEM \"http://wirbel.htpc-forum.de/w_scan/dtd/service_list.dtd\">" ascii
    $s4 = "w_scan version %d (compiled for DVB API %d.%d)" ascii
    $s5 = "INITIAL TUNING DATA NEEDS FRONTEND TYPE %s, YOU SELECTED TYPE %s." ascii
  condition:
    3 of them
}
