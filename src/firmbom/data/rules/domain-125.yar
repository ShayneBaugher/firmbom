// firmbom YARA rules, lane 125: Wave 1 embedded Linux userspace: connectivity, multimedia
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l125_autossh {
  meta:
    name = "autossh"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "harding:autossh"
  strings:
    $id = "Id: autossh.c,v" ascii
    $s1 = "AUTOSSH_GATETIME    - how long must an ssh session be established" ascii
    $s2 = "AUTOSSH_MAXLIFETIME - set the maximum time to live (seconds)" ascii
    $s3 = "AUTOSSH_FIRST_POLL  - time before first connection check (seconds)" ascii
    $s4 = "ssh exited with error status %d; restarting ssh" ascii
    $s5 = "signalled to kill and restart ssh" ascii
    $s6 = "port set to 0, monitoring disabled" ascii
    $s7 = "monitor port (%d) out of range" ascii
    $s8 = "usage: %s [-V] [-M monitor_port[:echo_port]] [-f] [SSH_OPTIONS]" ascii
  condition:
    $id and 3 of ($s*)
}


rule fb_l125_conserver {
  meta:
    name = "conserver"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "/etc/conserver/conserver.cf" ascii
    $s1 = "AccType(): match for ip=%s" ascii
    $s2 = "AccType(): match for host=%s" ascii
    $s3 = "/var/log/conserver/server.log" ascii
    $s4 = "/run/conserver/conserver.pid" ascii
    $s5 = "attach local command" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_czmq {
  meta:
    name = "czmq"
    license = "MPL-2.0"
    origin = "open-source"
    cpe = "zeromq:czmq"
  strings:
    $n = "/tmp/czmq_zfile.XXXXXX" ascii
    $s1 = "zloop: register %s reader" ascii
    $s2 = "zloop: cancel timer id=%d" ascii
    $s3 = "zloop: call %s socket handler" ascii
    $s4 = "zloop polling for %d msec" ascii
    $s5 = "zcert:     public-key = \"%s\"" ascii
    $s6 = "E: invalid message to actor" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l125_dcraw {
  meta:
    name = "dcraw"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "Raw photo decoder \"dcraw\" v%s" ascii
    $s1 = "by Dave Coffin, dcoffin a cybercom o net" ascii
    $s2 = "%s: Cannot use camera white balance." ascii
    $s3 = "%s: Invalid white balance \"%s\"" ascii
    $s4 = "Correcting chromatic aberration..." ascii
    $s5 = "%s: You must link dcraw with %s!!" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_gifsicle {
  meta:
    name = "gifsicle"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "LCDF Gifsicle %s" ascii
    $s1 = "Gifsicle manipulates GIF images. Its most common uses include combining" ascii
    $s2 = "Try running the GIF through %<gifsicle --colors=255%> first.)" ascii
    $s3 = "(Try running the GIF through %<gifsicle -U%>.)" ascii
    $s4 = "unrecognized option %<%O%>" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_gssdp {
  meta:
    name = "gssdp"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "../libgssdp/gssdp-client.c" ascii
    $s1 = "%s/%s UPnP/%s GSSDP/%s" ascii
    $s2 = "Unparseable host_ip %s" ascii
    $s3 = "Created SSDP client %p" ascii
    $s4 = "Unhandled packet '%s'" ascii
    $s5 = "../libgssdp/gssdp-resource-browser.c" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_gupnp_av {
  meta:
    name = "gupnp-av"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "gupnp_cds_last_change_parser_new" ascii
    $s1 = "Missing StateEvent node" ascii
    $s2 = "Update ID of this container." ascii
    $s3 = "The role of this contributor." ascii
    $s4 = "The ref ID of this item." ascii
    $s5 = "The genre of this object." ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l125_gupnp_dlna {
  meta:
    name = "gupnp-dlna"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libgupnp-dlna-2.0.so.4" ascii
    $s1 = "Indicates that this profile is not part of the DLNA specification" ascii
    $s2 = "The MIME type of the DLNA profile" ascii
    $s3 = "DLNA profile MIME type" ascii
    $s4 = "The name of the DLNA profile" ascii
    $s5 = "Audio information of a file" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_gupnp_tools {
  meta:
    name = "gupnp-tools"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    nameless = "true"
  strings:
    $a1 = "Failed to guess UPnP class for file '%s'" ascii
    $a2 = "Failed to find a suitable container for upload." ascii
    $a3 = "Failed to create new item on remote container.No reasons given by MediaServer." ascii
    $a4 = "Failed to parse result DIDL from MediaServer: %s" ascii
    $a5 = "Failed to track file transfer: %s" ascii
    $a6 = "Failed to start file transfer: %s" ascii
    $a7 = "Failed to browse root container: %s" ascii
    $a8 = "Network interface to search MediaServer on" ascii
  condition:
    5 of ($a*)
}


rule fb_l125_icecast {
  meta:
    name = "Icecast"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "xiph:icecast"
    version = "Icecast (?P<version>2\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /Icecast 2\.[0-9]+\.[0-9]+/
    $s1 = "Unknown mountpoint type: %s" ascii
    $s2 = "ERROR: You should not run icecast2 as root" ascii
    $s3 = "Icecast connection limit reached" ascii
    $s4 = "Starting relayed source at mountpoint" ascii
    $s5 = "does not start with '/', clients will be unable to connect" ascii
    $s6 = "Client deleted, exceeding maximum listeners for this mountpoint" ascii
    $s7 = "mountpoint \"%s\" already reserved" ascii
    $s8 = "Metadata on mountpoint %s changed to" ascii
  condition:
    $v and 3 of ($s*)
}


rule fb_l125_ices {
  meta:
    name = "ices"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "IceS (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /IceS [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Failed to reconnect to %s:%d (%s)" ascii
    $s2 = "Reconnect failed too many times, giving up." ascii
    $s3 = "Retrying connection to %s:%d (%s)" ascii
    $s4 = "Saving stream to file %s" ascii
    $s5 = "Trying restart on new substream" ascii
    $s6 = "No input module named \"%s\" could be found" ascii
    $s7 = "Timing control: can't determine sample rate for input, unsupported Opus version." ascii
  condition:
    $v and 3 of ($s*)
}


rule fb_l125_ifplugd {
  meta:
    name = "ifplugd"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "ifplugd (?P<version>[0-9]+\\.[0-9]+) initializing"
  strings:
    $v = /ifplugd [0-9]+\.[0-9]+ initializing/
    $s1 = "Could not create PID file %s." ascii
    $s2 = "Ignoring unknown signal %s" ascii
    $s3 = "Unknown API mode: %s" ascii
    $s4 = "SIGHUP: Interface %s" ascii
    $s5 = "Failed to kill daemon. (%s)" ascii
    $s6 = "ifplugd not running." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l125_libimobiledevice_glue {
  meta:
    name = "libimobiledevice-glue"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libimobiledevice-glue-1.0.so.0" ascii
    $s1 = "[socket] getifaddrs(): %s" ascii
    $s2 = "[socket] %s: fd_mode %d unsupported" ascii
    $s3 = "%s: ERROR: missing plist!" ascii
    $s4 = "[socket] ERROR: invalid fd in check_fd %d" ascii
    $s5 = "%s: sorry, plist type %d is not implemented for conversion." ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l125_libndp {
  meta:
    name = "libndp"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libndp: %s: " ascii
    $s1 = "%s: Failed to get iface name with index %d" ascii
    $s2 = "rcvd icmp6 packet too short (%luB)" ascii
    $s3 = "ignoring packet with bad hop limit (%d)" ascii
    $s4 = "rcvd invalid ND message" ascii
    $s5 = "Failed to setsockopt IPV6_RECVPKTINFO." ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_libnfs {
  meta:
    name = "libnfs"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libnfs:%d error: %s" ascii
    $s1 = "Libnfs pid:%d %d" ascii
    $s2 = "does not support NFSv4" ascii
    $s3 = "Not a server context." ascii
    $s4 = "open call failed with \"%s\"" ascii
    $s5 = "Failed to disconnect" ascii
    $s6 = "Invalid server string" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_libtatsu {
  meta:
    name = "libtatsu"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libtatsu.so.0" ascii
    $s1 = "TSS server returned: %s" ascii
    $s2 = "Request URL set to %s" ascii
    $s3 = "ERROR: Unable to find UniqueBuildID node" ascii
    $s4 = "ERROR: Unable to find ApChipID node" ascii
    $s5 = "DEBUG: Adding %s=%s to TSS entry" ascii
    $s6 = "WARNING: Unhandled condition '%s' while parsing RestoreRequestRules" ascii
  condition:
    $n and 3 of ($s*)
}


rule fb_l125_shellinabox {
  meta:
    name = "shellinabox"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n = "ShellInABox.js" ascii
    $s1 = "[server] Child %d launched" ascii
    $s2 = "[server] Failed to read URL!" ascii
    $s3 = "SHELLINABOX_PEERNAME=%s" ascii
    $s4 = "SHELLINABOX_REALIP=%s" ascii
    $s5 = "[server] Session %s done." ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l125_sshpass {
  meta:
    name = "sshpass"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "sshpass (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /sshpass [0-9]+\.[0-9]+/
    $s1 = "SSHPASS: searching for password prompt using match" ascii
    $s2 = "SSHPASS: detected host authentication prompt. Exiting." ascii
    $s3 = "SSHPASS: detected prompt, again. Wrong password. Terminating." ascii
    $s4 = "SSHPASS: detected prompt. Sending password." ascii
    $s5 = "Use \"sshpass -h\" to get help" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l125_vpnc {
  meta:
    name = "vpnc"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "vpnc_project:vpnc"
    version = "vpnc version (?P<version>[0-9][0-9a-z+.-]{0,40})"
  strings:
    $v = /vpnc version [0-9][0-9a-z+.-]{0,40}/
    $s1 = "VPNC started in background (pid: %d)..." ascii
    $s2 = "VPNC started in foreground..." ascii
    $s3 = "/usr/share/vpnc-scripts/vpnc-script" ascii
    $s4 = "S7.8 setup ipsec tunnel" ascii
    $s5 = "S5.1 xauth_request" ascii
    $s6 = "can't get tunnel HW address" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l125_zmap {
  meta:
    name = "zmap"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n = "zmap main thread started" ascii
    $s1 = "capturing responses on %s" ascii
    $s2 = "Unable to open socket: %s" ascii
    $s3 = "max targets is %u" ascii
    $s4 = "out of room in fieldset" ascii
    $s5 = "ZMap could not detect your default network interface." ascii
  condition:
    $n and 2 of ($s*)
}
