// firmbom YARA rules, lane 04: Automotive: CAN, ISO-TP and diagnostics
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l04_canboat {
  meta:
    id = "yara:fb_l04_canboat"
    name = "canboat"
    license = "Apache-2.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "ACTISENSE_MXPGN" ascii
    $s2 = "ACTISENSE_N2K_ASCII" ascii
    $s3 = "PLAIN_MIX_FAST" ascii
    $s4 = "Accept $PCDIN and $MXPGN sentences whose checksum is wrong" ascii
    $s5 = "Print geographic format in dd.mm.mmm format" ascii
    $s6 = "-quirk gps-rollover" ascii
    $s7 = "Correct GNSS dates (PGN 129029, 129033, and 126992" ascii
    $s8 = "Print the version of the program and quit" ascii
  condition:
    5 of them
}


rule fb_l04_cannelloni {
  meta:
    id = "yara:fb_l04_cannelloni"
    name = "cannelloni"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Usage: cannelloni OPTIONS" ascii
    $s2 = "cannelloni Release: " ascii
    $s3 = "enable SCTP transport." ascii
    $s4 = "enable frame sorting" ascii
    $s5 = "buffer timeout for can messages (us)" ascii
    $s6 = "enable debugging of internal buffer structures" ascii
    $s7 = "no peer checking" ascii
    $s8 = "can interface, default: vcan0" ascii
  condition:
    3 of them
}


rule fb_l04_canopenlinux {
  meta:
    id = "yara:fb_l04_canopenlinux"
    name = "CANopenLinux"
    license = "Apache-2.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "CANopen Node-id (1..127) or 0xFF (LSS unconfigured)." ascii
    $s2 = "Enable reboot on CANopen NMT reset_node command." ascii
    $s3 = "Path and filename prefix for data storage files." ascii
    $s4 = "local-/tmp/CO_command_socket" ascii
    $s5 = "epoll_ctl(del, gtwa_fd), tmo" ascii
    $s6 = "socket error or hangup, event=" ascii
    $s7 = "epoll_ctl(timer_fd)" ascii
    $s8 = "epoll_create()" ascii
  condition:
    5 of them
}


rule fb_l04_iso14229 {
  meta:
    id = "yara:fb_l04_iso14229"
    name = "iso14229"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "RDTCI subFunc 0x%02X is not supported." ascii
    $s2 = "Unhandled UDSEvent %d, srv.fn not installed!" ascii
    $s3 = "maxNumberOfBlockLength too short" ascii
    $s4 = "Clamping maxNumberOfBlockLength %hu to %hu" ascii
    $s5 = "0x27: no seed data was copied" ascii
    $s6 = "Unsupported DDDI subFunc 0x%02X" ascii
    $s7 = "got RCRRP, set p2 timer to" ascii
    $s8 = "p2_star_ms must be >= p2_ms" ascii
    $s9 = "0x87 LinkControl: Transitioning mode without suppressing response!" ascii
  condition:
    5 of them
}


rule fb_l04_isotp_c {
  meta:
    id = "yara:fb_l04_isotp_c"
    name = "isotp-c"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Single-frame length too small." ascii
    $s2 = "First frame should be 8 bytes in length." ascii
    $s3 = "Multi-frame response too large for receiving buffer." ascii
    $s4 = "Consecutive frame too short." ascii
    $s5 = "Flow control frame too short." ascii
    $s6 = "Abort previous message, transmission in progress." ascii
    $s7 = "Increase ISO_TP_MAX_MESSAGE_SIZE to set a larger buffer" ascii
    $s8 = "Should not use multiple frame transmission." ascii
  condition:
    5 of them
}


rule fb_l04_libdoip {
  meta:
    id = "yara:fb_l04_libdoip"
    name = "libdoip"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "not handled payload type occured in receiveMessage()" ascii
    $s2 = "Failed Sending Vehicle Announcement" ascii
    $s3 = "Sending Vehicle Announcement" ascii
    $s4 = "Broadcast Option set successfully" ascii
    $s5 = "Broadcast Address set succesfully" ascii
    $s6 = "DoiPServer received from server application: " ascii
    $s7 = "Disconnecting failed. Try Again" ascii
  condition:
    3 of them
}
rule fb_l04_socketcand {
  meta:
    id = "yara:fb_l04_socketcand"
    name = "socketcand"
    license = "GPL-2.0-only OR BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "< isotpmode >" ascii
    $s2 = "< controlmode >" ascii
    $s3 = "Discovery beacon disabled" ascii
    $s4 = "Closing client connection." ascii
    $s5 = "socketcand [-v | --verbose]" ascii
    $s6 = "socketcand version" ascii
  condition:
    3 of them
}

