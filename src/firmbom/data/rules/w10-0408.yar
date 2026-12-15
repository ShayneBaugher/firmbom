// firmbom YARA rules, 10x10 lane 0408: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0408_mcad {
  meta:
    name = "mcad"
    license = "NOASSERTION"
    origin = "proprietary"
  strings:
    $c = "Copyright 2006-2021, Ubiquiti Inc. <support@ubnt.com>" ascii
    $n = "/tmp/.mcad.%zu" ascii
    $m1 = "Starting mca daemon v%s" ascii
    $m2 = "Heartbeat reporter created successfully" ascii
    $m3 = "[%s:%d] Invalid packet version, dropping" ascii
    $m4 = "asks agent to stop report heartbeating to the console" ascii
  condition:
    $c and $n and 2 of ($m*)
}


rule fb_l0408_ntfs_3g {
  meta:
    extends = "ntfs_3g"
    version = "(?P<version>20[0-9][0-9]\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /20[0-9][0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00\x0a?%s %s %s %d - Third Generation NTFS/
    $s1 = "%s %s %s %d - Third Generation NTFS" ascii
    $s2 = "Jean-Pierre Andre" ascii
    $s3 = "integrated FUSE" ascii
  condition:
    $v and 2 of ($s*)
}

// Ubiquiti airOS daemons and modules (versionless: the binaries state no release of their own).


rule fb_l0408_pptpd {
  meta:
    extends = "pptpd"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00\x0a?pptpd v%s/
    $s1 = "Usage: pptpd [options], where options are:" ascii
    $s2 = "PPTPD: failed to open(%s), errno=%d" ascii
    $s3 = "Displays the pptpd version number." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0408_spectralbox {
  meta:
    name = "spectraltool"
    license = "NOASSERTION"
    origin = "proprietary"
  strings:
    $n = "spectraltool" ascii
    $m1 = "Spectral Scan Server Configuration" ascii
    $m2 = "Spectral Scan Simulator (Playback Mode)" ascii
    $m3 = "Usage: spectraltool [-i <device>] [command]" ascii
    $m4 = "ERROR: Failed to open /etc/version" ascii
  condition:
    $n and 2 of ($m*)
}


rule fb_l0408_ubntbox {
  meta:
    name = "ubntbox"
    license = "NOASSERTION"
    origin = "proprietary"
  strings:
    $c = "Copyright 2006-2021, Ubiquiti Inc. <support@ubnt.com>" ascii
    $n = "ubntbox" ascii
    $m1 = "ubnt-caldata" ascii
    $m2 = "ubnt-pcap-filter" ascii
    $m3 = "/proc/ubnthal/board.inc" ascii
    $m4 = "Invalid version '%s'" ascii
  condition:
    $c and $n and 2 of ($m*)
}


rule fb_l0408_ubnthal {
  meta:
    name = "ubnthal"
    license = "NOASSERTION"
    origin = "proprietary"
  strings:
    $n = "ubnthal" ascii
    $m1 = "ubnthal: Unknown ARCH, board not detected" ascii
    $m2 = "(low_power_data.ah_p_low_power_range_data == NULL)" ascii
    $m3 = "ubnthal_get_radio_tx_power_max" ascii
  condition:
    $n and 2 of ($m*)
}

rule fb_l0408_udapi_server {
  meta:
    name = "udapi-server"
    license = "NOASSERTION"
    origin = "proprietary"
  strings:
    $n1 = "UDAPI version v1.0" ascii
    $n2 = "/var/run/ubnt-udapi-server.sock" ascii
    $m1 = "Unable to read firmware version from uploaded file" ascii
    $m2 = "Incorrect firmware version. Error code: %d" ascii
    $m3 = "Unable to read full fw version" ascii
  condition:
    ($n1 or $n2) and 2 of ($m*)
}


rule fb_l0408_v4l_utils {
  meta:
    extends = "v4l_utils"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00v4l2-ctl %s%s/
    $s1 = "Option '%s' requires a" ascii
    $s2 = "%s: not a v4l2 node" ascii
    $s3 = "show version information" ascii
  condition:
    $v and 2 of ($s*)
}

