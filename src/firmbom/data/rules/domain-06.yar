// firmbom YARA rules, lane 06: Automotive Ethernet, time sync and AVB/TSN
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l06_linuxptp {
  meta:
    extends = "linuxptp"
    version = "\\x00(?P<version>[1-9][0-9]*\\.[0-9]+(?:\\.[0-9]+)?)\\x00"
  strings:
    // bare release literal, bounded by NUL bytes on both sides (its own string run)
    $v = /\x00[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,2})?\x00/
    $s0 = "linuxptp.debug" ascii
    $s1 = "clockcheck: clock jumped backward or running slower than expected!" ascii
    $s2 = "ts2phc.channel" ascii
    $s3 = "Switching PHC, clock is not adjustable" ascii
  condition:
    $v and 3 of ($s*)
}


rule fb_l06_phc2sys {
  meta:
    extends = "linuxptp"
    version = "\\x00(?P<version>[1-9][0-9]*\\.[0-9]+(?:\\.[0-9]+)?)\\x00"
  strings:
    // bare release literal, bounded by NUL bytes on both sides (its own string run)
    $v = /\x00[0-9]{1,2}\.[0-9]{1,2}(\.[0-9]{1,2})?\x00/
    $s0 = "linuxptp.debug" ascii
    $s1 = "/var/run/phc2sys.%d" ascii
    $s2 = "Lost connection to ptp4l #%d" ascii
    $s3 = "no PHC ready, waiting..." ascii
    $s4 = "Waiting for ptp4l..." ascii
    $s5 = "PPS is not in sync with PHC (0.%09lld)" ascii
  condition:
    $v and 3 of ($s*)
}


rule fb_l06_ptpd {
  meta:
    name = "ptpd"
    license = "ISC"
    origin = "open-source"
    version = "(?:ptpd2 version|PTPDv2) (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /(ptpd2 version|PTPDv2) [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Another ptpd2 instance is running: %s locked by PID %d" ascii
    $s2 = "Bind ptpd2 process to a selected CPU core number." ascii
    $s3 = "Leap seconds file is expired. Please download the current version" ascii
    $s4 = "Compatibility option: when enabled, ptpd2 will ignore" ascii
    $s5 = "PTP idle timeout: if PTPd is in SLAVE state and there have been no clock" ascii
  condition:
    $v and 3 of ($s*)
}


rule fb_l06_statime {
  meta:
    name = "statime"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)Linux daemon for the Statime"
  strings:
    $v = /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}Linux daemon for the Statime/
    $s1 = "Linux daemon for the Statime Precision Time Protocol library" ascii
    $s2 = "statime-linux/src/tlvforwarder.rs" ascii
    $s3 = "statime/src/shared_clock.rs" ascii
    $s4 = "statime::ptp_instance" ascii
  condition:
    $v and 2 of ($s*)
}
