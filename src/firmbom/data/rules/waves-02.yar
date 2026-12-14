// firmbom waves program, wave 2 (pilot): gate-passed rules (compile, lint, positives with version, zero
// hits in the closed-source negative corpus). Evidence: D:\firmbom-work\waves\02\<lane>\manifest.jsonl.

// from lane-0201.yar
rule fb_l0201_dcadec {
  meta:
    id = "yara:fb_l0201_dcadec"
    name = "dcadec"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "dcadec is a free DTS Coherent Acoustics decoder" ascii
    $s2 = "dcadec comes with ABSOLUTELY NO WARRANTY" ascii
    $s3 = "libdcadec/xll_decoder.c" ascii
    $s4 = "Unsupported XLL stream version (%d)" ascii
    $s5 = "Multiple sub-streams, audio presentations and/or assets are not supported" ascii
  condition:
    3 of them
}

rule fb_l0201_editline_lib {
  meta:
    id = "yara:fb_l0201_editline"
    name = "editline"
    license = "Spencer-94"
    origin = "open-source"
  strings:
    $n1 = "libeditline.so.1" ascii
    $s1 = "Failed tcgetattr()" ascii
    $s2 = "Failed tcsetattr(TCSADRAIN)" ascii
    $s3 = "rl_attempted_completion_over" ascii
    $s4 = "el_filename_list_possib" ascii
  condition:
    all of ($s1, $s2) and 1 of ($n1, $s3, $s4)
}
rule fb_l0201_twolame {
  meta:
    id = "yara:fb_l0201_twolame"
    name = "twolame"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "TwoLAME version %s (%s)" ascii
    $s2 = "Usage: twolame [options] <infile> [outfile]" ascii
    $s3 = "Error: initializing libtwolame encoder failed." ascii
    $s4 = "MPEG Audio Layer II (MP2) encoder" ascii
  condition:
    3 of them
}

rule fb_l0201_popt {
  meta:
    id = "yara:fb_l0201_popt"
    name = "popt"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "option type (%u) not implemented in popt" ascii
    $s2 = "Options implemented via popt alias/exec:" ascii
    $s3 = "/etc/popt.d/*" ascii
    $s4 = "--POPTdesc=" ascii
    $s5 = "--POPTargs=" ascii
  condition:
    3 of them
}
rule fb_l0201_opendtu {
  meta:
    id = "yara:fb_l0201_opendtu"
    name = "OpenDTU"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?<![0-9.])v(?P<version>[0-9]{2}\\.[0-9]{1,2}\\.[0-9]{1,2})(?![0-9.])"
  strings:
    $v = /v[0-9]{2}\.[0-9]{1,2}\.[0-9]{1,2}\x00[0-9]{4}-[0-9]{2}-[0-9]{2}T/
    $s1 = "Restart OpenDTU" ascii
    $s2 = "Initialize Hoymiles interface..." ascii
    $s3 = "Adding inverter failed: Unsupported type" ascii
    $s4 = "Only 10 inverters are supported!" ascii
    $s5 = "DTU serial check: Using existing serial" ascii
  condition:
    $v and 2 of ($s*)
}
// from lane-0202.yar
rule fb_l0202_sysvinit {
  meta:
    id = "yara:fb_l0202_sysvinit"
    name = "sysvinit"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "@\\(#\\) init (?P<version>[0-9]+\\.[0-9]+) miquels@cistron\\.nl"
  strings:
    $v  = /@\(#\) init [0-9]+\.[0-9]+ miquels@cistron\.nl/
    $n  = /INIT_VERSION=sysvinit-[0-9.]{1,8}/
    $s1 = "SysV init version: %s" ascii
    $s2 = "Trying to re-exec init" ascii
    $s3 = "Sending processes configured via /etc/inittab the TERM signal" ascii
    $s4 = "Initdefault level '%c' is invalid" ascii
    $s5 = "Please stand by while rebooting the system." ascii
    $s6 = "shutdown: can use \"-n\" for halt or reboot only." ascii
  condition:
    $v and $n and 1 of ($s*)
}

rule fb_l0202_openh264 {
  meta:
    id = "yara:fb_l0202_openh264"
    name = "openh264"
    license = "BSD-2-Clause"
    origin = "open-source"
    cpe = "cisco:openh264"
  strings:
    $n  = "libopenh264.so" ascii
    $s1 = "[OpenH264] this = 0x%p, Error:" ascii
    $s2 = "CWelsDecoder::init_decoder(), openh264 codec version = %s, ParseOnly = %d" ascii
    $s3 = "CWelsH264SVCEncoder::SetOption enable LTR = %d,ltrnum = %d" ascii
    $s4 = "CWelsH264SVCEncoder::EncodeFrame(), wrong iColorFormat %d" ascii
    $s5 = "CWelsH264SVCEncoder::WelsCodeOnePicPartition: DynSliceRealloc not successful" ascii
  condition:
    $n and 2 of ($s*)
}

// from lane-0203.yar
rule fb_l0203_openevse {
  meta:
    name = "open_evse"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    nameless = "true"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\.(?:legacy|CGMI)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\.(legacy|CGMI)/
    $s1 = "Open EVSE" ascii
    $s2 = "GFI Self Test" ascii
    $s3 = "Stuck Relay Chk" ascii
    $s4 = "Vent Req'd Check" ascii
    $s5 = "Temperature Chk" ascii
    $s6 = "Diode Check" ascii
    $s7 = "SERVICE REQUIRED" ascii
    $s8 = "STUCK RELAY" ascii
    $s9 = "OPEN RELAY" ascii
  condition:
    $v and 5 of ($s*)
}
rule fb_l0203_grbl {
  meta:
    name = "grbl"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "\\[VER:(?P<version>[0-9]+\\.[0-9]+[a-z])\\.[0-9]+:"
  strings:
    $v  = /\[VER:[0-9]+\.[0-9]+[a-z]\.[0-9]+:/ ascii
    $b  = /Grbl [0-9]+\.[0-9]+[a-z] \['\$' for help\]/ ascii
    $s1 = "[HLP:$$ $# $G $I $N $x=val $Nx=line $J=line $SLP $C $X $H ~ ! ? ctrl-x]" ascii
    $s2 = "Check Limits" ascii
    $s3 = "'$H'|'$X' to unlock" ascii
    $s4 = "Restoring spindle" ascii
  condition:
    $v and 2 of ($b, $s*)
}
// from lane-0203.source.yar
