// firmbom YARA rules, lane 103: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l103_blktrace {
  meta:
    name = "blktrace"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = ".blktrace." ascii
    $s2 = "%s.blktrace.%d" ascii
    $s3 = "Trace started at %s" ascii
    $s4 = "Invalid stopwatch start timer: %s" ascii
    $s5 = "Bad format specifier - need ',' %s" ascii
    $s6 = "unsupported trace version %x" ascii
  condition:
    3 of them
}


rule fb_l103_c_icap_content_filtering {
  meta:
    name = "c-icap-modules"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "Srv_Content_Filtering content-length:%lu bigger than maxBodyData:%ld" ascii
    $s2 = "Srv_Content_Filtering no body data will not process" ascii
    $s3 = "srv_content_filtering: Will use profile '%s'" ascii
    $s4 = "matchHeaderRegex:Apply to the header %s the regex '%s'" ascii
    $s5 = "Srv_Content_Filtering content type %s will not process" ascii
    $s6 = "Server: C-ICAP" ascii
  condition:
    3 of them
}

rule fb_l103_c_icap_url_check {
  meta:
    name = "c-icap-modules"
    id = "yara:fb_l103_c_icap_content_filtering"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "srv_url_check: Add lookup db '%s'. Description: '%s'" ascii
    $s2 = "srv_url_check: Matches sub category: %s" ascii
    $s3 = "srv_url_check: WARNING the lookup db %s does not exists!" ascii
    $s4 = "srv_url_check: Destroy lookup table %s" ascii
    $s5 = "libc-icap-mod-urlcheck.debug" ascii
    $s6 = "Server: C-ICAP" ascii
  condition:
    3 of them
}


rule fb_l103_c_icap_virus_scan {
  meta:
    name = "c-icap-modules"
    id = "yara:fb_l103_c_icap_content_filtering"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "Server: C-ICAP/virus_scan" ascii
    $s2 = "Print violation: %s (next bytes: %d)" ascii
    $s3 = "recomputing istag ..." ascii
    $s4 = "ISTAG update %s" ascii
    $s5 = "libc-icap-mod-virus-scan.debug" ascii
  condition:
    3 of them
}


rule fb_l103_cage {
  meta:
    name = "cage"
    license = "MIT"
    origin = "open-source"
    version = "Cage version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Cage version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Usage: %s [OPTIONS] [--]" ascii
    $s2 = "[%s:%d] Running as root user, this is dangerous" ascii
    $s3 = "[%s:%d] Unable to drop root, refusing to start" ascii
    $s4 = "[%s:%d] setuid/setgid bit detected, dropping permissions" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l103_softethervpn5_cedar {
  meta:
    name = "softethervpn"
    license = "Apache-2.0"
    origin = "open-source"
    version = "SoftEtherVPN-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /SoftEtherVPN-[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "SoftEther VPN Server Manager Developer Edition" ascii
    $s2 = "SoftEther VPN Command-Line Admin Tool" ascii
    $s3 = "SoftEther VPN User-mode Router Developer Edition" ascii
    $s4 = "SoftEther VPN Client RPC Port Open Failed." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l103_softethervpn_server {
  meta:
    name = "softethervpn"
    id = "yara:fb_l103_softethervpn5_cedar"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "SoftEther VPN Server (Cascade Mode)" ascii
    $s2 = "https://update-check.softether-network.net/update/update.aspx?family=%s&software=%s&mybuild=%u&lang=%s" ascii
    $s3 = "====== SoftEther VPN System Debug Information ======" ascii
    $s4 = "x%c.x%c.servers.nat-traversal.softether-network.net." ascii
    $s5 = "Error: Can't read string tables (invalid version: '%s'!='%s')" ascii
    $s6 = "DetectIsServerSoftEtherVPN Error." ascii
  condition:
    3 of them
}


rule fb_l103_ssdeep {
  meta:
    name = "ssdeep"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "ssdeep_project:ssdeep"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00%s version %s by Jesse Kornblum and the ssdeep Project/
    $s1 = "Usage: %s [-m file] [-k file] [-dpgvrsblcxa] [-t val] [-h|-V] [FILES]" ascii
    $s2 = "%s: Did not process files large enough to produce meaningful results" ascii
    $s3 = "ssdeep,1.1--blocksize:hash:hash,filename" ascii
    $s4 = "Unable to add hash to set of known hashes" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l103_sstp_client {
  meta:
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00{1,2}sstp-client\\x00%s version %s"
    name = "sstp-client"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $ver = /[0-9]+\.[0-9]+\.[0-9]+\x00sstp-client\x00%s version %s/ ascii
    $s1 = "https://gitlab.com/eivnaes/sstp-client" ascii
    $s2 = "SSTP session was established for %s" ascii
    $s3 = "Waiting for sstp-plugin to connect on: %s" ascii
    $s4 = "Received callback from sstp-plugin" ascii
    $s5 = "SSTP_DUPLEX_POST %s HTTP/1.1" ascii
    $s6 = "Available sstp options:" ascii
  condition:
    3 of ($s*) and ($ver or true)
}


rule fb_l103_stubby {
  meta:
    name = "stubby"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "Stubby (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Stubby [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "WARNING: No Stubby config file found... using minimal default config (Opportunistic Usage)" ascii
    $s2 = "Not starting because a running stubby was found on pid: %d" ascii
    $s3 = "Privacy Usage Profile is %s" ascii
    $s4 = "DNSSEC Validation is %s" ascii
  condition:
    $v and 2 of ($s*)
}

