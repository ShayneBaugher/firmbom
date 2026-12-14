// firmbom YARA rules, lane 302: Wave 3 version depth: release versions for existing signatures (network)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l302_hcxdumptool {
  meta:
    extends = "hcxdumptool"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+(?:hcxdumptool %s|%s %s \\(C\\) %s ZeroBeat)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+(hcxdumptool %s|%s %s \(C\) %s ZeroBeat)/
    $s1 = "press GPIO button to terminate" ascii
    $s2 = "hcxdumptool %s" ascii
    $s3 = "%s %s (C) %s ZeroBeat" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l302_hcxtools {
  meta:
    extends = "hcxtools"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+(?:%s %s reading from|%s %s \\(C\\) %s ZeroBeat)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+(%s %s reading from|%s %s \(C\) %s ZeroBeat)/
    $s1 = "It is much better to run gzip to compress the files. Wireshark, tshark and hcxpcapngtool will understand this." ascii
    $s2 = "unsupported major pcapng version" ascii
    $s3 = "reading from %s..." ascii
    $s4 = "hcxtools" ascii
  condition:
    $v and 2 of ($s*)
}

// Wave 3 version depth, lane 302 (network): hping.

rule fb_l302_hping {
  meta:
    extends = "hping"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+-alpha-[0-9]+)\\x00+hping3? version %s \\(%s\\)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+-alpha-[0-9]+\x00+hping3? version %s \(%s\)/
    $s1 = "release.h,v 1.4 2004/04/09 23:38:56 antirez Exp" ascii
    $s2 = "  --icmp-ipsrc     set ip source                ( default 0.0.0.0 )" ascii
    $s3 = "set gateway address for ICMP redirect" ascii
  condition:
    $v and 2 of ($s*)
}

// https-dns-proxy: the version literal is NUL-separated from the 127.0.0.1 default that follows it.

rule fb_l302_https_dns_proxy {
  meta:
    extends = "https_dns_proxy"
    version = "(?P<version>20[0-9]{2}\\.[0-9]{1,2}\\.[0-9]{1,2})-[0-9]+\\x00+127\\.0\\.0\\.1"
  strings:
    $v  = /20[0-9][0-9]\.[0-9][0-9]?\.[0-9][0-9]?-[0-9]\x00+127\.0\.0\.1/
    $s1 = "Resolver may not support current HTTP/%s protocol version" ascii
    $s2 = "DNS polling initialized for '%s'" ascii
    $s3 = "Received new DNS server IP '%s'" ascii
    $s4 = "https_dns_proxy/0.3" ascii
  condition:
    $v and 2 of ($s*)
}

// httptunnel (htc and hts share the version banner: "3.3.git" followed by the program name).

rule fb_l302_httptunnel {
  meta:
    extends = "httptunnel"
    version = "(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)(?:\\.git)?\\x00+httptunnel"
  strings:
    $v  = /[0-9]+\.[0-9]+(\.[0-9]+)?(\.git)?\x00+httptunnel\x00/
    $s1 = "tunnel_in_connect: unknown HTTP version: %d.%d" ascii
    $s2 = "http_error_to_errno: 413 HTTP version not supported" ascii
    $s3 = "bug-httptunnel@gnu.org" ascii
  condition:
    $v and 2 of ($s*)
}
// ifstat: the release literal "1.1" is followed by "libifstat" (NUL-separated).

rule fb_l302_ibrdtn {
  meta:
    extends = "ibrdtn"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00 \\(build "
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00 \(build /
    $s1 = "IBR-DTN version: " ascii
    $s2 = "Syntax: dtnd [opti" ascii
    $s3 = "libibrdtn-1.0.so.1" ascii
  condition:
    $v and 2 of ($s*)
}

// klish (clish): release literal "2.2.3" sits between the XSLT message and the "Error: The -u an" string.

rule fb_l302_ifstat {
  meta:
    extends = "ifstat"
    version = "libifstat\\x00+(?P<version>[0-9]+\\.[0-9]+)\\x00"
  strings:
    $v  = /libifstat\x00+[0-9]+\.[0-9]+\x00/
    $s1 = "ifstat version %s." ascii
    $s2 = "warning: rollover for interface %s, reinitialising." ascii
  condition:
    $v and 2 of ($s*)
}

// libmaxminddb: the library and mmdblookup both state the release next to a NUL-separated neighbour.

rule fb_l302_ipfixprobe {
  meta:
    extends = "ipfixprobe"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+only one storage and output plugin"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+only one storage and output plugin/
    $s1 = "only one storage and output plugin can be specified" ascii
    $s2 = "flow exporter supporting various custom IPFIX elements" ascii
    $s3 = "ipfixprobe" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l302_iptstate {
  meta:
    extends = "iptstate"
    version = "IPTables State Top Version \\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+Usage: iptstate"
  strings:
    $v  = /IPTables State Top Version \x00+[0-9]+\.[0-9]+\.[0-9]+\x00+Usage: iptstate/
    $s1 = "IPTables State Top Version " ascii
    $s2 = "Usage: iptstate [<options>]" ascii
    $s3 = "IPTState - IPTables State Top" ascii
  condition:
    $v and 2 of ($s*)
}
// ipfixprobe: the release literal precedes the storage-plugin error message in the main binary.

rule fb_l302_jool {
  meta:
    extends = "jool"
    version = "(?P<version>4\\.[0-9]+\\.[0-9]+)\\.[0-9]+\\x00+\\+\\?Vi:f:"
  strings:
    $v  = /4\.[0-9]+\.[0-9]+\.[0-9]+\x00+\+\?Vi:f:/
    $s1 = "Could not parse Jool's Netlink response: %s" ascii
    $s2 = "This Netlink message lacks a Jool header." ascii
    $s3 = "Version mismatch. The kernel module's version is %u.%u.%u.%u," ascii
    $s4 = "joold" ascii
  condition:
    $v and 2 of ($s*)
}
// iptstate: the release sits in the NUL-padded run after "IPTables State Top Version ".

rule fb_l302_klish {
  meta:
    extends = "klish"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+Error: The -u an"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+Error: The -u an/
    $s1 = "CLI utility. Command line shell.The part of the klish project." ascii
    $s2 = "Error: The klish was built without XSLT support." ascii
  condition:
    $v and 2 of ($s*)
}
// jool (jool-tools): the 4-part release literal precedes the getopt option string.

rule fb_l302_libmaxminddb {
  meta:
    extends = "libmaxminddb"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+(?:Success \\(not|\\n  %s version %s)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+(Success \(not|\x0a  %s version %s)/
    $s1 = "Success (not an error)" ascii
    $s2 = "MaxMind.com" ascii
    $s3 = "  %s version %s" ascii
    $s4 = "libmaxminddb" ascii
  condition:
    $v and 2 of ($s*)
}

// libnetconf2: the build path embeds the release (libnetconf2-2.0.24/src/...).

rule fb_l302_libnetconf2 {
  meta:
    extends = "libnetconf2"
    version = "libnetconf2-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/[a-z_]+\\.c"
  strings:
    $v  = /libnetconf2-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_]+\.c/
    $s1 = "Reading from the SSH channel failed (%s)." ascii
    $s2 = "Filter is neither an XML subtree nor an XPath expression" ascii
    $s3 = "SSH channel write failed." ascii
  condition:
    $v and 2 of ($s*)
}

// ibrdtnd (dtnd): release literal followed by " (build " in the version banner.
