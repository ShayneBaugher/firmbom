// firmbom YARA rules, 10x10 lane 0108: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0108_ahcpd {
  meta:
    name = "ahcpd"
    license = "NOASSERTION"
    origin = "open-source"
    id = "yara:fb_l0108_ahcpd"
  strings:
    $u = "Syntax: ahcpd [-m group] [-p port] [-n] [-4] [-6] [-N]" ascii
    $m1 = "Lease file %s has wrong version." ascii
    $m2 = "Received packet with version %d." ascii
    $e1 = "AHCP_IPv6_PREFIX_DELEGATION" ascii
    $e2 = "AHCP_NAMESERVER" ascii
    $p = "/var/lib/ahcpd-unique-id" ascii
  condition:
    $u and 1 of ($m*) and 1 of ($e*, $p)
}


rule fb_l0108_batmand {
  meta:
    name = "batmand"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l0108_batmand"
  strings:
    $u = "Usage: batman [options] interface [interface interface]" ascii
    $b = "B.A.T.M.A.N. %s (compatibility version %i)" ascii
    $m1 = "Drop packet: incompatible batman version (%i) " ascii
    $m2 = "Deleting all BATMAN routes" ascii
    $m3 = "No batman nodes in range ... " ascii
    $s = "/var/run/batmand.socket" ascii
  condition:
    ($u or $b) and 1 of ($m*) and $s
}


rule fb_l0108_cjdns {
  meta:
    name = "cjdns"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l0108_cjdns"
  strings:
    $s1 = "cjdns memory snapshot" ascii
    $m1 = "DROP query from [%s] because their version is [%d] and they won't respect do-not-disturb" ascii
    $m2 = "not sending [%s] because version is old" ascii
    $m3 = "No peer found who is version >= 20" ascii
    $m4 = "not a valid cjdns public key" ascii
    $m5 = "DROP Message without version" ascii
  condition:
    $s1 and 2 of ($m*)
}

rule fb_l0108_dhcp_helper {
  meta:
    name = "dhcp-helper"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l0108_dhcp_helper"
  strings:
    $b1 = "dhcp-helper version %s, %s" ascii
    $m1 = "dhcp-helper: no destination specifed; give at least -s or -b option." ascii
    $m2 = "dhcp-helper: cannot resolve server name %s" ascii
    $m3 = "dhcp-helper: interface %s cannot broadcast" ascii
    $m4 = "Forward DHCP requests as broadcasts via <interface>" ascii
  condition:
    $b1 and 2 of ($m*)
}


rule fb_l0108_fdk_aac {
  meta:
    name = "fdk-aac"
    license = "NOASSERTION"
    origin = "open-source"
    id = "yara:fb_l0108_fdk_aac"
  strings:
    $so = "libfdk-aac.so.2" ascii
    $d1 = "AAC Decoder Lib" ascii
    $e1 = "AAC Encoder" ascii
    $s1 = "FDK_QmfDomain_InitFilterBank" ascii
    $s2 = "FDK_InitBitBuffer" ascii
    $s3 = "FDK_chMapDescr_getMapValue" ascii
  condition:
    $so and 1 of ($d1, $e1) and 2 of ($s*)
}


rule fb_l0108_libnatpmp {
  meta:
    name = "libnatpmp"
    license = "BSD-3-Clause"
    origin = "open-source"
    id = "yara:fb_l0108_libnatpmp"
  strings:
    $so = "libnatpmp.so.1" ascii
    $m1 = "unsupported nat-pmp version error from server" ascii
    $m2 = "Unknown libnatpmp error" ascii
    $f1 = "sendnatpmprequest" ascii
    $f2 = "readnatpmpresponseorretry" ascii
  condition:
    $f1 and $f2 and 1 of ($m*) and $so
}


rule fb_l0108_libpq {
  meta:
    name = "libpq"
    license = "PostgreSQL"
    origin = "open-source"
    id = "yara:fb_l0108_libpq"
  strings:
    $so = "libpq.so.5" ascii
    $m1 = "libpq is incorrectly linked to backend functions" ascii
    $m2 = "invalid SSL protocol version range" ascii
    $e1 = "PGSSLMINPROTOCOLVERSION" ascii
    $e2 = "SSL-Minimum-Protocol-Version" ascii
    $f1 = "PQlibVersion" ascii
  condition:
    $so and $m1 and ($m2 or $e1 or $e2) and $f1
}

