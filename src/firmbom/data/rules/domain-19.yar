// firmbom YARA rules, lane 19: IoT: embedded web, device management and config
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l19_netopeer2_server {
  meta:
    name = "netopeer2"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "netopeer2-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /netopeer2-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_]+\.c/ ascii
    $s1 = "Another instance of the Netopeer2 server is running." ascii
    $s2 = "Could not open netopeer2 server directory \"%s\" (%s)." ascii
    $s3 = "Failed opening netopeer2 server directory \"%s\"." ascii
    $s4 = "/var/run/netopeer2-server.sock" ascii
    $s5 = "/var/run/netopeer2-server.pid" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l19_rpcd {
  meta:
    extends = "openwrt_rpcd"
  strings:
    $s1 = "/var/run/rpcd/sessions" ascii
    $s2 = "rpcd-plugin-session" ascii
    $s3 = "rpcd-plugin-uci" ascii
    $s4 = "/usr/libexec/rpcd/%s" ascii
    $s5 = "rpcd-plugin-exec-%s" ascii
  condition:
    3 of ($s*)
}


rule fb_l19_sysrepo {
  meta:
    extends = "sysrepo"
    version = "sysrepo-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/src/"
  strings:
    $v  = /sysrepo-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_]+\.c/ ascii
    $s1 = "SYSREPO_REPOSITORY_PATH" ascii
    $s2 = "SYSREPO_SHM_PREFIX" ascii
    $s3 = "Module \"%s\" was not found in sysrepo." ascii
    $s4 = "http://www.sysrepo.org/yang/sysrepo" ascii
  condition:
    $v or 2 of ($s*)
}


rule fb_l19_ubus {
  meta:
    extends = "ubus"
  strings:
    $s1 = "/var/run/ubus/ubus.sock" ascii
    $s2 = "ubus.acl.sequence" ascii
    $s3 = "ubus.object.add" ascii
    $s4 = "ubus.object.remove" ascii
    $s5 = "failed to connect to ubus" ascii
  condition:
    2 of ($s*)
}


rule fb_l19_ustream_ssl {
  meta:
    name = "ustream-ssl"
    license = "ISC"
    origin = "open-source"
  strings:
    $m1 = "certificate is self-signed or not signed by a trusted CA" ascii
    $m2 = "certificate has been revoked" ascii
    $m3 = "certificate has expired" ascii
    $s1 = "ustream_ssl_ops" ascii
  condition:
    $s1 and 2 of ($m*)
}