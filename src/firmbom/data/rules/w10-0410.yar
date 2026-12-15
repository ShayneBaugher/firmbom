// firmbom YARA rules, 10x10 lane 0410: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0410_kcodes_netusb {
  meta:
    id = "yara:fb_l0410_kcodes_netusb"
    name = "kcodes-netusb"
    license = "proprietary"
    origin = "proprietary"
    cpe = "kcodes:netusb"
    version = "(?P<version>[1-9]\\.[0-9]{2}\\.[0-9]{2}\\.[0-9]{1,2})"
  strings:
    $v  = /[1-9]\.[0-9]{2}\.[0-9]{2}\.[0-9]{1,2}/
    $s1 = "KC NetUSB General Driver" ascii
    $s2 = "INFO%04X: NetUSB %s, %08X : %s %s" ascii
    $s3 = "INFO%04X: Tunnel start sig error...old version windows driver?" ascii
    $s4 = "INFO%04X: Different command version: PC:%02X 302:%02X" ascii
    $s5 = "INFO%04X: cleanup_usbGeneralDriver end" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0410_rtpengine {
  meta:
    id = "yara:fb_l0410_rtpengine"
    name = "rtpengine"
    license = "GPL-3.0-only"
    origin = "open-source"
    cpe = "sipwise:rtpengine"
    version = "(?P<version>[1-9][0-9]?\\.[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,3})"
  strings:
    $v  = /[1-9][0-9]?\.[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}/
    $s1 = "[%s] Startup complete, version %s" ascii
    $s2 = "[%s] Version %s shutting down" ascii
    $s3 = "rtpengine-%s" ascii
    $s4 = "Print build time and exit" ascii
    $s5 = "RTPENGINE_REDIS_AUTH_PW" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0410_tplink_dnsproxy {
  meta:
    id = "yara:fb_l0410_tplink_dnsproxy"
    name = "tplink-dnsproxy"
    license = "proprietary"
    origin = "proprietary"
    description = "TP-Link dproxy DNS forwarder (dnsproxy)"
    nameless = "true"
  strings:
    $s1 = "# This is the IP of the upstream nameserver that dproxy queries" ascii
    $s2 = "no ipv6 dns addr" ascii
    $s3 = "/tmp/resolv.ipv6.conf" ascii
    $s4 = "ipv6 config.name_server:%s" ascii
    $s5 = "echo \"nameserver %s \" > %s" ascii
    $s6 = "dns_construct_error_reply" ascii
    $s7 = "dns_handle_new_query" ascii
    $s8 = "dns_decode_request" ascii
  condition:
    5 of ($s*)
}

rule fb_l0410_tplink_httpd {
  meta:
    id = "yara:fb_l0410_tplink_httpd"
    name = "tplink-httpd"
    license = "proprietary"
    origin = "proprietary"
    description = "TP-Link router web server (httpd) with uclited IPC"
  strings:
    $s1 = "Oops: httpd supports only one parameter now." ascii
    $s2 = "checksize error, please check the uclite models size" ascii
    $s3 = "use the cmd httpd -k and httpd -i to start up httpd" ascii
    $s4 = "echo check success > /dev/console 2>&1" ascii
  condition:
    2 of ($s*)
}


rule fb_l0410_tplink_uclited {
  meta:
    id = "yara:fb_l0410_tplink_uclited"
    name = "tplink-uclited"
    license = "proprietary"
    origin = "proprietary"
    description = "TP-Link uclited daemon: IPC with httpd and QoS/firewall control"
  strings:
    $s1 = "sendRegisterMsg ERROR" ascii
    $s5 = "SPI Firewall enabled" ascii
    $s6 = "PPTP Passthrough enabled" ascii
    $s7 = "reserve arp table is full!" ascii
    $s8 = "tc class add dev %s parent %s classid %s htb rate %dkbit ceil %dkbit" ascii
    $s9 = "usage: uclited -x {pid} {function} [a0 [a1 [a2 [a3]]]]" ascii
  condition:
    $s9 and 3 of ($s1, $s5, $s6, $s7, $s8)
}

