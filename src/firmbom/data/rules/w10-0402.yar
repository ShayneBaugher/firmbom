// firmbom YARA rules, 10x10 lane 0402: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0402_tplink_client_mgmt {
  meta:
    name = "tplink-client-mgmt"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "client_mgmt: dhcp obtain failed." ascii
    $s2 = "ARP_sniffer: bridge buff malloc failed." ascii
    $s3 = "ARP_sniffer: get bridge failed." ascii
    $s4 = "ARP_sniffer: neigh buff malloc failed." ascii
    $s5 = "ARP_sniffer: get neigh failed." ascii
    $s6 = "ARP_sniffer: obtain bridge failed." ascii
    $s7 = "ARP_sniffer: bridge table read failed!" ascii
    $s8 = "ARP_sniffer: netlink socket open error." ascii
    $s9 = "client_mgmt: dhcp.leases open error." ascii
  condition:
    5 of ($s*)
}


rule fb_l0402_tplink_improxy {
  meta:
    name = "tplink-improxy"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "Disable IGMP, there is not igmp upstream interface or igmp downstream interface" ascii
    $s2 = "Disable MLD, there is not mld upstream interface or mld downstream interface" ascii
    $s3 = "group %s IGMPv2 version timer expired" ascii
    $s4 = "group %s IGMPv1/MLDv1 version timer expired" ascii
    $s5 = "source %s timeout, free it" ascii
    $s6 = "group %s timeout, will contive to include mode" ascii
    $s7 = "cleanup group %s" ascii
    $s8 = "interface %s don't have ipv6 address" ascii
    $s9 = "SIOCGIFADDR filed %s" ascii
  condition:
    5 of ($s*)
}

rule fb_l0402_tplink_nvrammanager {
  meta:
    name = "tplink-nvrammanager"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "[NU_Error](%s) %05d: ctx is not inited!" ascii
    $s2 = "nvram_ubus: Failed to set cancel state." ascii
    $s3 = "nvram_ubus: Failed to set cancel type." ascii
    $s4 = "nvram_ubus: Failed to connect to ubus." ascii
    $s5 = "nvram_ubus: Failed to publish object: %s" ascii
    $s6 = "write err: open mtd fail" ascii
    $s7 = "read err: fread fail(%#x,%#x)" ascii
    $s8 = "erase err: get mtd info fail." ascii
    $s9 = "read: %d/%d will be read to mem" ascii
  condition:
    5 of ($s*)
}


rule fb_l0402_tplink_smartipd {
  meta:
    name = "tplink-smartipd"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "[%s %d] lan_ip is %s" ascii
    $s2 = "[%s %d] lan_mask is %s" ascii
    $s3 = "[%s %d] lan_gw is %s" ascii
    $s4 = "[%s %d] create ibus thread successfully" ascii
    $s5 = "[%s %d] create ibus thread failed" ascii
    $s6 = "[%s %d] blob to json failed." ascii
    $s7 = "[%s %d] register smartip event failed." ascii
    $s8 = "[%s %d] open dhcp config wrong" ascii
    $s9 = "[%s %d] Invalid action." ascii
  condition:
    5 of ($s*)
}


rule fb_l0402_tplink_sync_server {
  meta:
    name = "tplink-sync-server"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "sync-server:%s:%d: [ERR] Invalid parameters" ascii
    $s2 = "sync-server:%s:%d: [DBG] Will set all mac" ascii
    $s3 = "sync-server:%s:%d: [DBG] flagStr %s, newValue %s" ascii
    $s4 = "sync-server:%s:%d: [ERR] Failed to alloc uci ctx" ascii
    $s5 = "sync-server:%s:%d: [ERR] uci_load %s error!" ascii
    $s6 = "sync-server:%s:%d: [DBG] About to set mac %s" ascii
    $s7 = "sync-server:%s:%d: [ERR] Invalid parameter." ascii
    $s8 = "sync-server:%s:%d: [DBG] Set successfully" ascii
    $s9 = "sync-server:%s:%d: [DBG] element name: %s." ascii
  condition:
    5 of ($s*)
}


rule fb_l0402_tplink_tmpserver {
  meta:
    name = "tplink-tmpserver"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "tpApp_lua_get_table_function failed" ascii
    $s2 = "tpApp_lua_push_table failed" ascii
    $s3 = "tpApp_lua_call_luci failed" ascii
    $s4 = "tpApp_lua_pop_table failed" ascii
    $s5 = "tpApp_lua_call_luci successed" ascii
    $s6 = "encrypt key is %s" ascii
    $s7 = "decrypt key is %s" ascii
    $s8 = "nvrammanager -w /tmp/mac-tmp -p default-mac" ascii
    $s9 = "getfirm PRODUCT_ID > /tmp/productid-tmp" ascii
  condition:
    5 of ($s*)
}


rule fb_l0402_tplink_usbshare {
  meta:
    name = "tplink-usbshare"
    origin = "proprietary"
    nameless = "true"
  strings:
    $s1 = "Max folders in per volumn(%d:%d)" ascii
    $s2 = "Duplicated sharename %s" ascii
    $s3 = "Enable/Disable volumn %s failed" ascii
    $s4 = "USB device mount info loaded failed" ascii
    $s5 = "share_folder_add start" ascii
    $s6 = "share_folder_del start" ascii
    $s7 = "share_folder_enable(1) start" ascii
    $s8 = "Invalid devname %s" ascii
    $s9 = "Can't find folder %s %s" ascii
  condition:
    5 of ($s*)
}

