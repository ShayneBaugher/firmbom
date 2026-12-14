// firmbom YARA rules, lane 213: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l213_dm9051 {
  meta:
    name = "dm9051"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "dm9051 default setup failed" ascii
    $s2 = "create dm9051 task failed" ascii
    $s3 = "reset dm9051 failed" ascii
    $s4 = "start dm9051 failed" ascii
    $s5 = "write DM9051_BCASTCR failed" ascii
    $s6 = "can't set dm9051 specific config to null" ascii
  condition:
    3 of them
}


rule fb_l213_esp_delta_ota {
  meta:
    name = "esp_delta_ota"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Corrupt patch, CRLE kind." ascii
    $s2 = "Corrupt patch, overflow." ascii
    $s3 = "Not enough patch data." ascii
    $s4 = "Bad patch type." ascii
    $s5 = "Heatshrink sink." ascii
    $s6 = "Heatshrink poll." ascii
    $s7 = "esp_delta_ota" ascii
  condition:
    3 of them
}


rule fb_l213_esp_diag_data_store {
  meta:
    name = "esp_diag_data_store"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "intergrity_check failed, discarding old data" ascii
    $s2 = "meta index out of range [0, %d], index %d" ascii
    $s3 = "(write_at_offset): size %u, available: %u, filled %u" ascii
    $s4 = "%s, curr_free %d, req_free %d" ascii
  condition:
    3 of them
}

rule fb_l213_esp_diagnostics {
  meta:
    name = "esp_diagnostics"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Failed to register metrics, tag, key, label, or path is NULL" ascii
    $s2 = "Minimum ever Wi-Fi RSSI" ascii
    $s3 = "Last Wi-Fi disconnect reason" ascii
    $s4 = "Metrics tag: %s key:%s exists" ascii
    $s5 = "No space left for more metrics" ascii
    $s6 = "Heap metrics not initialized" ascii
    $s7 = "esp_diagnostics" ascii
  condition:
    3 of them
}


rule fb_l213_esp_jpeg {
  meta:
    name = "esp_jpeg"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Working buffer size not defined!" ascii
    $s2 = "Selected output format is not supported!" ascii
    $s3 = "Error in decoding JPEG image! %d" ascii
    $s4 = "Not enough size in output buffer!" ascii
    $s5 = "no mem for JPEG work buffer" ascii
    $s6 = "esp_jpeg" ascii
  condition:
    3 of them
}


rule fb_l213_esp_modem {
  meta:
    name = "esp_modem"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Restarting CMUX state machine (reason: %d)" ascii
    $s2 = "Cannot setup_cmux(), cmux_term already exists" ascii
    $s3 = "esp-modem: debug_data (CMD)" ascii
    $s4 = "esp-modem: guess mode data:" ascii
    $s5 = "Invalid argument: primary terminal cannot be null" ascii
    $s6 = "Failed to defragment longer payload" ascii
    $s7 = "Detected mode on primary term: %d" ascii
  condition:
    3 of them
}


rule fb_l213_iot_eth {
  meta:
    name = "iot_eth"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Ethernet link is down, drop packet" ascii
    $s2 = "Fail to register eth_action_got_ip for ETH_GOT_IP" ascii
    $s3 = "Ethernet is started, can't deinit" ascii
    $s4 = "eth_netif_glue handle can't be null" ascii
    $s5 = "iot_eth.netif_glue" ascii
    $s6 = "ethernet attached to netif(%p)" ascii
  condition:
    3 of them
}


rule fb_l213_iot_usbh_cdc {
  meta:
    name = "iot_usbh_cdc"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Cannot uninstall usbh cdc driver, there are still exist devices" ascii
    $s2 = "Could not open device %d (%s)" ascii
    $s3 = "CDC in ringbuf is full!" ascii
    $s4 = "cdc write ringbuf failed, buf = %p, len = %d" ascii
    $s5 = "Device %d suddenly disconnected" ascii
    $s6 = "All devices marked as free, no need to wait FLAGS_ALL_FREE event" ascii
    $s7 = "Could not parse descriptor on interface %d" ascii
  condition:
    3 of them
}


rule fb_l213_ksz8851snl {
  meta:
    name = "ksz8851snl"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "create ksz8851 task failed" ascii
    $s2 = "ksz8851 start failed" ascii
    $s3 = "ksz8851 stop failed" ascii
    $s4 = "ksz8851snl-mac" ascii
    $s5 = "ksz8851snl-phy" ascii
  condition:
    3 of them
}


rule fb_l213_rmaker_time_sync {
  meta:
    name = "rmaker_time_sync"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Time sync not initialized using 'esp_rmaker_time_sync_init'" ascii
    $s2 = "Invalid Timezone %s specified." ascii
    $s3 = "rmaker_timegm failed" ascii
    $s4 = "Timezone enable skipped for Linux target" ascii
    $s5 = "Waiting for time to be synchronized. This may take time." ascii
    $s6 = "SNTP already initialized." ascii
  condition:
    3 of them
}


rule fb_l213_usb_host_cdc_acm {
  meta:
    name = "usb_host_cdc_acm"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "CDC ACM Descriptor" ascii
    $s2 = "Required interface no %d was not found." ascii
    $s3 = "SERIAL_STATE notification too short" ascii
    $s4 = "Could not open required interface as CDC" ascii
    $s5 = "Remote wakeup already %s on this device" ascii
    $s6 = "RX buffer append is not supported on this target!" ascii
    $s7 = "Out of mem for functional descriptors" ascii
  condition:
    3 of them
}

