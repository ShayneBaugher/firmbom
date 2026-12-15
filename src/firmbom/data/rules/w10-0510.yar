// firmbom YARA rules, 10x10 lane 0510: wave 5: MCU/RTOS components D misses and other ESP-IDF, Zephyr, nRF Connect modules
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0510_nimble {
  meta:
    extends = "nimble"
  strings:
    $n  = "nimble_host" ascii
    $e1 = "BLE_HS_EAGAIN (Temporary failure; try again)" ascii
    $e2 = "BLE_HS_EOS (Mynewt OS error)" ascii
    $e3 = "BLE_HS_ESTORE_FAIL (Storage IO error)" ascii
    $e4 = "BLE_HS_ENOTSYNCED (Attempt to use the host before it is synced with controller)" ascii
    $s1 = "ble_store_config_our_secs restored %d bonds" ascii
    $s2 = "nimble_port_init: rc=%d %s" ascii
    $s3 = "ble_hs_conn_pool" ascii
    $s4 = "ble_gattc_proc_pool" ascii
  condition:
    $n and 3 of ($e*, $s*)
}
