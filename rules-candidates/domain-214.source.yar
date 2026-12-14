// firmbom YARA rules, lane 214: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l214_cherryusb_device {
  meta:
    name = "CherryUSB"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "CherryUSB" ascii
    $d1 = "No memory to alloc for g_usbd_core[busid].usbd_ep0_mq" ascii
    $d2 = "No memory to alloc for g_usbd_msc[busid].usbd_msc_thread" ascii
    $d3 = "CONFIG_USBDEV_MSC_MAX_BUFSIZE must be a multiple of block size" ascii
    $d4 = "Unhandled XXX Class bRequest 0x%02x" ascii
  condition:
    $n and 2 of ($d*)
}


rule fb_l214_cherryusb_host {
  meta:
    name = "CherryUSB"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "CherryUSB" ascii
    $s1 = "Register CDC ECM Class:%s" ascii
    $s2 = "Unregister CDC ECM Class:%s" ascii
    $s3 = "Create cdc ecm rx thread" ascii
    $s4 = "Do not find cdc ecm mac string" ascii
    $s5 = "Switch into aoa mode success, wait usb device restart" ascii
    $s6 = "Audio module information" ascii
    $s7 = "Fail to alloc audio_class" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l214_esp_gcov {
  meta:
    name = "esp_gcov"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n = "esp_gcov_rtio" ascii
    $t = "gcov_dump_task" ascii
    $a = "Failed to config apptrace down buf" ascii
    $b = "Failed to send files transfer stop cmd" ascii
    $c = "Could not allocate memory for the buffer" ascii
  condition:
    $n and 2 of ($a,$b,$c,$t)
}


rule fb_l214_iot_usbh_rndis {
  meta:
    name = "iot_usbh_rndis"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $t  = "usbh_rndis" ascii
    $a1 = "RNDIS media connect indication" ascii
    $a2 = "RNDIS media disconnect indication" ascii
    $a3 = "RNDIS device found: VID: %04X, PID: %04X, IFNUM: %d" ascii
    $a4 = "RNDIS control buffer is not allocated" ascii
    $a5 = "Failed to allocate RNDIS OID list buffer" ascii
    $a6 = "No RNDIS interface found for device VID" ascii
    $a7 = "RNDIS response timeout, expected type" ascii
  condition:
    $t and 3 of ($a*)
}


rule fb_l214_usb_host_hid {
  meta:
    name = "usb_host_hid"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n = "hid-host" ascii
    $a = "Found HID, bInterfaceNumber=%d" ascii
    $b = "Unable to add HID Interface to the RAM list" ascii
    $c = "No HID device at USB port %d" ascii
    $d = "HID device EP IN %#X configuration error" ascii
    $e = "HID interface handle not found" ascii
  condition:
    $n and 2 of ($a,$b,$c,$d,$e)
}