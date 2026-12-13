// firmbom YARA rules, lane 15: IoT: wireless stacks (Thread, Matter, BLE, LoRa, Zigbee)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l15_chirpstack_gateway_mesh {
  meta:
    id = "yara:fb_l15_chirpstack_gateway_mesh"
    name = "chirpstack-gateway-mesh"
    license = "MIT"
    origin = "open-source"
    version = "version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+), docs"
  strings:
    $v   = /Starting ChirpStack Gateway Mesh \(border_gateway: ,version: [0-9]+\.[0-9]+\.[0-9]+, docs/ ascii
    $s1  = "ChirpStack Gateway Mesh" ascii
    $s2  = "Setting up Mesh Concentratord backend, event_url: " ascii
    $s3  = "# This key is used to sign and validate each mesh packet. This key must be" ascii
    $s4  = "relay_id must be exactly 4 bytes!" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l15_chirpstack_mqtt_forwarder {
  meta:
    id = "yara:fb_l15_chirpstack_mqtt_forwarder"
    name = "chirpstack-mqtt-forwarder"
    license = "MIT"
    origin = "open-source"
    version = "\\(version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+), docs"
  strings:
    $v   = /Starting ChirpStack MQTT Forwarder \(version: [0-9]+\.[0-9]+\.[0-9]+, docs/ ascii
    $s1  = "ChirpStack MQTT Forwarder publishes to the following topics:" ascii
    $s2  = "# ChirpStack MQTT Forwarder will parse the return value as key / value" ascii
    $s3  = "ChirpStack Concentratord backend configuration." ascii
    $s4  = "Setting up ChirpStack Concentratord backend" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l15_chirpstack_network_server {
  meta:
    id = "yara:fb_l15_chirpstack_network_server"
    name = "chirpstack"
    license = "MIT"
    origin = "open-source"
    version = "Server(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)https"
  strings:
    $v   = /Starting ChirpStack LoRaWAN Network Server[0-9]+\.[0-9]+\.[0-9]+https:\/\/www\.chirpstack\.io/ ascii
    $s1  = "Migrating device-sessions from Redis to PostgreSQL" ascii
    $s2  = "Getting DevEUIs from PostgreSQL without device-session" ascii
    $s3  = "Import LoRaWAN device profiles" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l15_chirpstack_packet_multiplexer {
  meta:
    id = "yara:fb_l15_chirpstack_packet_multiplexer"
    name = "chirpstack-packet-multiplexer"
    license = "MIT"
    origin = "open-source"
    version = "\\(version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+), docs"
  strings:
    $v   = /Starting ChirpStack Packet Multiplexer \(version: [0-9]+\.[0-9]+\.[0-9]+, docs/ ascii
    $s1  = "Setting up monitoring endpoint/metrics" ascii
    $s2  = "Monitoring endpoint is not configured" ascii
    $s3  = "Downlink loop has ended" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l15_direwolf {
  meta:
    id = "yara:fb_l15_direwolf"
    name = "direwolf"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Usage: direwolf [options] [ - | stdin | UDP:nnnn ]" ascii
    $s2 = "Dire Wolf requires only privileges available to ordinary users." ascii
    $s3 = "additional topics: https://github.com/wb2osz/direwolf-doc" ascii
    $s4 = "Convert AIS positions to APRS Object Reports." ascii
  condition:
    2 of them
}
rule fb_l15_gnome_bluetooth {
  meta:
    id = "yara:fb_l15_gnome_bluetooth"
    name = "gnome-bluetooth"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $s1 = "Ran StopDiscovery() successfully on %s org.bluez.Adapter1" ascii
    $s2 = "Error calling StartDiscovery() on %s org.bluez.Adapter1: %s (%s, %d)" ascii
    $s3 = "Error setting property 'Powered' on %s: %s (%s, %d)" ascii
    $s4 = "Could not create UpClient: %s" ascii
    $s5 = "bluetooth_agent_set_pincode_func" ascii
  condition:
    3 of them
}

rule fb_l15_hackrf {
  meta:
    id = "yara:fb_l15_hackrf"
    name = "hackrf"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "hackrf_info version: %s" ascii
    $s2 = "Board ID Number: %d (%s)" ascii
    $s3 = "Firmware Version: %s (API:%x.%02x)" ascii
    $s4 = "Part ID Number: 0x%08x 0x%08x" ascii
  condition:
    3 of them
}

rule fb_l15_meshtastic {
  meta:
    id = "yara:fb_l15_meshtastic"
    name = "meshtastic"
    license = "GPL-3.0-only"
    origin = "open-source"
    version = "(?P<version>2\\.[0-9]{1,2}\\.[0-9]{1,3})\\.[0-9a-f]{7}"
  strings:
    $v   = /2\.[0-9]{1,2}\.[0-9]{1,3}\.[0-9a-f]{7}/ ascii
    $s1  = "mqtt.meshtastic.org" ascii
    $s2  = "https://meshtastic.org/e/#" ascii
    $s3  = "[DeviceUI] Error decoding protobuf meshtastic_Position!" ascii
    $s4  = "MeshtasticOTA firmware not available" ascii
    $s5  = "meshtastic_NodeInfoLite* MeshService::refreshLocalMeshNode()" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l15_multimon_ng {
  meta:
    id = "yara:fb_l15_multimon_ng"
    name = "multimon-ng"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v   = /multimon-ng [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1  = "FLEX: Nothing to see here, please move along" ascii
    $s2  = "FLEX: Garbled message at block %i" ascii
    $s3  = "FLEX: Idle codewords, invalid address" ascii
    $s4  = "a POCSAG mode has already been selected!" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l15_rtl_433 {
  meta:
    id = "yara:fb_l15_rtl_433"
    name = "rtl_433"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "rtl_433 version (?P<version>[0-9]+\\.[0-9]+) \\([0-9-]+\\) inputs file"
  strings:
    $v   = /rtl_433 version [0-9]+\.[0-9]+ \([0-9-]+\) inputs file/ ascii
    $s1  = "Sample written by rtl_433" ascii
    $s2  = "rtl_433: failed to open output file" ascii
    $s3  = "With MQTT each rtl_433 instance needs a distinct driver selection." ascii
    $s4  = "A base topic can be set with base=<topic>, default is" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l15_rtl_sdr {
  meta:
    id = "yara:fb_l15_rtl_sdr"
    name = "rtl-sdr"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "rtl_fm, a simple narrow band FM demodulator for RTL2832 based DVB-T receivers" ascii
    $s2 = "rtl_fm ... | play -t raw -r 24k -es -b 16 -c 1 -V1 -" ascii
    $s3 = "Offset tuning mode enabled." ascii
    $s4 = "Use:\trtl_fm -f freq [-options] [filename]" ascii
    $s5 = "rtlsdr_set_offset_tuning" ascii
  condition:
    2 of them
}


rule fb_l15_ubertooth {
  meta:
    id = "yara:fb_l15_ubertooth"
    name = "ubertooth"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "ubertooth-btle - passive Bluetooth Low Energy monitoring" ascii
    $s2 = "If an input file is not specified, an Ubertooth device is used for live capture." ascii
    $s3 = "libubertooth.so.1" ascii
    $s4 = "ubertooth_check_api" ascii
  condition:
    $s1 or ($s2 and 2 of ($s3, $s4))
}


rule fb_l15_urfkill {
  meta:
    id = "yara:fb_l15_urfkill"
    name = "urfkill"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "org.freedesktop.URfkill.Device" ascii
    $s2 = "/org/freedesktop/URfkill/devices/%u" ascii
    $s3 = "/var/lib/urfkill/saved-states" ascii
    $s4 = "Could not open RFKILL control device, please verify your installation" ascii
    $s5 = "RFKILL event: idx %u type %u (%s) op %u (%s) soft %u hard %u" ascii
  condition:
    3 of them
}
