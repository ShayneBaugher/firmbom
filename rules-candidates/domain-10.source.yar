// firmbom YARA rules, lane 10: EVSE: charging protocol stacks (OCPP / ISO 15118)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l10_everest_core {
  meta:
    name = "everest-core"
    license = "Apache-2.0"
    origin = "open-source"
    notes = "EVerest core modules: EvseManager (EVSE session/state machine), nodered MQTT bridge, session log. Source tier, checked in 2026.02.2 and 2026.10.0 tags. Apache-2.0 from the fetched LICENSE"
  strings:
    $s1 = "everest_external/nodered/" ascii
    $s2 = "EVerest log session" ascii
    $s3 = "EvseManager received Authorization other than PnC while waiting for PnC" ascii
    $s4 = "Received request error routine from SLAC in evsemanager" ascii
    $s5 = "EvseManager.cpp: subscribe_evcc_id" ascii
  condition:
    3 of ($s*)
}


rule fb_l10_everest_framework {
  meta:
    name = "everest-framework"
    license = "Apache-2.0"
    origin = "open-source"
    notes = "EVerest module framework and manager binary; source tier, literals checked in v0.24.0 and v0.25.0"
  strings:
    $s1 = "EVerest up and running" ascii
    $s2 = "EVerest will run as system user: " ascii
    $s3 = "EVerest prefix was set to {}" ascii
    $s4 = "everest controller process started ..." ascii
    $s5 = "Prefix path of everest installation" ascii
  condition:
    3 of ($s*)
}


rule fb_l10_libevse_security {
  meta:
    name = "libevse-security"
    nameless = "true"
    license = "Apache-2.0"
    origin = "open-source"
    notes = "EVerest PKI/security library; logs do not name the library, so nameless. Source tier, literals checked in v0.9.9 and v0.10.1"
  strings:
    $s1 = "Attempt to update leaf certificate for non CSMS/V2G certificate!" ascii
    $s2 = "Could not find certificate for given private key: " ascii
    $s3 = "Could not find leaf certificate key/cert directory!" ascii
    $s4 = "Root ChargingStationCertificate was deleted, however the leaf will be kept" ascii
    $s5 = "Could not load update leaf certificate because of invalid format" ascii
    $s6 = "OCSP certificate hash found at path:" ascii
    $s7 = "Building new certificate hierarchy!" ascii
    $s8 = "Newly added certificate can't be parent of a self-signed certificate" ascii
  condition:
    5 of ($s*)
}


rule fb_l10_libiso15118 {
  meta:
    name = "libiso15118"
    license = "Apache-2.0"
    origin = "open-source"
    notes = "EVerest ISO 15118-2/-20 stack (C++); source tier, literals checked in v0.8.0 and v0.9.1"
  strings:
    $s1 = "ISO15118-20:DC" ascii
    $s2 = "ISO15118-20:AC" ascii
    $s3 = "Verify V2G root not found!" ascii
    $s4 = "Tried to access V2G message, but there is none" ascii
    $s5 = "Previous V2G message has not been handled yet" ascii
  condition:
    3 of ($s*)
}


rule fb_l10_libmodbus_everest {
  meta:
    name = "libmodbus-everest"
    license = "Apache-2.0"
    origin = "open-source"
    notes = "EVerest C++ Modbus client (not upstream libmodbus); source tier, literals checked in v0.3.0 and v0.3.1"
  strings:
    $s1 = "MODBUS TCP - Sent and received transaction ID's do not match." ascii
    $s2 = "MODBUS TCP - No connection established with " ascii
    $s3 = "MODBUS UDP - No connection established with " ascii
    $s4 = "MODBUS UDP - Error while sending message: " ascii
    $s5 = "Initialized ModbusClient" ascii
  condition:
    3 of ($s*)
}


rule fb_l10_libocpp {
  meta:
    name = "libocpp"
    license = "Apache-2.0"
    origin = "open-source"
    notes = "EVerest OCPP 1.6/2.0.1 library (C++); source tier, literals checked in v0.30.3 and v0.31.1"
  strings:
    $s1 = "EVerest OCPP log session" ascii
    $s2 = "libocpp: OCSP status update failed: " ascii
    $s3 = "Restarting OCPP Chargepoint" ascii
    $s4 = "OCPP client successfully connected to server with version: " ascii
    $s5 = "Could not find supported OCPP versions in the InternalCtrlr." ascii
  condition:
    3 of ($s*)
}


rule fb_l10_open_ocpp {
  meta:
    name = "open-ocpp"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    notes = "Open OCPP 1.6 C++ stack (c-jimenez/open-ocpp). Version is not literal next to the banner text, so no version regex. Source tier, checked in v1.5.8 and v1.6.0"
  strings:
    $s1 = "Starting OCPP stack v" ascii
    $s2 = "Stopping OCPP stack" ascii
    $s3 = "Charge Point has not been accepted by Central System" ascii
    $s4 = " - Charge Point identifier : " ascii
    $s5 = "Basic realm=\"Open OCPP\"" ascii
  condition:
    3 of ($s*)
}

rule fb_l10_risev2g {
  meta:
    name = "RISE-V2G"
    license = "MIT"
    origin = "open-source"
    notes = "RISE-V2G ISO 15118 EVCC/SECC reference stack (Java); source tier, literals checked in 1.2.5 and 1.2.6. Package path is com/v2gclarity/risev2g"
  strings:
    $s1 = "v2gclarity/risev2g" ascii
    $s2 = "Maximum number of SECCDiscoveryReq messages reached" ascii
    $s3 = "Domain component of SECC certificate not valid, expected 'DC=CPO'" ascii
    $s4 = "New V2G communication session initialized" ascii
    $s5 = "UDP client cannot be initialized, ISO 15118 communication cannot continue" ascii
  condition:
    3 of ($s*)
}


rule fb_l10_steve {
  meta:
    name = "steve"
    license = "GPL-3.0"
    origin = "open-source"
    notes = "SteVe OCPP central system (Java/Spring); source tier, literals checked in steve-3.14.1 and steve-3.15.0"
  strings:
    $s1 = "SteVe REST API Documentation" ascii
    $s2 = "SteVe (github)" ascii
    $s3 = "steve.ocpp.enabled-protocols.v16.json" ascii
    $s4 = "steve.ocpp.security.csr-signing.provider" ascii
  condition:
    3 of ($s*)
}

