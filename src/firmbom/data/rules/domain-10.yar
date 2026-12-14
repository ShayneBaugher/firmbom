// firmbom YARA rules, lane 10: EVSE: charging protocol stacks (OCPP / ISO 15118)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l10_microocpp {
  meta:
    name = "MicroOcpp"
    license = "MIT"
    origin = "open-source"
    version = "initialized MicroOcpp v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    notes = "MicroOcpp OCPP 1.6J client for ESP32/Arduino (C++). Version from the boot log line 'initialized MicroOcpp v<MO_VERSION>' (src/MicroOcpp/Version.h)."
  strings:
    $v = /initialized MicroOcpp v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "[MO] Send: " ascii
    $s2 = "[MO] Recv: " ascii
    $s3 = "MicroOcppVersion" ascii
  condition:
    $v and 2 of ($s*)
}

