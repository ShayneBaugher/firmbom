// firmbom YARA rules, 10x10 lane 0608: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0608_openv2g {
  meta:
    name = "openv2g"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
    supplier = "OpenV2G project"
    category = "automotive"
    id = "yara:fb_l0608_openv2g"
    description = "OpenV2G ISO 15118 / DIN 70121 V2G example client and service binary"
    nameless = "true"
  strings:
    $n1 = "V2G client / service example for charging" ascii
    $m1 = "Start decoding EXI stream to databinding layer" ascii
    $m2 = "Problems while decoding EXI stream, err==%d" ascii
    $m3 = "Problems while encoding databinding layer, err==%d" ascii
    $m4 = "EXI roundtrip done with success" ascii
    $m5 = "EV side: call EVSE chargingStatus" ascii
    $m6 = "EVSE side: meteringReceipt called" ascii
    $m7 = "EV side: call EVSE preCharge" ascii
    $s1 = "urn:iso:15118:2:2010:MsgDef" ascii
  condition:
    5 of them
}

