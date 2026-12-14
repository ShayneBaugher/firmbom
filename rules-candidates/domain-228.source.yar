// firmbom YARA rules, lane 228: Wave 2 round-1 retries: retry:Automotive: SOME/IP and Adaptive middlew, retry:EVSE and energy: metering and industrial, retry:EVSE: charging protocol stacks (OCPP / I, retry:IoT: messaging protocols and device clou
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l228_aws_iot_device_sdk_cpp {
  meta:
    name = "aws-iot-device-sdk-cpp"
    license = "Apache-2.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Successfully connected to MQTT server" ascii
    $s2 = "Physical network layer connected" ascii
    $s3 = "Network manually disconnected" ascii
    $s4 = "Attempting to reconnect to the network" ascii
    $s5 = "Received the shadow delta" ascii
    $s6 = "Shadow request accepted" ascii
    $s7 = "Discover action successful" ascii
    $s8 = "No information found for device" ascii
    $s9 = "File name provided is invalid or of zero length" ascii
    $s10 = "Error occurred while parsing the device CRT" ascii
    $s11 = "Unable to find host specified" ascii
    $s12 = "No MQTT packets received" ascii
  condition:
    6 of them
}


rule fb_l228_commonapi_someip_runtime {
  meta:
    name = "commonapi-someip-runtime"
    license = "MPL-2.0"
    origin = "open-source"
  strings:
    $s1 = "CommonAPI::SomeIP::Event: deserialization failed!" ascii
    $s2 = "SomeIP::OutputStream::_writeValueAt payload too small " ascii
    $s3 = "commonapi-someip.ini" ascii
    $s4 = "COMMONAPI_SOMEIP_CONFIG" ascii
    $s5 = "Wrong deployment configuration: SomeIpGetterID is set to zero" ascii
    $s6 = "Proxy callback available but callback taken" ascii
  condition:
    3 of them
}


rule fb_l228_dbus_cxx {
  meta:
    name = "dbus-cxx"
    license = "LGPL-3.0-or-later OR BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "dbus-cxx: could not find path " ascii
    $s2 = "dbus-cxx: unable to find method named " ascii
    $s3 = "Locking a mutex a dbus-cxx thread already owns" ascii
    $s4 = "Unlocking a mutex a dbus-cxx thread doesn't own" ascii
    $s5 = "dbuscxx.Error.UnexpectedResponse" ascii
    $s6 = "dbuscxx.Error.InvalidReturnValue" ascii
  condition:
    3 of them
}

