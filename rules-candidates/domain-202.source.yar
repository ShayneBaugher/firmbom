// firmbom YARA rules, lane 202: Wave 2 MCU/RTOS libraries: platformio
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l202_esp8266audio {
  meta:
    name = "ESP8266Audio"
    license = "GPL-3.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "AudioGeneratorWAV::ReadWAVInfo: cannot read WAV, only mono and stereo are supported" ascii
    $s2 = "AudioGeneratorWAV::begin: failed to SetRate in output" ascii
    $s3 = "ERROR! AudioFileSourceHTTPStream::seek not implemented!" ascii
    $s4 = "AudioOutputInternalDAC: Unsupported Target" ascii
    $s5 = "Unable to allocate AudioFileSourceBuffer::buffer[]" ascii
    $s6 = "AudioGeneratorMOD::LoadHeader abort - too many channels" ascii
    $s7 = "ERROR! AudioFileSourceHTTPStream::read passed NULL data" ascii
    $s8 = "AudioGeneratorWAV::ReadWAVInfo: cannot read WAV, invalid RIFF header" ascii
    $s9 = "ERROR: Unable to start I2S driver" ascii
    $s10 = "Use AudioOutputInternalDAC() for DAC output" ascii
  condition:
    6 of ($s*)
}


rule fb_l202_rf24 {
  meta:
    name = "RF24"
    license = "GPL-2.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "================ SPI Configuration ================" ascii
    $s2 = "================ NRF Configuration ================" ascii
    $s3 = "RF Low Noise Amplifier" ascii
    $s4 = "RF Power Amplifier" ascii
    $s5 = "Static Payload Length" ascii
    $s6 = "Auto Retry Delay" ascii
    $s7 = "Address Length" ascii
    $s8 = "Custom GPIO" ascii
    $s9 = "/dev/spidev" ascii
    $s10 = "DYNPD/FEATURE" ascii
    $s11 = "RX_ADDR_P2-5" ascii
  condition:
    6 of ($s*)
}