// firmbom YARA rules, 10x10 lane 0702: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.


rule fb_l0702_libmpcdec {
  meta:
    name = "libmpcdec"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $m1 = "Buschmann 1.7.0...9, Klemm 0.90." ascii
    $m2 = "--Alpha-- %u.%02u" ascii
    $m3 = "Beta %u.%02u" ascii
    $m4 = "Release %u.%u" ascii
    $n  = "libmpcdec.so.6" ascii
    $f  = "mpc_decoder_decode_frame" ascii
  condition:
    $m1 and $n and ($f or 1 of ($m2, $m3, $m4))
}

rule fb_l0702_libsidplay {
  meta:
    name = "libsidplay"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "libsidplay.so.1" ascii
    $m1 = "SIDPLAY INFOFILE" ascii
    $m2 = "--- SAVED WITH SIDPLAY ---" ascii
    $m3 = "Raw plus SIDPLAY ASCII text file (SID)" ascii
    $m4 = "C64 Sidplayer format (MUS)" ascii
  condition:
    $n and 2 of ($m*)
}

rule fb_l0702_libxmp {
  meta:
    name = "libxmp"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]\.[0-9]+\.[0-9]+\x00/ ascii
    $n  = "libxmp.so.4" ascii
    $f1 = "Farandole Composer %d.%d" ascii
    $f2 = "Digitrakker MDL %d.%d" ascii
    $f3 = "Megatracker MGT v%d.%d" ascii
    $f4 = "Digital Home Studio DTM %d.%d" ascii
  condition:
    $n and $v and 2 of ($f*)
}

rule fb_l0702_pocketsphinx {
  meta:
    name = "pocketsphinx"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $n  = "PyInit__pocketsphinx" ascii
    $m1 = "Failed to process data, utterance is not started. Use start_utt to start it" ascii
    $m2 = "Failed to reach final state in alignment" ascii
    $m3 = "Failed to open senone score file %s" ascii
    $m4 = "Failed to open lattice file '%s' for writing" ascii
    $m5 = "Failed to open DAG file '%s' for reading" ascii
  condition:
    $n and 2 of ($m*)
}

rule fb_l0702_porcupine {
  meta:
    name = "Porcupine"
    license = ""
    origin = "proprietary"
  strings:
    $n  = "libpv_porcupine.so" ascii
    $m1 = "%s %08X: Picovoice Error." ascii
    $m2 = "Loading keyword file at `%s` failed with `%s`." ascii
    $m3 = "AccessKey is invalid." ascii
    $m4 = "Platform is not supported by this AccessKey." ascii
  condition:
    $n and 2 of ($m*)
}
rule fb_l0702_quirc {
  meta:
    name = "quirc"
    license = "ISC"
    origin = "open-source"
    cpe = "dlbeer:quirc"
  strings:
    $s1 = "quirc_version_db" ascii
    $s2 = "quirc_strerror" ascii
    $s3 = "lib/identify.c" ascii
    $s4 = "Invalid grid size" ascii
    $s5 = "Invalid version" ascii
  condition:
    $s1 and 2 of ($s2, $s3, $s4, $s5)
}


rule fb_l0702_sherpa_onnx {
  meta:
    name = "sherpa-onnx"
    license = "Apache-2.0"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $m1 = "Please rebuild sherpa-onnx with -DSHERPA_ONNX_ENABLE_RKNN=ON if you want to use rknn." ascii
    $m2 = "Please rebuild sherpa-onnx with -DSHERPA_ONNX_ENABLE_QNN=ON if you want to use qnn." ascii
    $m3 = "Failed to create OnlineRecognizer: %s" ascii
    $m4 = "Open keywords file failed: '%s'" ascii
  condition:
    $v and 2 of ($m*)
}

rule fb_l0702_silk_sdk {
  meta:
    name = "SILK SDK"
    license = ""
    origin = "proprietary"
  strings:
    $s1 = "SKP_Silk_SDK_Decode returned %d" ascii
    $s2 = "SKP_Silk_Encode returned %d, pcm file error." ascii
    $s3 = "#!SILK_V3" ascii
    $s4 = "SKP_SILK_ENC_FS_NOT_SUPPORTED: pcm_rate must be in" ascii
  condition:
    $s3 and 1 of ($s1, $s2, $s4)
}

rule fb_l0702_whisper_cpp {
  meta:
    name = "whisper.cpp"
    license = "MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $n  = "whisper.cpp/whisper.cpp/src/whisper.cpp" ascii
    $m1 = "%s: failed to compute VAD graph" ascii
    $m2 = "%s: failed to allocate memory for the kv cache" ascii
    $m3 = "%s: ERROR state was not loaded." ascii
    $m4 = "%s: failed to compute mel spectrogram" ascii
  condition:
    $n and $v and 2 of ($m*)
}
