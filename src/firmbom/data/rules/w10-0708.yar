// firmbom YARA rules, 10x10 lane 0708: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0708_bctoolbox {
  meta:
    name = "bctoolbox"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    cpe = "belledonne-communications:bctoolbox"
  strings:
    $n  = "libbctoolbox.so.2" ascii
    $s1 = "Encrypted VFS: cannot write file Header when no encryption module is selected" ascii
    $s2 = "The AES256GCM128-SHA256 encryption module cannot generate its file header without master key" ascii
    $s3 = "No encryption Master key set, cannot decrypt" ascii
    $s4 = "Encrypted FS: unable to read encryption scheme data in file header" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l0708_libbcm_host {
  meta:
    name = "libbcm_host"
    license = "BSD-3-Clause"
    origin = "open-source"
    cpe = "raspberrypi:userland"
  strings:
    $n  = "libbcm_host.so.0" ascii
    $s1 = "TV service failed to send command %s param length %d, error code %d" ascii
    $s2 = "Failed to query supported modes for group %s in [%s]" ascii
    $s3 = "CEC service callback [%s]: 0x%x, 0x%x, 0x%x, 0x%x" ascii
    $s4 = "%s: failed to connect to vchiq: %d" ascii
    $s5 = "TV service async thread started" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l0708_libcamera_app {
  meta:
    name = "libcamera-apps"
    license = "BSD-2-Clause"
    origin = "open-source"
    cpe = "raspberrypi:libcamera-apps"
    version = "libcamera_app\\.so\\.(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /libcamera_app\.so\.[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "failed to unlock-sync-write dma buf" ascii
    $s2 = "dmaHeap allocation failure for " ascii
    $s3 = "failed to sync dma buf on queue request" ascii
    $s4 = "previewDoneCallback: missing fd " ascii
    $s5 = "concurrent streams need matching numbers of buffers" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l0708_libdc1394 {
  meta:
    name = "libdc1394"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "libdc1394:libdc1394"
  strings:
    $n  = "libdc1394 error: %s" ascii
    $s1 = "smart features which have image chunks cannot be used with cameras with a iidc_version lower than 1.30" ascii
    $s2 = "dc1394_basler_sff_chunk_find(): dc1394_basler_sff_chunk_iterate_init() failed" ascii
    $s3 = "Could not get AVT version info 3" ascii
    $s4 = "IIDC version code                 :     %d" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l0708_libedgetpu {
  meta:
    name = "libedgetpu"
    license = "Apache-2.0"
    origin = "proprietary"
    license_note = "Google Coral Edge TPU runtime, binary release"
  strings:
    $n  = "libedgetpu.so.1" ascii
    $s1 = "Package requires runtime version (%d), which is newer than this runtime version (%d)." ascii
    $s2 = "Minimum runtime version required by package (%d) is lower than expected (%d)." ascii
    $s3 = "BuildLabel(%s), RuntimeVersion(%d)" ascii
    $s4 = "Invalid Driver::Options version." ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l0708_libfreenect {
  meta:
    name = "libfreenect"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "openkinect:libfreenect"
  strings:
    $n  = "libfreenect.so.0.5" ascii
    $s1 = "freenect_open_device_by_camera_serial: Couldn't find a device with serial %s" ascii
    $s2 = "fnusb_close_subdevices failed: %d" ascii
    $s3 = "Motor control failed: audio device missing" ascii
    $s4 = "set_tilt(): degrees %d out of safe range [-31, 31]" ascii
    $s5 = "depth_process() was called, but an invalid depth_format is set" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l0708_librespot {
  meta:
    name = "librespot"
    license = "MIT"
    origin = "open-source"
    cpe = "librespot-org:librespot"
    version = "PULSE_PROP_application\\.version(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /PULSE_PROP_application\.version[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "librespot built without" ascii
    $s2 = "Logging can not be both verbose and quiet" ascii
    $s3 = "Failed building the Runtime" ascii
    $n  = "https://github.com/librespot-" ascii
  condition:
    $v and 2 of ($s*) and $n
}


rule fb_l0708_librkllmrt {
  meta:
    name = "rkllm-runtime"
    license = ""
    origin = "proprietary"
    version = "RKLLM SDK \\(version: (?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /RKLLM SDK \(version: [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "E rkllm: RKLLMExtendParam pointer is NULL" ascii
    $s2 = "E rkllm: RKLLMParam pointer is NULL" ascii
    $s3 = "I rkllm: Max Context Length: %d" ascii
    $s4 = "rkllm_accuracy_dump/rkllm_dump_golden" ascii
    $s5 = "I rkllm: create dir %s fail" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l0708_mediastreamer2 {
  meta:
    name = "mediastreamer2"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "belledonne-communications:mediastreamer2"
    version = "Mediastreamer2 factory (?P<version>\\d+\\.\\d+\\.\\d+) \\(git:"
  strings:
    $v  = /Mediastreamer2 factory [0-9]+\.[0-9]+\.[0-9]+ \(git: / ascii
    $s1 = "Could not find encoder for %s" ascii
    $s2 = "Could not locate init routine %s of plugin %s" ascii
    $s3 = "Filter %s is not scheduled; nothing to do." ascii
    $s4 = "Wrong wav header: cannot read the RIFF header" ascii
    $s5 = "DTLS RTCP Handshake : Unable to retrieve DTLS SRTP key material" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l0708_omxplayer {
  meta:
    name = "omxplayer"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "raspberrypi:omxplayer"
  strings:
    $n  = "%s/omxplayer.log" ascii
    $s1 = "COMXPlayer::interrupt_cb - Told to abort" ascii
    $s2 = "COMXPlayer::OpenFile - invalid lavfdopts %s" ascii
    $s3 = "COMXPlayer::OpenFile - set cache throttle rate to %u bytes per second" ascii
    $s4 = "COMXPlayer::OpenFile - av_probe_input_buffer %s" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l0708_openni2 {
  meta:
    name = "openni2"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "openni:openni2"
    version = "(?P<version>\\d+\\.\\d+\\.\\d+) \\(Build \\d+\\)-Linux"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+ \(Build [0-9]+\)-Linux/ ascii
    $s1 = "Looking for drivers in drivers repository '%s'" ascii
    $s2 = "Found no valid drivers in '%s'" ascii
    $s3 = "Couldn't initialize device driver from file '%s'" ascii
    $s4 = "Trying to open device by URI '%s'" ascii
    $s5 = "EnableFrameSync: can't sync streams from different drivers" ascii
    $n  = "/etc/openni2/OpenNI.ini" ascii
  condition:
    $v and 2 of ($s*) and $n
}