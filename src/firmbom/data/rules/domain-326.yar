// firmbom YARA rules, lane 326: Wave 3 version depth: release versions for existing signatures (media, multimedia)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l326_gst_libav {
  meta:
    extends = "gst_libav"
    version = "gst-libav[^0-9]{0,24}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /gst-libav\x00{1,12}LGPL\x00{1,12}[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "GStreamer libav Plugins (Debian)" ascii
    $s2 = "Incompatible, non-FFmpeg libavcodec/format found" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_gst_plugins_bad {
  meta:
    extends = "gst_plugins_bad"
    version = "gst-plugins-bad[^0-9]{0,24}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /gst-plugins-bad\x00{1,12}LGPL\x00{1,12}[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "GStreamer Bad Plugins (Debian)" ascii
    $s2 = "gst-plugins-bad" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_gst_plugins_base {
  meta:
    extends = "gst_plugins_base"
    version = "gst-plugins-base[^0-9]{0,24}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /gst-plugins-base\x00{1,12}LGPL\x00{1,12}[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "GStreamer Base Plugins (Debian)" ascii
    $s2 = "http://packages.qa.debian.org/gst-plugins-base1.0" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_gst_plugins_good {
  meta:
    extends = "gst_plugins_good"
    version = "gst-plugins-good[^0-9]{0,24}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /gst-plugins-good\x00{1,12}LGPL\x00{1,12}[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "GStreamer Good Plugins (Debian)" ascii
    $s2 = "http://packages.qa.debian.org/gst-plugins-good1.0" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_gst_plugins_ugly {
  meta:
    extends = "gst_plugins_ugly"
    version = "gst-plugins-ugly[^0-9]{0,24}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /gst-plugins-ugly\x00{1,12}L?GPL\x00{1,12}[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "GStreamer Ugly Plugins (Debian)" ascii
    $s2 = "gst-plugins-ugly" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_libass {
  meta:
    extends = "libass"
    version = "tarball: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /tarball: [0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "libass API version: 0x%X" ascii
    $s2 = "libass source: %s" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_libcamera {
  meta:
    extends = "libcamera"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00v[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "initializing rkisp1 proxy" ascii
    $s2 = "../include/libcamera/internal/" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_libcdio {
  meta:
    extends = "libcdio"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) [a-z0-9_.-]{3,40}"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+ [a-z0-9_.-]{3,40}\x00/
    $s1 = "cdrdao (TOC) disk image driver" ascii
    $s2 = "bin/cuesheet disk image driver" ascii
    $s3 = "Nero NRG disk image driver" ascii
    $s4 = "GNU/Linux ioctl and MMC driver" ascii
    $s5 = "libcdio.so.19" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l326_sdl3 {
  meta:
    extends = "sdl3"
    version = "release-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-"
  strings:
    $v  = /(SDL-)?release-[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-g[0-9a-f]{6,12}\x00/
    $s1 = "SDL EVENT QUEUE: Maximum events in-flight: %d" ascii
    $s2 = "Abort/Break/Retry/Ignore/AlwaysIgnore? [abriA] : " ascii
    $s3 = "Audio stream not bound to an audio device" ascii
    $s4 = "libSDL3.so.0" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l326_svt_av1 {
  meta:
    extends = "svt_av1"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /v[0-9]+\.[0-9]+\.[0-9]+\x00{1,3}/
    $s1 = "SVT-AV1 Encoder Lib %s" ascii
    $s2 = "SVT [config]: preset " ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_vdr {
  meta:
    extends = "vdr"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9]{0,8}%s - VDR"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,4}%s - VDR %s/
    $s1 = "This is VDR version %s" ascii
    $s2 = "VDR version %s started" ascii
    $s3 = "/etc/vdr/conf.d" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l326_wavpack {
  meta:
    extends = "wavpack"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "can't unpack correction files alone!" ascii
    $s2 = "not compatible with this version of WavPack file!" ascii
    $s3 = "not configured to handle DSD WavPack files!" ascii
  condition:
    $v and 2 of ($s*)
}

