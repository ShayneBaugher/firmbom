// firmbom YARA rules, lane 102: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l102_aubio {
  meta:
    id = "yara:fb_l102_aubio"
    name = "aubio"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $n1 = "aubio_sink_wavwrite_open" ascii
    $s1 = "AUBIO ERROR: sink_wavwrite: could not open %s (%s)" ascii
    $s2 = "AUBIO WARNING: source_avcodec: did not get a frame when reading %s" ascii
    $s3 = "AUBIO ERROR: source_sndfile: Error closing file %s: %s" ascii
    $s4 = "AUBIO ERROR: sink_sndfile: Aborted opening null path" ascii
    $s5 = "AUBIO ERROR: source_avcodec: No audio stream in %s" ascii
  condition:
    $n1 and 2 of ($s*)
}

rule fb_l102_aumix {
  meta:
    id = "yara:fb_l102_aumix"
    name = "aumix"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "aumix %s usage: aumix [-<channel option>" ascii
    $s2 = "aumix:  unknown error %i" ascii
    $s3 = "R[ecord]|P[lay]|q[uery]]" ascii
    $s4 = "%i ms wait" ascii
  condition:
    2 of them
}


rule fb_l102_axel {
  meta:
    id = "yara:fb_l102_axel"
    name = "axel"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "Axel/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\(linux-gnu\\)"
  strings:
    $v  = /Axel\/[0-9]+\.[0-9]+\.[0-9]+ \(linux-gnu\)/ ascii
    $s1 = "Usage: axel [options] url1 [url2] [url...]" ascii
    $s2 = "Visit https://github.com/axel-download-accelerator/axel/issues to report bugs" ascii
    $s3 = "mailto:axel@axel.project" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l102_bandwidthd {
  meta:
    id = "yara:fb_l102_bandwidthd"
    name = "bandwidthd"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "bandwidthd has nothing to graph.  This message should be replaced by graphs in a few minutes." ascii
    $s2 = "Bandwidthd broadcast packet failed sanity check, discarding" ascii
    $s3 = "Bandwidthd: pcap_dispatch: %s" ascii
    $s4 = "Bandwidthd: failed to write '%d' to /var/run/bandwidthd.pid" ascii
    $s5 = "<HTML><HEAD><TITLE>Bandwidthd</TITLE>" ascii
  condition:
    2 of them
}


rule fb_l102_bcache_tools {
  meta:
    id = "yara:fb_l102_bcache_tools"
    name = "bcache-tools"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "Already a bcache device on %s, overwrite with --wipe-bcache" ascii
    $s2 = "Device %s already has a non-bcache superblock, remove it using wipefs and wipefs -a" ascii
    $s3 = "Error registering %s with bcache: %m" ascii
    $s4 = "bcache-register takes exactly one argument" ascii
  condition:
    2 of them
}

rule fb_l102_bento4 {
  meta:
    id = "yara:fb_l102_bento4"
    name = "Bento4"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Bento4 Marlin OD Handler" ascii
    $s2 = "Bento4 Sound Handler" ascii
    $s3 = "Bento4 Video Handler" ascii
    $s4 = "Bento4 Hint Handler" ascii
    $s5 = "Bento4 Subtitle Handler" ascii
  condition:
    3 of ($s*)
}

rule fb_l102_tcpflow {
  meta:
    id = "yara:fb_l102_tcpflow"
    name = "tcpflow"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "TCPFLOW-Version: (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /TCPFLOW-Version: [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "*** feature_recorder::open CANNOT OPEN FEATURE FILE FOR WRITING " ascii
    $s2 = "*** carve: Cannot create " ascii
    $s3 = "Cannot open histogram input file: " ascii
    $s4 = "Cannot open histogram output file: " ascii
    $s5 = "# Histogram-File-Version: 1.1" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l102_tcpick {
  meta:
    id = "yara:fb_l102_tcpick"
    name = "tcpick"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "tcpick (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) is a sniffer tool written using libpcap"
  strings:
    $v  = /tcpick [0-9]+\.[0-9]+\.[0-9]+ is a sniffer tool written using libpcap\./ ascii
    $s1 = "tcpick can keep track of tcp connection, sniff all tcp streams" ascii
    $s2 = "thank you for using tcpick!" ascii
    $s3 = "for an updated list of options see tcpick(1) manpage" ascii
    $s4 = "when %i tracked connections will be closed, tcpick exits" ascii
    $s5 = "Sorry, datalink %s type not recognized by %s !" ascii
  condition:
    $v and 2 of ($s*)
}