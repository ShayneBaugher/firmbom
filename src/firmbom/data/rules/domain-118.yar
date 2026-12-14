// firmbom YARA rules, lane 118: Wave 1 embedded Linux userspace: utils
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l118_bossa {
  meta:
    name = "BOSSA"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "Open Source SAM-BA Application \\(BOSSA\\) Version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /Open Source SAM-BA Application \(BOSSA\) Version [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Flash programmer for Atmel SAM devices." ascii
    $s2 = "erase and reset via Arduino 1200 baud hack" ascii
    $s3 = "bossac -e -w -v -b image.bin" ascii
    $s4 = "Set boot flash %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l118_cabextract {
  meta:
    name = "cabextract"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "cabextract is compiled for %d-bit file IO." ascii
    $s2 = "FATAL ERROR: encoding '%s' is not recognised" ascii
    $s3 = "%s: no valid cabinets found" ascii
    $s4 = "replace %s? [y]es, [n]o, [A]ll, [N]one: " ascii
    $s5 = "<kyzer@cabextract.org.uk>" ascii
    $s6 = "Viewing cabinet: %s" ascii
  condition:
    3 of them
}


rule fb_l118_cligen {
  meta:
    name = "cligen"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "CLIgen tree '%s' not found" ascii
    $s2 = "No active cligen tree" ascii
    $s3 = "Illegal cligen handle" ascii
    $s4 = "Allocating cligen object" ascii
    $s5 = "Allocating cligen callback" ascii
  condition:
    3 of them
}


rule fb_l118_clixon_backend {
  meta:
    id = "yara:fb_l118_clixon"
    name = "clixon"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Startup mode selected but Netconf :startup feature is not enabled." ascii
    $s2 = "Privileges cannot be dropped without specifying CLICON_BACKEND_USER" ascii
    $s3 = "Define a valid CLICON_SOCK_GROUP in %s or via the -g option" ascii
    $s4 = "Startup mode undefined. Specify option CLICON_STARTUP_MODE or specify -s option to clicon_backend." ascii
    $s5 = "Clixon version: %s" ascii
  condition:
    3 of them
}


rule fb_l118_clixon_lib {
  meta:
    id = "yara:fb_l118_clixon"
    name = "clixon"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Clixon config files should begin with: <clixon-config xmlns=\"%s\">" ascii
    $s2 = "Config file %s: Lacks top-level \"clixon-config\" element" ascii
    $s3 = "yang sanity problem: %s in xml but not present in yang under %s" ascii
    $s4 = "XML node %s/%s has no corresponding yang specification" ascii
    $s5 = "yang->cligen type %s mapping failed" ascii
    $s6 = "Hint: File does not begin with: <clixon-config xmlns=\"%s\"> or clixon-config.yang not found?" ascii
  condition:
    3 of them
}


rule fb_l118_clocate {
  meta:
    name = "clocate"
    license = "GPL-2.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Usage: %s [-h] [-j] [-p provider] [-k apikey] [-i interface]" ascii
    $s2 = "Available providers:" ascii
    $s3 = "https://location.services.mozilla.com/v1/geolocate?key=%s" ascii
    $s4 = "https://www.googleapis.com/geolocation/v1/geolocate?key=%s" ascii
    $s5 = "Scan failed on interface %s" ascii
    $s6 = "wifiAccessPoints" ascii
    $s7 = "signalStrength" ascii
    $s8 = "macAddress" ascii
    $s9 = "get_wireless_interfaces" ascii
  condition:
    5 of them
}


rule fb_l118_cpusage {
  meta:
    name = "cpusage"
    license = "NOASSERTION"
    origin = "open-source"
  strings:
    $s1 = "usage: cpusage [ -hos ] [ -a | -l limit | -o ] [ -c CPU ]" ascii
    $s2 = "date;time;user;nice;system;idle;iowait;irq;softirq" ascii
    $s3 = "-- Selected CPU %d" ascii
    $s4 = "---Summary----" ascii
    $s5 = "%s: wrong /proc/stat format" ascii
    $s6 = "%s: cannot open /proc/stat" ascii
  condition:
    3 of them
}


rule fb_l118_crconf {
  meta:
    name = "crconf"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "crconf update DRIVER TYPE [ PRIORITY ]" ascii
    $s2 = "crconf del DRIVER TYPE" ascii
    $s3 = "'del alg' is not implementd, try 'del driver' instead." ascii
    $s4 = "Algorithm/Driver name '%s' too long, max length %zu!" ascii
    $s5 = "Usage: crconf add { ALG | DRIVER } TYPE [ PRIORITY ]" ascii
  condition:
    3 of them
}


rule fb_l118_crelay {
  meta:
    name = "crelay"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    version = "crelay/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /crelay\/[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Exit crelay daemon" ascii
    $s2 = "Relay Card Control" ascii
    $s3 = "No compatible relay card detected !" ascii
    $s4 = "This utility provides a unified way of controlling different types of relay cards." ascii
    $s5 = "/etc/crelay.conf" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l118_device_observatory {
  meta:
    name = "device-observatory"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "/device-observatory.json" ascii
    $s2 = "Welcome to the Device Observatory!" ascii
    $s3 = "MAC manufacturer database. Default: disabled" ascii
    $s4 = "Port name database. Default: disabled" ascii
    $s5 = "MAC OUI database: %s" ascii
    $s6 = "Do not track localhost. Default: true" ascii
  condition:
    3 of them
}


rule fb_l118_dmraid {
  meta:
    name = "dmraid"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+\\.rc[0-9]+) \\("
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+\.rc[0-9]+ \([0-9]{4}\.[0-9]{2}\.[0-9]{2}\) shared/ ascii
    $s1 = "%s: Device-Mapper Software RAID tool" ascii
    $s2 = "{-R|--rebuild} RAID-set [drive_name]" ascii
    $s3 = "{-x|--remove RAID-set}" ascii
    $s4 = "{-s|--sets}...[a|i|active|inactive] *" ascii
    $s5 = "invalid separator \"%s\"" ascii
    $s6 = "libdmraid_init" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l118_duperemove {
  meta:
    name = "duperemove"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\x00v[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $s1 = "Warning: The hash file format in Duperemove master branch is under development and may change." ascii
    $s2 = "Error: Hashfile %s uses %.*s. for checksums but we are using %.*s." ascii
    $s3 = "Found %llu identical extents." ascii
    $s4 = "Hash db version mismatch (mine: %d.%d, file: %d.%d)" ascii
    $s5 = "has unknown version, %d.%d (I understand %d.%d)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l118_dvtm {
  meta:
    name = "dvtm"
    license = "MIT"
    origin = "open-source"
    version = "dvtm-(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /dvtm-[0-9]+\.[0-9]+ / ascii
    $s1 = "usage: dvtm [-v] [-M] [-m mod] [-d delay] [-h lines] [-t title] [-s status-fifo] [-c cmd-fifo] [cmd...]" ascii
    $s2 = "DVTM_CMD_FIFO" ascii
    $s3 = "%s is not a named pipe" ascii
    $s4 = "DVTM_WINDOW_ID" ascii
    $s5 = "dvtm help" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l118_gl_puli_mcu {
  meta:
    name = "gl-puli-mcu"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Failed to add object: %s" ascii
    $s2 = "failed to parse message from serial: %s" ascii
    $s3 = "{ \"mcu_status\": \"1\" }" ascii
    $s4 = "tty error, shutting down" ascii
    $s5 = "%s: device open failed: %s" ascii
    $s6 = "/dev/ttyUSB0" ascii
    $s7 = "charging" ascii
    $s8 = "temperature" ascii
    $s9 = "cycles" ascii
    $s10 = "battery" ascii
  condition:
    6 of them
}


rule fb_l118_gpsbabel {
  meta:
    name = "gpsbabel"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Unsupported protocol version %d.%d" ascii
    $s2 = "Reading Garmin GPS Database version %d.0" ascii
    $s3 = "Garmin unit %d does not support waypoint xfer." ascii
    $s4 = ": Dropping track with no waypoints" ascii
    $s5 = "Split track at segment boundaries into multiple tracks" ascii
    $s6 = "GPSBabel - https://www.gpsbabel.org" ascii
    $s7 = "file:///usr/share/doc/gpsbabel/html/filter_%s.html" ascii
  condition:
    3 of them
}

rule fb_l118_hashdeep {
  meta:
    name = "hashdeep"
    license = "NLPL"
    origin = "open-source"
  strings:
    $s1 = "Jesse Kornblum and Simson Garfinkel" ascii
    $s2 = "Piecewise mode and file size display is just plain silly." ascii
    $s3 = "Improper piecewise multiplier ignored." ascii
    $s4 = "Piecewise blocks of zero bytes are impossible" ascii
    $s5 = "%s: Match file loaded %d known hash values." ascii
    $s6 = "HASHDEEP-1.0" ascii
    $s7 = "xmlns:deep='http://md5deep.sourceforge.net/md5deep/'" ascii
  condition:
    3 of them
}


rule fb_l118_ioping {
  meta:
    name = "ioping"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "division by zero in parsing argument: %s" ascii
    $s2 = "integer overflow at parsing argument: %s" ascii
    $s3 = "this platform supports requests %u bytes at most" ascii
    $s4 = "unsupported destination: \"%s\"" ascii
    $s5 = ") ioping statistics ---" ascii
    $s6 = "ioping -h | -v" ascii
  condition:
    3 of them
}


rule fb_l118_tracepath {
  meta:
    name = "tracepath"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "tracepath [options] <destination>" ascii
    $s2 = "For more details see tracepath(8)." ascii
    $s3 = "     Too many hops: pmtu %d" ascii
    $s4 = "     Resume: pmtu %d " ascii
    $s5 = "pktlen must be within: %d < value <= %d" ascii
  condition:
    3 of them
}
rule fb_l118_unshield {
  meta:
    name = "unshield"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Run unshield again with -D 3 for more information." ascii
    $s2 = "Failed to extract file '%s'.%s" ascii
    $s3 = "Could not encode text to '%s' error %s" ascii
    $s4 = "-i VERSION    Force InstallShield version number (don't autodetect)" ascii
    $s5 = "-e ENCODING   Convert filename character encoding to local codepage" ascii
  condition:
    3 of them
}

rule fb_l118_zsync {
  meta:
    id = "yara:fb_l118_zsync"
    name = "zsync"
    license = "NOASSERTION"
    origin = "open-source"
    version = "zsync v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\(compiled"
  strings:
    $v = /zsync v[0-9]+\.[0-9]+\.[0-9]+ \(compiled/ ascii
    $s1 = "No .zsync file specified." ascii
    $s2 = "No relevent local data found - I will be downloading the whole file." ascii
    $s3 = "Rejected filename specified in %s, contained path component." ascii
    $s4 = "Read %s. Target %02.1f%% complete." ascii
    $s5 = "Usage: zsync http://example.com/some/filename.zsync" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l118_zsyncmake {
  meta:
    id = "yara:fb_l118_zsync"
    name = "zsync"
    license = "NOASSERTION"
    origin = "open-source"
    version = "zsync v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\(zsyncmake compiled"
  strings:
    $v = /zsync v[0-9]+\.[0-9]+\.[0-9]+ \(zsyncmake compiled/ ascii
    $s1 = "No URL given, so I am including a relative URL in the .zsync file" ascii
    $s2 = "recompression required, but %s" ascii
    $s3 = "running %s to determine gzip options" ascii
    $s4 = "zcat %s | gzip -n %s 2> /dev/null" ascii
    $s5 = "Recompress: %s %s" ascii
  condition:
    $v and 2 of ($s*)
}

