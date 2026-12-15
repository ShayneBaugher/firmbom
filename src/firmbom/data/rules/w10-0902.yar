// firmbom YARA rules, 10x10 lane 0902: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0902_cyclonedds {
  meta:
    extends = "cyclonedds"
    upstream = "https://github.com/eclipse-cyclonedds/cyclonedds"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+%s/%s/%s/%s"
    version_strings = "$ver"
    id = "yara:fb_l0902_cyclonedds"
  strings:
    $ver = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00+%s\/%s\/%s\/%s/ ascii
    $s1 = "ddsi_udp_create_conn: failed to create socket: %s" ascii
    $s2 = "ddsi_tcp_sock_new: failed to create socket: %s" ascii
    $s3 = "spdp_write(%x:%x:%x:%x) - internals:" ascii
    $s4 = "CycloneDDS/Domain/Tracing/Verbosity" ascii
  condition:
    $ver and 2 of ($s*)
}

rule fb_l0902_luanti {
  meta:
    extends = "luanti"
    upstream = "https://github.com/luanti-org/luanti"
    version = "Luanti (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
    id = "yara:fb_l0902_luanti"
  strings:
    $ver = /Luanti [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "To run a Luanti server, you need to select a game using the '--gameid' argument." ascii
    $s2 = "Minetest cannot continue without a valid font. Please correct the 'font_path' setting or install the font file in the proper location." ascii
    $s3 = "World probably saved by a newer version of Luanti." ascii
  condition:
    $ver and 2 of ($s*)
}


rule fb_l0902_roc_toolkit {
  meta:
    extends = "roc_toolkit"
    upstream = "https://github.com/roc-streaming/roc-toolkit"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+roc-(?:send|recv|copy)"
    version_strings = "$ver"
    id = "yara:fb_l0902_roc_toolkit"
  strings:
    $ver = /[0-9]\.[0-9]\.[0-9]\x00+roc-(send|recv|copy)/ ascii
    $s1 = "pump: can't resume main source" ascii
    $s2 = "pump: can't restart backup source" ascii
    $s3 = "backend map: can't register backend" ascii
  condition:
    $ver and 2 of ($s*)
}


rule fb_l0902_windowmaker {
  meta:
    extends = "windowmaker"
    upstream = "https://www.windowmaker.org/"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+%s \\(Window Maker %s\\)"
    version_strings = "$ver"
    id = "yara:fb_l0902_windowmaker"
  strings:
    $ver = /[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00+%s \(Window Maker %s\)/ ascii
    $s1 = "could not load WindowMaker configuration file" ascii
    $s2 = "%s/WindowMaker/Themes/%s.themed/" ascii
    $s3 = "Retrieves style/theme configuration and outputs to" ascii
  condition:
    $ver and 2 of ($s*)
}

