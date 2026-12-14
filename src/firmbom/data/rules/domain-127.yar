// firmbom YARA rules, lane 127: Wave 1 embedded Linux userspace: benchmark, devtools, graphics
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l127_assimp {
  meta:
    name = "assimp"
    license = "BSD-3-Clause"
    origin = "open-source"
    id = "yara:fb_l127_assimp"
  strings:
    $s1 = "ASSIMP.binary-dump.%s" ascii
    $s2 = "Assimp Binary Importer" ascii
    $s3 = "Unable to find the Assimp::Importer for this aiScene." ascii
    $s4 = "Keyframe animation is not supported by Assimp" ascii
    $s5 = "IRR: Billboards are not supported by Assimp" ascii
    $s6 = "AssimpLog.txt" ascii
  condition:
    3 of ($s*)
}


rule fb_l127_bonnie {
  meta:
    name = "bonnie++"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "Version: (?P<version>[0-9]\\.[0-9]{2}[a-z]?)"
    id = "yara:fb_l127_bonnie"
  strings:
    $v  = /Version: [0-9]\.[0-9]{2}[a-z]?/
    $s1 = "start paging Bonnie++ data and the test will give suspect" ascii
    $s2 = "Bonnie: drastic I/O error (%s)" ascii
    $s3 = "bonnie++ [-d scratch-dir] [-c concurrency]" ascii
    $s4 = "format_version,bonnie_version,name,concurrency,seed" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l127_drm_info {
  meta:
    name = "drm-info"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l127_drm_info"
  strings:
    $s1 = "usage: drm_info [-j] [-i] [--] [path]..." ascii
    $s2 = "Failed to retrieve information from %s" ascii
    $s3 = "AMD(TILE_VERSION = %s, TILE = %s" ascii
    $s4 = "unknown type (%u) = %lu" ascii
  condition:
    2 of ($s*)
}

rule fb_l127_feh {
  meta:
    name = "feh"
    license = "MIT"
    origin = "open-source"
    version = "feh version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l127_feh"
  strings:
    $v  = /feh version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "feh - File saved as %s" ascii
    $s2 = "feh [index mode]" ascii
    $s3 = "feh index - %d thumbnails, %d by %d pixels" ascii
    $s4 = "Did you tell feh where to find it with --fontpath?" ascii
    $s5 = "feh [thumbnail mode]" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l127_fio {
  meta:
    name = "fio"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l127_fio"
  strings:
    $s1 = "fio: first direct IO errored. File system may not support direct IO" ascii
    $s2 = "fio: destination does not support O_DIRECT" ascii
    $s3 = "fio: can't seek on pipes (no random io)" ascii
    $s4 = "fio: dumping debug options:" ascii
    $s5 = "fio: failed adding client %s" ascii
  condition:
    3 of ($s*)
}


rule fb_l127_glmark2 {
  meta:
    name = "glmark2"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "glmark2 (?P<version>[0-9]{4}\\.[0-9]{2})"
    id = "yara:fb_l127_glmark2"
  strings:
    $v  = /glmark2 20[0-9]{2}\.[0-9]{2}/
    $s1 = "glmark2 Score: %u" ascii
    $s2 = "Glmark2 needs OpenGL(ES) version" ascii
    $s3 = "Path to glmark2 models, shaders and textures" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l127_openbox {
  meta:
    name = "Openbox"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l127_openbox"
  strings:
    $s1 = "Passing messages to a running Openbox instance:" ascii
    $s2 = "Are you sure you want to exit Openbox?" ascii
    $s3 = "Openbox is configured for %d desktops, but the current session has %d." ascii
    $s4 = "One or more XML syntax errors were found while parsing the Openbox configuration files." ascii
    $s5 = "OPENBOX_FOCUS_CYCLE_POPUP" ascii
  condition:
    3 of ($s*)
}

rule fb_l127_poke {
  meta:
    name = "GNU poke"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l127_poke"
  strings:
    $s1 = "GNU poke %s" ascii
    $s2 = "Commanding poke from the command line:" ascii
    $s3 = "POKE_LOAD_PATH" ascii
    $s4 = "unable to load the poke module" ascii
    $s5 = "/poke/pokerc.conf" ascii
    $s6 = "POKEPICKLESDIR" ascii
  condition:
    3 of ($s*)
}


rule fb_l127_relayctl {
  meta:
    name = "relayctl"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l127_relayctl"
  strings:
    $s1 = "Usage: relayctl <relay> <state> [sernum]" ascii
    $s2 = "relayctl: libftdi init failed" ascii
    $s3 = "relayctl: no USB device found" ascii
    $s4 = "relayctl: Turning relay %d %s" ascii
    $s5 = "relayctl: relay number %d out of range" ascii
  condition:
    3 of ($s*)
}
rule fb_l127_remserial {
  meta:
    name = "remserial"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    id = "yara:fb_l127_remserial"
  strings:
    $s1 = "Waiting for server on %s port %d: %m" ascii
    $s2 = "Connected to server %s port %d" ascii
    $s3 = "remserial [-r machinename] [-p netport] [-s \"stty params\"] [-m maxconnect] device" ascii
    $s4 = "Remserial version 1.3.  Usage:" ascii
  condition:
    2 of ($s*)
}


rule fb_l127_sysbench {
  meta:
    name = "sysbench"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "sysbench (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l127_sysbench"
  strings:
    $v  = /sysbench [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "sysbench [options]... [testname] [command]" ascii
    $s2 = "See 'sysbench <testname> help' for a list of options for each test." ascii
    $s3 = "Commands implemented by most tests: prepare run cleanup help" ascii
    $s4 = "Cannot find the sysbench.cmdline.call_command function" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l127_tinymembench {
  meta:
    name = "tinymembench"
    license = "MIT"
    origin = "open-source"
    version = "tinymembench v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l127_tinymembench"
  strings:
    $v  = /tinymembench v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "block size : single random read / dual random read" ascii
    $s2 = "Many ARM devices use a part of the system memory as the framebuffer," ascii
    $s3 = "MOVSD 2-pass copy (from framebuffer)" ascii
    $s4 = "SSE2 2-pass copy (from framebuffer)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l127_uftrace {
  meta:
    name = "uftrace"
    license = "GPL-2.0-only"
    origin = "open-source"
    id = "yara:fb_l127_uftrace"
  strings:
    $s1 = "uftrace: MSG FINISH" ascii
    $s2 = "uftrace: waiting for FORK2" ascii
    $s3 = "uftrace: recover from fork" ascii
    $s4 = "uftrace: checking binary %s" ascii
    $s5 = "UFTRACE_FILTER" ascii
    $s6 = "UFTRACE_ARGUMENT" ascii
  condition:
    3 of ($s*)
}


rule fb_l127_unclutter {
  meta:
    name = "unclutter-xfixes"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l127_unclutter"
  strings:
    $s1 = "Usage: %s [--timeout <n>] [--jitter <radius>] [--exclude-root]" ascii
    $s2 = "[%s:%d] ERROR: Using unsupported unclutter argument" ascii
    $s3 = "XI2 is not supported in a sufficient version (or at all)." ascii
    $s4 = "unclutter-xfixes version %s" ascii
  condition:
    2 of ($s*)
}


rule fb_l127_xdotool {
  meta:
    name = "xdotool"
    license = "BSD-3-Clause"
    origin = "open-source"
    id = "yara:fb_l127_xdotool"
  strings:
    $s1 = "xdotool version %s" ascii
    $s2 = "Usage: xdotool %s [options] regexp_pattern" ascii
    $s3 = "See WINDOW STACK in xdotool(1)" ascii
  condition:
    2 of ($s*)
}


rule fb_l127_xscreensaver {
  meta:
    name = "XScreenSaver"
    license = "MIT"
    origin = "open-source"
    version = "@\\(#\\)xscreensaver (?P<version>[0-9]+\\.[0-9]+) \\("
    id = "yara:fb_l127_xscreensaver"
  strings:
    $v  = /@\(#\)xscreensaver [0-9]+\.[0-9]+ \([0-9]{2}-[A-Za-z]{3}-[0-9]{4}\)/
    $s1 = "Run 'xscreensaver-settings' to configure." ascii
    $s2 = "%s: pid %lu: killing xscreensaver-gfx" ascii
    $s3 = "%s: pid %lu: xscreensaver-gfx won't re-launch!" ascii
    $s4 = "%s: pid %lu: xscreensaver-systemd exited unexpectedly %s" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l127_xterm {
  meta:
    name = "xterm"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l127_xterm"
  strings:
    $s1 = "Cannot exec-xterm given" ascii
    $s2 = "class string (XTerm)" ascii
    $s3 = "Xterm.log.%s%s.%" ascii
    $s4 = "XTERM_FILTER" ascii
    $s5 = "XTERM_VERSION" ascii
  condition:
    3 of ($s*)
}

rule fb_l127_yad {
  meta:
    name = "yad"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    id = "yara:fb_l127_yad"
  strings:
    $s1 = "yad_form_handle_stdin(): %s" ascii
    $s2 = "https://github.com/v1cont/yad/" ascii
    $s3 = "yad-calendar-widget" ascii
    $s4 = "yad-color-palette" ascii
    $s5 = "yad-form-app" ascii
  condition:
    3 of ($s*)
}

