// firmbom YARA rules, lane 310: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l310_augeas {
  meta:
    extends = "augeas"
    version = "/augeas/version\\x00(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
  strings:
    $v  = /\/augeas\/version\x00[0-9]+\.[0-9]+\.[0-9]+\x00/
    $s1 = "Lenses %s and %s could be used to save this file" ascii
    $s2 = "Path %s transformable by lens %s and %s" ascii
    $s3 = "aug_transform: LENS must not be empty" ascii
    $s4 = "can not determine lens to load file %s" ascii
    $s5 = "/usr/share/augeas/lenses" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l310_ax25_tools {
  meta:
    extends = "ax25_tools"
    version = "Version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+(?:-rc[0-9]+)?); \\(C\\) 1996-1997 by Thomas Sailer"
  strings:
    $v  = /Version [0-9]+\.[0-9]+\.[0-9]+(-rc[0-9]+)?; \(C\) 1996-1997 by Thomas Sailer HB9JNX\/AE4WA/
    $s1 = "%s: Error, interface %s not AX25 (%i)" ascii
    $s2 = "/usr/lib/debug/.dwz/aarch64-linux-gnu/ax25-tools.debug" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l310_babeltrace {
  meta:
    extends = "babeltrace"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+BabelTrace Trace Viewer and Converter"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+BabelTrace Trace Viewer and Converter %s/
    $s1 = "usage : babeltrace [OPTIONS] FILE..." ascii
    $s2 = "(or set BABELTRACE_VERBOSE environment variable)" ascii
    $s3 = "(or set BABELTRACE_DEBUG environment variable)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l310_base_passwd {
  meta:
    extends = "base-passwd"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)(?:\\+b[0-9]+)?\\x00+update-passwd %s"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+(\+b[0-9]+)?\x00+update-passwd %s/
    $s1 = "Report bugs to the Debian bug tracking system, package \"base-passwd\"." ascii
    $s2 = "Use file as the system passwd file" ascii
    $s3 = "Error reading passwd file %s: %s" ascii
    $s4 = "base-passwd/%s/user/%s/gecos" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l310_catatonit {
  meta:
    extends = "catatonit"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00+tini version"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00+tini version %s_%s/
    $s1 = "catatonit: a container init so simple it's effectively brain-dead" ascii
    $s2 = "CATATONIT_LOG is reserved for future use" ascii
    $s3 = "usage: %s [-ghLPV] [--] <progname> [<arguments>...]" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l310_dpkg {
  meta:
    extends = "dpkg"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\([a-z0-9_]+\\)"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+ \([a-z0-9_]+\)\x00This is free software; see the GNU General Public License/
    $s1 = "Debian '%s' package management program version %s." ascii
    $s2 = "DPKG_RUNNING_VERSION" ascii
    $s3 = "dpkg --configure <package> or the configure menu option in dselect:" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l310_dumb_init {
  meta:
    extends = "dumb_init"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\n"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\n\x00/
    $s1 = "[dumb-init] Child spawned with PID %d." ascii
    $s2 = "[dumb-init] Running in debug mode." ascii
    $s3 = "[dumb-init] Detached from controlling tty, but was not session leader." ascii
    $s4 = "dumb-init is a simple process supervisor that forwards signals to children." ascii
  condition:
    $v and 2 of ($s*)
}

