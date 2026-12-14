// firmbom YARA rules, lane 308: Wave 3 version depth: release versions for existing signatures (security, crypto)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l308_duo_unix {
  meta:
    extends = "duo_unix"
    version = "login_duo/(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /login_duo\/[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "User %s bypassed Duo 2FA due to user's UNIX group" ascii
    $s2 = "Successful Duo login" ascii
    $s3 = "Couldn't open Duo API handle" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l308_gost_engine {
  meta:
    extends = "gost_engine"
    version = "gost_engine-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/"
  strings:
    $v = /gost_engine-[0-9]+\.[0-9]+\.[0-9]+\/[a-z_0-9]+\.c/ ascii
    $s1 = "Reference implementation of GOST engine" ascii
    $s2 = "GOST engine already loaded" ascii
    $s3 = "GOST 28147-89 MAC with 2012 params" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l308_libassuan {
  meta:
    extends = "libassuan"
    version = "This is Libassuan (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /This is Libassuan [0-9]+\.[0-9]+\.[0-9]+ - The GnuPG IPC Library/ ascii
    $s1 = "The GnuPG IPC Library" ascii
    $s2 = "[libassuan failed to format the log message]" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l308_physlock {
  meta:
    extends = "physlock"
    version = "physlock (?P<version>[0-9]+)"
  strings:
    $v = /physlock [0-9]+/ ascii
    $s1 = "usage: physlock [-dhLlmsv] [-p MSG]" ascii
    $s2 = "No password file entry for uid %u found" ascii
    $s3 = "No pam for user %s" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l308_ratched {
  meta:
    extends = "ratched"
    version = "version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-[0-9]+ built on"
  strings:
    $v = /version [0-9]+\.[0-9]+\.[0-9]+-[0-9]+ built on unknown UTC/ ascii
    $s1 = "ratched - TLS connection router that performs a man-in-the-middle attack" ascii
    $s2 = "usage: ratched [-c path] [-f hostname:port] [--single-shot] [--dump-certs]" ascii
    $s3 = "Include an OU=ratched entry to the subjects of all" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l308_ykpers {
  meta:
    extends = "ykpers"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = "1.20.0" ascii
    $s1 = "Usage: ykinfo [options]" ascii
    $s2 = "Yubikey core error: %s" ascii
    $s3 = "You must give at least one option." ascii
    $s4 = "libykpers-1.so.1" ascii
  condition:
    $v and 2 of ($s*)
}
