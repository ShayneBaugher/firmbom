// firmbom YARA rules, lane 321: Wave 3 version depth: release versions for existing signatures (hardware, web, mail)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l321_libiio {
  meta:
    extends = "libiio"
    version = "v(?P<version>0\\.[0-9]{1,2})"
  strings:
    $v  = /v0\.[0-9]{2}\x00/ ascii
    $s1 = "/etc/libiio.ini" ascii
    $s2 = "ERROR: Libiio bug: No \"en\" attribute parsed" ascii
    $s3 = "\"en\" attribute already parsed for channel %s!" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l321_lirc {
  meta:
    extends = "lirc"
    version = "irexec (?P<version>0\\.10\\.[0-9]{1,2})"
  strings:
    $v  = /irexec 0\.10\.[0-9]{1,2}/ ascii
    $s1 = "Usage: irexec [options] [lircrc config_file]" ascii
    $s2 = "Cannot do secondary fork()" ascii
    $s3 = "liblirc_client.so.0" ascii
    $s4 = "Execing command \"%s\"" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l321_mod_wsgi {
  meta:
    extends = "mod_wsgi"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^a-zA-Z]{0,4}mod_wsgi/%s"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9][\x00-\x08]{0,4}mod_wsgi\/%s/ ascii
    $s1 = "mod_wsgi (pid=%d): Exception occurred processing WSGI script '%s'." ascii
    $s2 = "mod_wsgi (pid=%d): Unable to find event subscribers." ascii
    $s3 = "mod_wsgi (pid=%d): SystemExit exception raised by WSGI script '%s' ignored." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l321_uwsgi {
  meta:
    extends = "uwsgi"
    version = "(?P<version>2\\.0\\.[0-9]{1,2}(?:\\.[0-9]{1,2})?)-debian"
  strings:
    $v  = /2\.0\.[0-9]{1,2}(\.[0-9]{1,2})?-debian/ ascii
    $s1 = "uWSGI running as root, you can use --uid/--gid/--chroot options" ascii
    $s2 = "you are running uWSGI as root !!! (use the --uid flag)" ascii
    $s3 = "uwsgi socket %d attached to UNIX address %s fd %d" ascii
    $s4 = "uwsgi zerg socket %d attached to UNIX address %s fd %d" ascii
    $s5 = "unable to add UWSGI_APPID to the uwsgi buffer, consider increasing it" ascii
  condition:
    $v and 2 of ($s*)
}

