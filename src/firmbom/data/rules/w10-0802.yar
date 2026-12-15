// firmbom YARA rules, 10x10 lane 0802: wave 8: embedded scripting runtimes, interpreters and their native extensions
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0802_bcrypt_node {
  meta:
    name = "bcrypt-node"
    license = "MIT"
    origin = "open-source"
  strings:
    $m1 = "Invalid salt. Salt must be in the form of: $Vers$log2(NumRounds)$saltvalue" ascii
    $s1 = "bcrypt:CompareAsyncWorker" ascii
    $s2 = "bcrypt:EncryptAsyncWorker" ascii
    $s3 = "bcrypt:SaltAsyncWorker" ascii
    $s4 = "../src/bcrypt_node.cc" ascii
  condition:
    $m1 and 2 of ($s*)
}


rule fb_l0802_gevent_linkable {
  meta:
    name = "gevent"
    license = "MIT"
    origin = "open-source"
    id = "yara:fb_l0802_gevent"
  strings:
    $m1 = "gevent: error: This is a result of using gevent objects from multiple threads," ascii
    $m2 = "gevent: error: Unable to switch to greenlet" ascii
    $m3 = "so it must not use blocking gevent API." ascii
    $s1 = "gevent._gevent_c_abstract_linkable.AbstractLinkable.rawlink" ascii
    $s2 = "src/gevent/_gevent_c_abstract_linkable.pxd" ascii
  condition:
    2 of ($m*) and 1 of ($s*)
}


rule fb_l0802_rayon {
  meta:
    name = "rayon"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "/rayon-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/rayon-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "The global thread pool has not been initialized." ascii
    $m2 = "RAYON_RS_NUM_CPUS" ascii
    $m3 = "RAYON_NUM_THREADS" ascii
  condition:
    $v and 1 of ($m*)
}


rule fb_l0802_regex_syntax {
  meta:
    name = "regex-syntax"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "/regex-syntax-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/regex-syntax-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "unclosed character class" ascii
    $m2 = "repetition quantifier expects a valid decimal" ascii
    $m3 = "unopened group" ascii
    $m4 = "empty character class" ascii
  condition:
    $v and 2 of ($m*)
}


rule fb_l0802_reqwest {
  meta:
    name = "reqwest"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "/reqwest-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/reqwest-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "Unknown TLS backend passed to `use_preconfigured_tls`" ascii
    $m2 = "CRLs only allowed with tls_certs_only()" ascii
    $m3 = "unix_socket() set, proxies are ignored" ascii
    $m4 = "CONNECT is not allowed for HTTP/1.0" ascii
  condition:
    $v and 2 of ($m*)
}


rule fb_l0802_rpi_gpio {
  meta:
    name = "RPi.GPIO"
    license = "MIT"
    origin = "open-source"
    version = "raspberry-gpio-python/release_(?P<version>\\d+\\.\\d+\\.\\d+)"
  strings:
    $v  = /raspberry-gpio-python\/release_[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Please set pin numbering mode using GPIO.setmode(GPIO.BOARD) or GPIO.setmode(GPIO.BCM)" ascii
    $s2 = "The channel sent is invalid on a Raspberry Pi" ascii
    $s3 = "Conflicting edge detection already enabled for this GPIO channel" ascii
    $s4 = "Mmap of GPIO registers failed" ascii
    $s5 = "GPIO functionality of a Raspberry Pi using Python" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l0802_rustls {
  meta:
    name = "rustls"
    license = "Apache-2.0 OR ISC OR MIT"
    origin = "open-source"
    version = "/rustls-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/rustls-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "peer closed connection without sending TLS close_notify" ascii
    $m2 = "traffic keys exhausted, closing connection to prevent security failure" ascii
    $m3 = "Dropping undecryptable message after aborted early_data" ascii
    $m4 = "Session not saved: server didn't allocate id or ticket" ascii
  condition:
    $v and 2 of ($m*)
}


rule fb_l0802_serde_json {
  meta:
    name = "serde_json"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "/serde_json-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/serde_json-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "EOF while parsing a list" ascii
    $m2 = "key must be a string" ascii
    $m3 = "control character (\\u0000-\\u001F) found while parsing a string" ascii
  condition:
    $v and 2 of ($m*)
}


rule fb_l0802_tokio {
  meta:
    name = "tokio"
    license = "MIT"
    origin = "open-source"
    version = "/tokio-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/tokio-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "cannot add more than MAX_PERMITS permits (" ascii
    $m2 = "OS can't spawn worker thread: " ascii
  condition:
    $v and 1 of ($m*)
}


rule fb_l0802_url {
  meta:
    name = "url"
    license = "Apache-2.0 OR MIT"
    origin = "open-source"
    version = "/url-(?P<version>\\d+\\.\\d+\\.\\d+)/src/"
  strings:
    $v  = /\/url-[0-9]+\.[0-9]+\.[0-9]+\/src\/[a-z_\/]{1,40}\.rs/ ascii
    $m1 = "relative URL without a base" ascii
    $m2 = "invalid IPv6 address" ascii
    $m3 = "invalid port number" ascii
  condition:
    $v and 2 of ($m*)
}

