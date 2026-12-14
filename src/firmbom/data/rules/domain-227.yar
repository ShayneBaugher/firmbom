// firmbom YARA rules, lane 227: Wave 2 round-1 retries: retry:Automotive: DDS, shared memory and robot, retry:IVI, HMI and graphics, retry:IoT: wireless stacks (Thread, Matter, BL
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l227_basicstation {
  meta:
    extends = "basicstation"
    nameless = "true"
    version = "Station: (?P<version>2\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Station: 2\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Station Ver : %s" ascii
    $s2 = "Package Ver : %s" ascii
    $s3 = "mbedTLS Ver : %s" ascii
    $s4 = "DAEMON: Station process %d started..." ascii
    $s5 = "Station proto EUI: '%s' (%s): %s" ascii
    $s6 = "Station in NO-%s mode" ascii
    $s7 = "A station with pid=%d is still running (use -f to take over)" ascii
    $s8 = "If a station process is already running, kill it before continuing with requested operation mode." ascii
  condition:
    $v and 5 of ($s*)
}
rule fb_l227_capnproto {
  meta:
    extends = "capnproto"
    version = "Cap'n Proto version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Cap'n Proto version [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Command-line tool for Cap'n Proto development and debugging." ascii
    $s2 = "Generates a new 64-bit unique ID for use in a Cap'n Proto schema." ascii
    $s3 = "Compiles Cap'n Proto schema files and generates corresponding source code in one or more languages." ascii
    $s4 = "(This writes messages using capnp::writePackedMessage() from <capnp/serialize-packed.h>." ascii
    $s5 = "aarch64-linux-gnu/capnproto.debug" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l227_flutter_embedder {
  meta:
    name = "flutter-embedder"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Failed to start Flutter engine: %s" ascii
    $s2 = "Failed to initialize Flutter engine" ascii
    $s3 = "Failed to run Flutter engine" ascii
    $s4 = "Flutter embedder version mismatch. There has been a breaking change. Please consult the changelog and update the embedder." ascii
    $s5 = "../../flutter/shell/platform/linux/fl_engine.cc" ascii
    $s6 = "Unknown renderer type '%s', defaulting to opengl" ascii
  condition:
    3 of ($s*)
}
