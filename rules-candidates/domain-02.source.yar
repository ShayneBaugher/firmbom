// firmbom YARA rules, lane 02: Automotive: SOME/IP and Adaptive middleware
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l02_vsomeip {
  meta:
    extends = "vsomeip"
    version = "Initializing vsomeip \\((?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\) application"
  strings:
    $v  = /Initializing vsomeip \([0-9]+\.[0-9]+\.[0-9]+\) application/ ascii
    $s1 = "Instantiating routing manager [Host]." ascii
    $s2 = "Service Discovery enabled. Trying to load module." ascii
    $s3 = "Trying to initialize an already initialized application." ascii
    $s4 = "Received a message message which is shorter than vSomeIP message header!" ascii
    $s5 = "vSomeIP Security: Client 0x" ascii
  condition:
    $v and 2 of ($s*)
}

