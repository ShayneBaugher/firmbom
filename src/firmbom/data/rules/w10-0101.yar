// firmbom YARA rules, 10x10 lane 0101: wave 1: native C libraries and daemons (Linux userspace)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0101_n2n {
  meta:
    name = "n2n"
    license = "GPL-3.0-only"
    origin = "open-source"
    id = "yara:fb_l0101_n2n"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /\x00[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,4}Welcome to n2n v\.%s/
    $s1 = "Welcome to n2n v.%s for %s" ascii
    $s2 = "n2n_seed faced error errno=%u from getrandom syscall." ascii
    $s3 = "Rx PONG from supernode %s version '%s'" ascii
    $s4 = "n2n_transop_aes_init cannot allocate transop_aes_t memory" ascii
    $s5 = "saw getrandom syscall indicate not being able to provide enough entropy yet" ascii
  condition:
    $s1 and 2 of ($s2, $s3, $s4, $s5, $v)
}


rule fb_l0101_openbsd_inetd {
  meta:
    name = "openbsd-inetd"
    license = "BSD-3-Clause"
    origin = "open-source"
    id = "yara:fb_l0101_openbsd_inetd"
  strings:
    $p1 = "refused connection from %.500s, service %s (%s)" ascii
    $p2 = "server failing (looping), service terminated for %d min" ascii
    $p3 = "internal service %s unknown" ascii
    $p4 = "illegal max field \"%s\", setting to %d" ascii
    $p5 = "syntax error in inetd config file" ascii
    $n1 = "/run/inetd.pid" ascii
  condition:
    $n1 and 3 of ($p*)
}