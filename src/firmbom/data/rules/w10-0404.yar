// firmbom YARA rules, 10x10 lane 0404: wave 4: router, NAS and camera vendor SDK pieces and vendor daemons
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0404_libv4l {
  meta:
    name = "libv4l"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "libv4l_project:libv4l"
  strings:
    $a = "libv4l2: error set_fmt gave us a different result than try_fmt!" ascii
    $b = "libv4l2: v4l2_check_buffer_change_ok(): stream busy" ascii
    $c = "libv4l1: v4l1 capture buffer still mapped: %d times on close()" ascii
    $d = "libv4l1: requested fmt, width, height combo not available" ascii
    $e = "libv4l2: error dequeuing buf: %s" ascii
  condition:
    2 of them
}

