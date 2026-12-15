// firmbom YARA rules, 10x10 lane 0710: wave 7: camera, audio and media libraries
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0710_nginx_rtmp {
  meta:
    name = "nginx-rtmp"
    license = "BSD-2-Clause"
    origin = "open-source"
    description_version = "upstream never bumps NGINX_RTMP_VERSION (1.1.4 in 1.2.x builds): versionless"
    description = "arut/nginx-rtmp-module, RTMP module loaded by nginx (ngx_rtmp_module.so)"
  strings:
    $v  = "<nginx_rtmp_version>" ascii
    $s1 = "NGINX RTMP (github.com/arut/nginx-rtmp-module)" ascii
    $s2 = "RTMP bheader fmt=%d csid=%D" ascii
    $s3 = "too big RTMP chunk size:%ui" ascii
    $s4 = "handshake: digest not found" ascii
    $s5 = "RTMP recv user evt %s (%i)" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l0710_rtpproxy {
  meta:
    id = "yara:fb_l0710_rtpproxy"
    name = "rtpproxy"
    license = "BSD-2-Clause"
    origin = "open-source"
    cpe = "sippy:rtpproxy"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\.20[0-9]{12}(?![0-9])"
    description = "RTP proxy daemon (sippy/rtpproxy), Alpine and upstream builds"
  strings:
    $v  = /[23]\.[0-9]\.(beta\.|[0-9]\.)20[0-9]{6}/
    $s1 = "rtpproxy started, pid %d" ascii
    $s2 = "this version of the rtpproxy only supports loading a single module" ascii
    $s3 = "incompatible API version in the %s, consider recompiling the module" ascii
    $s4 = "rtpproxy [-2fvFiPaRbD] [-l addr1[/addr2]]" ascii
    $s5 = "/var/run/rtpproxy.sock" ascii
  condition:
    $v and 2 of ($s*)
}

