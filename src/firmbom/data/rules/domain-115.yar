// firmbom YARA rules, lane 115: Wave 1 embedded Linux userspace: net
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l115_dnstop {
  meta:
    id = "yara:fb_l115_dnstop"
    name = "dnstop"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "dnstop Version: %s" ascii
    $s2 = "Available filters:" ascii
    $s3 = "Report disabled" ascii
    $s4 = "Anonymize IP Addrs" ascii
    $s5 = "http://dnstop.measurement-factory.com/" ascii
  condition:
    3 of them
}

rule fb_l115_dufs {
  meta:
    id = "yara:fb_l115_dufs"
    name = "dufs"
    license = "Apache-2.0"
    origin = "open-source"
    version = "__dufs_v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)__"
  strings:
    $v = /__dufs_v[0-9]+\.[0-9]+\.[0-9]+__/
    $s1 = "Dufs is a distinctive utility file server" ascii
    $s2 = "Allow download folders as archive file" ascii
    $s3 = "Allow ?hash query to get file sha256 hash" ascii
    $s4 = "DUFS_ALLOW_SYMLINK" ascii
    $s5 = "Index of ${DATA.href} - Dufs" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l115_eoip {
  meta:
    id = "yara:fb_l115_eoip"
    name = "eoip"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "eoip version %s" ascii
    $s2 = "IPv6 local/remote addresses select the eoipv6 tunnel kind" ascii
    $s3 = "tunnel-id must be 0..%d for eoipv6" ascii
    $s4 = "keepalive is off by default; retries defaults to 10" ascii
    $s5 = "%d: %s@%d: link/%s %s remote %s tunnel-id %d ttl %d tos %d%s" ascii
  condition:
    3 of them
}

rule fb_l115_etherwake_nfqueue {
  meta:
    id = "yara:fb_l115_etherwake_nfqueue"
    name = "etherwake-nfqueue"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Acting on packets in NFQUEUE %d" ascii
    $s2 = "Received NFQUEUE callback" ascii
    $s3 = "The Magic packet password is %2.2x %2.2x %2.2x %2.2x (%d)." ascii
    $s4 = "The '-q' option needs a value between 0 and 65535" ascii
    $s5 = "usage: etherwake-nfqueue [-i <ifname>] [-p aa:bb:cc:dd[:ee:ff]] [-q <nfqueue_num>]" ascii
    $s6 = "etherwake-nfqueue: The Magic Packet host address must be specified as" ascii
  condition:
    3 of them
}

rule fb_l115_fakepop {
  meta:
    id = "yara:fb_l115_fakepop"
    name = "fakepop"
    license = "GPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "X-fakepop-url: %s" ascii
    $s2 = "X-Message-Flag: message delivered by fakepop - %s" ascii
    $s3 = "+OK fakepop V%s %s <1234.5678901234@fakepop.invalid>" ascii
    $s4 = "Message-Id: <%s@fakepop.invalid>" ascii
    $s5 = "http://vztech.com.br/link.php?id=fakepop" ascii
  condition:
    3 of them
}

rule fb_l115_foolsm {
  meta:
    id = "yara:fb_l115_foolsm"
    name = "foolsm"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "graph_title Foolsm Average Ping Latency" ascii
    $s2 = "graph_info This graph shows Foolsm status" ascii
    $s3 = "/usr/libexec/foolsm/default_script" ascii
    $s4 = "name = %s, replied = %d, waiting = %d, timeout = %d, late reply = %d" ascii
    $s5 = "/etc/foolsm/foolsm.conf" ascii
  condition:
    3 of them
}

rule fb_l115_gatling {
  meta:
    id = "yara:fb_l115_gatling"
    name = "gatling"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "Server: Gatling/(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v = /Server: Gatling\/[0-9]+\.[0-9]+/
    $s1 = "gatling: warning: could not parse prefetch quantum" ascii
    $s2 = "gatling: -r needs something like http://fallback.example.com as argument!" ascii
    $s3 = "gatling: workgroup name too long (12 max)" ascii
    $s4 = "<title>Gatling Server Status</title>" ascii
    $s5 = "This is gatling (www.fefe.de/gatling/); No help available." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l115_hev_socks5_server {
  meta:
    id = "yara:fb_l115_hev_socks5_server"
    name = "hev-socks5-server"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Can't found main.listen-address!" ascii
    $s2 = "Can't found main.workers!" ascii
    $s3 = "Invalid main.udp-port!" ascii
    $s4 = "socks5 proxy user conflict" ascii
    $s5 = "%p socks5 session no free udp port for client" ascii
    $n1 = "src/hev-socks5-worker.c" ascii
  condition:
    $n1 and 3 of ($s*)
}

rule fb_l115_hev_socks5_tproxy {
  meta:
    id = "yara:fb_l115_hev_socks5_tproxy"
    name = "hev-socks5-tproxy"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "Must be set both username and password %s!" ascii
    $s2 = "socks5 tproxy tsocks cache" ascii
    $s3 = "tproxy session dns terminate" ascii
    $s4 = "%p tsocks cache transient tsock" ascii
    $s5 = "socks5 tproxy worker task system" ascii
  condition:
    3 of them
}

rule fb_l115_hev_socks5_tunnel {
  meta:
    id = "yara:fb_l115_hev_socks5_tunnel"
    name = "hev-socks5-tunnel"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "socks5 tunnel offload: %ctso %cuso %cjumbo" ascii
    $s2 = "socks5 tunnel tcp gso disabled" ascii
    $s3 = "socks5 tunnel udp gso disabled" ascii
    $s4 = "socks5 tunnel open (%s)" ascii
    $s5 = "Can't found socks5.address!" ascii
    $n1 = "src/hev-socks5-tunnel.c" ascii
  condition:
    $n1 and 3 of ($s*)
}

rule fb_l115_nfdump {
  meta:
    id = "yara:fb_l115_nfdump"
    name = "nfdump"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "libnfdump-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\.so"
  strings:
    $v = /libnfdump-[0-9]+\.[0-9]+\.[0-9]+\.so/
    $s1 = "Size check failed for %s - rebuild nfdump geo DB" ascii
    $s2 = "nfdump 1.5.x block type 1 no longer supported. Skip block" ascii
    $s3 = "%s handshake error: version 0x%xnot supported" ascii
    $s4 = "Use netflow filter syntax to limit the number of packets and bytes in netflow records." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l115_nsutils {
  meta:
    id = "yara:fb_l115_nsutils"
    name = "nsutils"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "nsutils-(?P<version>[0-9]+\\.[0-9]+-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]+)/"
  strings:
    $v = /nsutils-[0-9]+\.[0-9]+-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9a-f]+\/[a-z]+\.c/
    $s1 = "use a prefix to specify the type of namespace:" ascii
    $s2 = "the tag of a ns holder defined by a nshold(1) command" ascii
    $s3 = "the tag of a namespace holder defined by some nshold(1) command" ascii
    $s4 = "placeholder can be dentified by (if not -r):" ascii
    $s5 = "no namespace placeholder matches \"%s\"" ascii
    $s6 = "root or cap_net_admin required: permission denied" ascii
    $s7 = "%s -- long placeholder tag" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l115_oggfwd {
  meta:
    id = "yara:fb_l115_oggfwd"
    name = "oggfwd"
    license = "GPL-2.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "usage: %s [-hp] [-T {disabled|auto|auto_no_plain|rfc2818|rfc2817}] [-m metadata file] [-d description] [-g genre] [-n name] [-u URL]" ascii
    $s2 = "address port password mountpoint" ascii
    $s3 = "Please use the -m argument to set the meta file name!" ascii
    $s4 = "Error while opening meta file \"%s\": %s" ascii
    $s5 = "Error while reading meta file \"%s\": %s" ascii
    $s6 = "%s: Could not allocate shout_t" ascii
    $s7 = "%s: Error setting TLS mode: %s" ascii
    $s8 = "%s: Argument for parameter -%c too long" ascii
    $s9 = "Invalid port `%s'" ascii
    $s10 = "d:g:hn:m:pu:T:" ascii
  condition:
    5 of them
}
