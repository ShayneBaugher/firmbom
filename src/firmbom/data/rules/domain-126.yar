// firmbom YARA rules, lane 126: Wave 1 embedded Linux userspace: connectivity, devtools
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l126_a2jmidid {
  meta:
    id = "yara:fb_l126_a2jmidid"
    name = "a2jmidid"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Cannot open a2jmidid log file \"%s\": %d (%s)" ascii
    $s2 = "JACK server shutdown notification received." ascii
    $s3 = "port name \"%s\" was truncated because of the max size support by JACK (%zu)" ascii
    $s4 = "%s: snd_seq_connect_to() for %d:%d failed with error %d" ascii
    $s5 = "%s: can't subscribe to %d:%d - %s" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_adcli {
  meta:
    id = "yara:fb_l126_adcli"
    name = "adcli"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n1 = "usage: adcli join --domain=xxxx" ascii
    $s1 = "cannot set --user if --login-type not set to 'user'" ascii
    $s2 = "cannot set --login-type to 'computer' if --user is set" ascii
    $s3 = "couldn't lookup domain info from keytab: %s" ascii
    $s4 = "Sucessfully validated join to domain %s" ascii
    $s5 = "presetting %s in %s domain failed: %s" ascii
  condition:
    3 of ($s*) or ($n1 and 2 of ($s*))
}

rule fb_l126_apitrace {
  meta:
    id = "yara:fb_l126_apitrace"
    name = "apitrace"
    license = "MIT"
    origin = "open-source"
    cpe = "apitrace_project:apitrace"
  strings:
    $s1 = "apitrace: warning: OpenGL context version mismatch (GL_VERSION=\"%s\", but GL_MAJOR/MINOR_VERSION=%u.%u)" ascii
    $s2 = "apitrace: error: couldn't find libGL.so" ascii
    $s3 = "apitrace: warning: got null GL_VERSION" ascii
    $s4 = "apitrace: warning: caught signal %i" ascii
    $s5 = "warning: --loop blindly repeats the last frame calls, therefore frames might not necessarily render correctly (https://github.com/apitrace/apitrace/issues/800)" ascii
    $s6 = "apitrace: warning: %s: unexpected format GLenum 0x%04X" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_aravis {
  meta:
    id = "yara:fb_l126_aravis"
    name = "Aravis"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "libaravis-0.8.so.0" ascii
    $s1 = "[Arv::enable_interface] Unknown interface '%s'" ascii
    $s2 = "[Evaluator::parse_expression] Found %d items in expression" ascii
    $s3 = "Video stream thread (likely high volume output)" ascii
    $s4 = "Stream protocol packets (likely high volume output)" ascii
  condition:
    3 of ($s*) or ($n and 2 of ($s*))
}


rule fb_l126_canvenient {
  meta:
    id = "yara:fb_l126_canvenient"
    name = "CANvenient"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Ixxat driver is only supported on Windows." ascii
    $s2 = "Kvaser driver is only supported on Windows." ascii
    $s3 = "PEAK driver is only supported on Windows." ascii
    $s4 = "Softing driver is only supported on Windows." ascii
    $s5 = "socketcan_recv: timeout, no data received" ascii
    $s6 = "libCANvenient.so.1" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_cmark {
  meta:
    id = "yara:fb_l126_cmark"
    name = "cmark"
    license = "BSD-2-Clause"
    origin = "open-source"
    version = "libcmark\\.so\\.(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /libcmark\.so\.[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "[cmark] calloc returned null pointer, aborting" ascii
    $s2 = "[cmark] realloc returned null pointer, aborting" ascii
    $s3 = "[cmark] cmark_strbuf_grow requests buffer with size > %d, aborting" ascii
    $s4 = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" ascii
    $s5 = "<!DOCTYPE document SYSTEM \"CommonMark.dtd\">" ascii
    $s6 = " xmlns=\"http://commonmark.org/xml/1.0\"" ascii
  condition:
    3 of ($s*) or ($v and 2 of ($s*))
}

rule fb_l126_dmalloc {
  meta:
    id = "yara:fb_l126_dmalloc"
    name = "dmalloc"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "bad pointer argument found in memcpy" ascii
    $s2 = "bad pointer argument found in strncmp" ascii
    $s3 = "bad pointer argument found in strlen" ascii
    $s4 = "%s:%d: WARNING: memory overlap in memcpy, should use memmove" ascii
    $s5 = "libdmalloc.so.5" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_fastboot {
  meta:
    id = "yara:fb_l126_fastboot"
    name = "fastboot"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "fastboot version %s-%s" ascii
    $s2 = "could not read android-info.txt" ascii
    $s3 = "Warning: Could not determine slot for secondary images. Ignoring." ascii
    $s4 = "setting FBE marker on initial userdata..." ascii
    $s5 = "missing 'flashing' command" ascii
    $s6 = "Warning: slot set to 'all'. Secondary slots will not be flashed." ascii
    $s7 = "unknown reboot target %s" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_heaptrack {
  meta:
    id = "yara:fb_l126_heaptrack"
    name = "heaptrack"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $s1 = "heaptrack_print - analyze heaptrack data files." ascii
    $s2 = "heaptrack is a heap memory profiler which records information" ascii
    $s3 = "The heaptrack data file to print." ascii
    $s4 = "Ignore suppression definitions that are built into heaptrack." ascii
    $s5 = "Ignore suppression definitions that are embedded into the heaptrack data file." ascii
  condition:
    3 of ($s*)
}

rule fb_l126_isocline {
  meta:
    id = "yara:fb_l126_isocline"
    name = "isocline"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "bbcode: unknown %s: %s" ascii
    $s2 = "bbcode: invalid color code: %s" ascii
    $s3 = "tty: cpush buffer full! (pushing %s)" ascii
    $s4 = "tty: escape sequence: ESC %c %c %d;%d %c" ascii
    $s5 = "term: read tty query response to: ESC %s" ascii
    $s6 = "ISOCLINE_DEBUG" ascii
  condition:
    3 of ($s*)
}


rule fb_l126_ltrace {
  meta:
    id = "yara:fb_l126_ltrace"
    name = "ltrace"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "ltrace (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /ltrace [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "ltrace_exiting_on_event: pid %d; event type %d" ascii
    $s2 = "The SELinux boolean 'deny_ptrace' is enabled, which may prevent ltrace from" ascii
    $s3 = "Debugging options are mixed using bitwise-or." ascii
    $s4 = "only debuglevel that you can rely on is -D77 that will show everything." ascii
    $s5 = "Trace library calls of a given program." ascii
    $s6 = "Report bugs to ltrace-devel@lists.alioth.debian.org" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l126_mbpoll {
  meta:
    id = "yara:fb_l126_mbpoll"
    name = "mbpoll"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    cpe = "epsilonrt:mbpoll"
  strings:
    $s1 = "mbpoll %s - ModBus(R) Master Simulator" ascii
    $s2 = "--- %s poll statistics ---" ascii
    $s3 = "%d frames transmitted, %d received, %d errors, %.1f%% frame loss" ascii
    $s4 = "Protocol configuration: ModBus %s" ascii
    $s5 = "https://github.com/epsilonrt/mbpoll" ascii
    $s6 = "Report slave ID failed(%d): %s" ascii
  condition:
    3 of ($s*)
}


rule fb_l126_memstat {
  meta:
    id = "yara:fb_l126_memstat"
    name = "memstat"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "Unrecognized format of /proc/%d/maps. (nread=%d)" ascii
    $s2 = "Cannot open /etc/memstat.conf" ascii
    $s3 = "%7ldk: PID %5d (%s)" ascii
    $s4 = "%7ldk(%7ldk): %s" ascii
    $s5 = "Cannot read link information for %s" ascii
    $s6 = "/etc/memstat.conf" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_memtool {
  meta:
    id = "yara:fb_l126_memtool"
    name = "memtool"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "memtool (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /memtool [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Usage: mw [-bwlqd] OFFSET DATA..." ascii
    $s2 = "Write DATA value(s) to the specified REGION." ascii
    $s3 = "Display (hex dump) a memory region." ascii
    $s4 = "Memory regions can be specified in two different forms: START+SIZE" ascii
    $s5 = "memtool is divided into subcommands. Supported commands are:" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l126_openfortivpn {
  meta:
    id = "yara:fb_l126_openfortivpn"
    name = "openfortivpn"
    license = "GPL-3.0-or-later"
    origin = "open-source"
    cpe = "openfortivpn_project:openfortivpn"
    version = "openfortivpn (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /openfortivpn [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Invalid redirect response from Fortinet server. VPN could not be established." ascii
    $s2 = "SAML session id received from Fortinet server. VPN will be established" ascii
    $s3 = "Usage: openfortivpn [<host>[:<port>]] [-u <user>] [-p <pass>]" ascii
    $s4 = "default configuration file is /etc/openfortivpn/config," ascii
    $s5 = "Could not set the new 128.0.0.0/1 route (%s)." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l126_pahole {
  meta:
    id = "yara:fb_l126_pahole"
    name = "pahole"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "pahole: not enough memory for '%s'" ascii
    $s2 = "pahole: invalid arg '%s' in '%s' (known args: sizeof=member, type=member, type_enum=enum)" ascii
    $s3 = "Feature '%s' in '%s' is not supported.  Supported BTF features are:" ascii
    $s4 = "pahole: insufficient memory for processing %s, skipping it..." ascii
    $s5 = "Print development version with git SHA (e.g., v1.31-189-g437fced33da3393e)" ascii
  condition:
    3 of ($s*)
}


rule fb_l126_pcapplusplus {
  meta:
    id = "yara:fb_l126_pcapplusplus"
    name = "PcapPlusPlus"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Closing not opened Linux NIC information socket" ascii
    $s2 = "Request to Linux NIC incformation socket failed. Can't open socket" ascii
    $s3 = "Couldn't build Eth layer for ARP request" ascii
    $s4 = "Couldn't build ARP layer for ARP request" ascii
    $s5 = "Couldn't set ARP filter for device" ascii
    $s6 = "DNS answer doesn't contain hostname '" ascii
    $s7 = "Got a DNS response with type which is not A or CNAME" ascii
    $s8 = "Gateway address isn't valid or couldn't find default gateway" ascii
    $s9 = "Couldn't resolve gateway MAC address" ascii
  condition:
    5 of ($s*)
}


rule fb_l126_pistache {
  meta:
    id = "yara:fb_l126_pistache"
    name = "Pistache"
    license = "Apache-2.0"
    origin = "open-source"
    cpe = "pistache_project:pistache"
  strings:
    $s1 = "../include/pistache/mailbox.h" ascii
    $s2 = "../src/common/timer_pool.cc" ascii
    $s3 = "../src/server/listener.cc" ascii
    $s4 = "../src/server/endpoint.cc" ascii
    $s5 = "../src/client/client.cc" ascii
    $s6 = "pistache/0.1" ascii
  condition:
    3 of ($s*)
}


rule fb_l126_pocketpy {
  meta:
    id = "yara:fb_l126_pocketpy"
    name = "PocketPy"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "TValue__serialize: invalid type '%s'" ascii
    $s2 = "TValue__deserialize: invalid type '%s'" ascii
    $s3 = "py_newfunction(): invalid signature '%s'" ascii
    $s4 = "pkpy/fatalError" ascii
    $s5 = "[DEBUGGER INFO] : listen on %s:%hu" ascii
    $s6 = "libpocketpy.so.2" ascii
  condition:
    3 of ($s*)
}

rule fb_l126_rt_tests {
  meta:
    id = "yara:fb_l126_rt_tests"
    name = "rt-tests"
    license = "GPL-2.0-only"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "cyclictest V %1.2f" ascii
    $s2 = "T:%2d (%5d) P:%2d I:%ld C:%7lu Min:%7ld Act:%8ld Avg:%8ld Max:%8ld" ascii
    $s3 = "Don't attempt to tune the system from cyclictest." ascii
    $s4 = "-b USEC  --breaktrace=USEC send break trace command when latency > USEC" ascii
    $s5 = "Couldn't setaffinity in main thread: %s" ascii
    $s6 = "not setting cpu_dma_latency from cyclictest" ascii
    $s7 = "# cyclictest current status:" ascii
    $s8 = "--dbg_cyclictest  print info useful for debugging cyclictest" ascii
    $s9 = "Save battery when running cyclictest" ascii
  condition:
    5 of ($s*)
}


rule fb_l126_rygel {
  meta:
    id = "yara:fb_l126_rygel"
    name = "Rygel"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "gnome:rygel"
    version = "Rygel (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Rygel [0-9]+\.[0-9]+/ ascii
    $s1 = "Rygel v%s starting" ascii
    $s2 = "Failed to create RootDevice for %s. Reason: %s" ascii
    $s3 = "Failed to load user configuration: %s" ascii
    $s4 = "Ignoring network %s (%s) context." ascii
    $s5 = "Found ACL provider %s (%s), creating object" ascii
    $s6 = "/org/gnome/Rygel1/AclProvider1" ascii
  condition:
    3 of ($s*) or ($v and 2 of ($s*))
}


rule fb_l126_tayga {
  meta:
    id = "yara:fb_l126_tayga"
    name = "TAYGA"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    cpe = "tayga_project:tayga"
    version = "TAYGA (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /starting TAYGA [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Ignoring map for %s from %s/%s that lies outside dynamic pool prefix" ascii
    $s2 = "Note: dynamically-assigned mappings will not be saved across restarts." ascii
    $s3 = "### TAYGA dynamic map database" ascii
    $s4 = "### You can edit this (carefully!) as long as you shut down TAYGA first" ascii
    $s5 = "Loaded %d dynamic %s from %s/%s" ascii
  condition:
    $v and 2 of ($s*)
}