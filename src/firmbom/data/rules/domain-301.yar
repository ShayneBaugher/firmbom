// firmbom YARA rules, lane 301: Wave 3 version depth: release versions for existing signatures (network)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l301_apache_thrift {
  meta:
    extends = "apache_thrift"
    version = "libthrift-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\.so"
  strings:
    $v  = /libthrift-[0-9]+\.[0-9]+\.[0-9]+\.so/
    $s1 = "Message contained bad version." ascii
    $s2 = "TProtocolException: Invalid version" ascii
    $s3 = "No version identifier... old protocol client in strict mode?" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_aprx {
  meta:
    extends = "aprx"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]/
    $s1 = "aprx start - %s" ascii
    $s2 = "aprx ending (SIG %d) - %s" ascii
    $s3 = "APRX: PIDFILE '%s' EXISTS, AND PROCESSID %d INDICATED THERE EXISTS TOO." ascii
    $s4 = "APRX: NO GLOBAL  MYCALL=  PARAMETER CONFIGURED, WILL NOT CONNECT APRS-IS" ascii
  condition:
    $v and 3 of ($s*)
}

rule fb_l301_beanstalkd {
  meta:
    extends = "beanstalkd"
    version = "^(?P<version>[0-9]{1,2}\\.[0-9]{1,2})$"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}/
    $s1 = "beanstalkd %s" ascii
    $s2 = "maximum job size was set to %d" ascii
    $s3 = "-c flag was removed. binlog is always compacted." ascii
    $s4 = "%s:%d in %s: job not ready%s" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_bfdd {
  meta:
    extends = "bfdd"
    version = "^(?P<version>[0-9]+\\.[0-9]+(\\.[0-9]+)?)$"
  strings:
    $v  = /[0-9]{1,2}\.[0-9]{1,2}(\.[0-9])?/
    $s1 = "bfdd daemon" ascii
    $s2 = "This container defines BFD daemon configuration." ascii
    $s3 = "/frr-bfdd:bfdd/bfd/profile[name='%s']" ascii
    $s4 = "This module defines a model for managing FRR bfdd daemon." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_bpfmon {
  meta:
    extends = "bpfmon"
    version = "Revision: (?P<version>[0-9]+\\.[0-9]+) \\$"
  strings:
    $v  = "$Revision: " ascii
    $s1 = "Usage: %s [-autzvIiLlnNh] <device> '<bpf_filter_code>'" ascii
    $s2 = "bpfmon custom /home/me/c.sh  - custom data from script (space separated packets bytes)" ascii
    $s3 = "bpfmon any ''                - count all packets on all interfaces" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_bridge_utils {
  meta:
    extends = "bridge_utils"
    version = "^(?P<version>[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /1\.[0-9]{1,2}/
    $n  = "bridge-utils" ascii
    $s1 = "device %s is already a member of a bridge; can't add it to bridge %s." ascii
    $s2 = "bridge %s doesn't exist; can't delete it" ascii
    $s3 = "device %s already exists; can't create bridge with the same name" ascii
  condition:
    $n and $v and 2 of ($s*)
}

rule fb_l301_ckermit {
  meta:
    extends = "ckermit"
    version = "^(?P<version>10\\.0\\.[0-9]{1,4})$"
  strings:
    $v  = /10\.0\.[0-9]{3}/
    $s1 = "For further information, visit the Kermit Project website:" ascii
    $s2 = "C-Kermit quitting..." ascii
    $s3 = "Internet Kermit Service ready at" ascii
    $n  = "ttptycmd ckermit pid" ascii
  condition:
    $n and $v and 2 of ($s*)
}


rule fb_l301_dante {
  meta:
    extends = "dante"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /1\.4\.[0-9]/
    $s1 = "Please report this to Inferno Nettverk A/S at \"dante-bugs@inet.no\"." ascii
    $s2 = "we are currently considering deprecating the Dante-specific SOCKS bind extension." ascii
    $s3 = "license error: module \"%s\" is not installed." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_dictd {
  meta:
    extends = "dictd"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v  = /1\.13\.[0-9]/
    $s1 = "if started as root, this program will change to \"dictd\" or \"nobody\"." ascii
    $s2 = "is not supported by dictd" ascii
    $s3 = "Start the dictd daemon" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_dircproxy {
  meta:
    extends = "dircproxy"
    version = "^(?P<version>[0-9]{1,2}\\.[0-9]{1,2}\\.[0-9]{1,2})$"
  strings:
    $v  = "1.0.5" ascii
    $s1 = "Detachable IRC proxy." ascii
    $s2 = "Usage: %s [OPTION]..." ascii
    $s3 = "/DIRCPROXY RECALL [from] <lines>" ascii
    $s4 = "dircproxy going bye-bye" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l301_dnstracer {
  meta:
    extends = "dnstracer"
    version = "^(?P<version>[0-9]+\\.[0-9]+)$"
    version_1 = "DNSTRACER version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) - "
  strings:
    $v  = /[0-9]\.[0-9]{1,2}/
    $s1 = "DNSTRACER version" ascii
    $s2 = "Usage: dnstracer [options] [host]" ascii
    $s3 = "(c) Edwin Groothuis - http://www.mavetju.org" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l301_ez_ipupdate {
  meta:
    extends = "ez_ipupdate"
    version = "^(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+[a-z]?[0-9]*)$"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]{1,2}[a-z][0-9]/
    $s1 = "/dyn/ez-ipupdate.php" ascii
    $s2 = "output version information and exit" ascii
    $s3 = "version %s, interface %s, host %s, server %s, service %s" ascii
    $s4 = "%s Version %s" ascii
  condition:
    $v and 3 of ($s*)
}

rule fb_l301_fakeidentd {
  meta:
    extends = "fakeidentd"
    version = "^(?P<version>[0-9]+\\.[0-9]+) \\([0-9]{4}-[0-9]{2}-[0-9]{2}\\)$"
  strings:
    $v  = /[0-9]\.[0-9] \([0-9]{4}-[0-9]{2}-[0-9]{2}\)/
    $s1 = "/var/run/fakeidentd.pid" ascii
    $s2 = "Can not drop all root privileges (%s) !!! %s !!!" ascii
    $s3 = "Can not bind() server socket: %s." ascii
    $s4 = "Can not listen() server socket: %s." ascii
  condition:
    $v and 2 of ($s*)
}