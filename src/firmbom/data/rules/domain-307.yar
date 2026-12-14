// firmbom YARA rules, lane 307: Wave 3 version depth: release versions for existing signatures (network, security)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l307_apg_bfm {
  meta:
    id = "yara:fb_l307_apg_bfm"
    extends = "apg"
    version = "management program[^0-9A-Za-z]{0,8}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /APG Bloom filter management program\x00{1,8}[0-9]\.[0-9]\.[0-9]\x00{1,4}\x0aversion %s/
    $s1 = "** APGBFM: Bloom-filter information **" ascii
    $s2 = "apgbfm   -i filter" ascii
  condition:
    $v and 1 of ($s*)
}
rule fb_l307_auditd {
  meta:
    id = "yara:fb_l307_auditd"
    extends = "audit"
    version = "(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)[^0-9A-Za-z]{0,6}(?:audit version|op=start ver)"
  strings:
    $v  = /[0-9]\.[0-9](\.[0-9])?\x00{1,8}(audit version = %s|op=start ver=%s format=%s kernel)/
    $s1 = "Init complete, auditd %s listening for events (startup state %s)" ascii
    $s2 = "auditd queue full reporting limit reached - ending dropped event notifications" ascii
    $s3 = "Auditd is suspending event passing to plugins due to overflowing its queue." ascii
    $s4 = "/etc/audit/auditd.conf" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_ccrypt {
  meta:
    id = "yara:fb_l307_ccrypt"
    extends = "ccrypt"
    version = "ccguess (?P<version>[0-9]+\\.[0-9]+)\\. Search for ccrypt"
  strings:
    $v  = /ccguess [0-9]+\.[0-9]+\. Search for ccrypt encryption keys\./
    $s1 = "Search for ccrypt encryption keys." ascii
    $s2 = "Secure encryption and decryption of files and streams." ascii
    $s3 = "Copyright (C) 2000-2018 Peter Selinger." ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l307_fwknop {
  meta:
    id = "yara:fb_l307_fwknop"
    extends = "fwknop"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9A-Za-z]{0,12}%s server version"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]{1,2}\x00{1,4}\x0a%s server version %s\x0a%s - http:\/\/www\.cipherdyne\.org\/fwknop\// 
    $s1 = "[*] An instance of fwknopd is already running: (PID=%i)." ascii
    $s2 = "[*] fwknopd not compiled with libfiu support" ascii
    $s3 = "Current fwknopd config settings:" ascii
    $s4 = "Shutting Down fwknopd." ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_gsasl {
  meta:
    id = "yara:fb_l307_gsasl"
    extends = "gsasl"
    version = "provided\\.[^A-Za-z]{0,6}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Authentication failed because a tls-exporter channel binding was not provided\.\x00{1,3}[0-9]\.[0-9]\.[0-9]\x00/
    $s1 = "Libgsasl unknown error" ascii
    $s2 = "SASL mechanism called too many times" ascii
    $s3 = "Could not prepare internationalized (non-ASCII) string." ascii
    $s4 = "Authentication failed because the anonymous token was not provided." ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_haveged {
  meta:
    id = "yara:fb_l307_haveged"
    extends = "haveged"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9A-Za-z]{1,12}version conflict"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]{1,2}\x00{1,3}version conflict %s!=%s/
    $s1 = "Couldn't initialize HAVEGE rng %d" ascii
    $s2 = "%s: please check if there is another instance of haveged running" ascii
    $s3 = "Send a command mode to an already running haveged" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_ima_evm_utils_evmctl {
  meta:
    id = "yara:fb_l307_ima_evm_utils_evmctl"
    extends = "ima_evm_utils"
    version = "(?P<version>[0-9]+\\.[0-9]+)[^0-9A-Za-z]{0,12}evmctl"
  strings:
    $v  = /[0-9]\.[0-9]\x00{1,8}evmctl %s/
    $s1 = "Setting IMA hash xattr failed: %s (errno: %s)" ascii
    $s2 = "Setting EVM hmac xattr failed: %s (errno: %s)" ascii
    $s3 = "Reading the TPM 1.2 event log (%s)" ascii
    $s4 = "Recursively remove IMA/EVM xattrs." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l307_libotr {
  meta:
    id = "yara:fb_l307_libotr"
    extends = "libotr"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9A-Za-z]{0,6}\\?OTR%s"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00{1,4}\?OTR%s\x0a<b>%s<\/b> has requested an <a href=/
    $s1 = "If you are using Pidgin in Debian or Ubuntu,install the pidgin-otr package." ascii
    $s2 = "# WARNING! You shouldn't copy this file to another computer. It is unnecessary and can cause problems." ascii
    $s3 = "libotr.so.5" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_libtpms {
  meta:
    id = "yara:fb_l307_libtpms"
    extends = "libtpms"
    version = "\"name\":\"libtpms\",\"version\":\"(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-"
  strings:
    $v  = /"name":"libtpms","version":"[0-9.]+-[0-9]+"/
    $s1 = "libtpms/tpm2: Could not read NVChip file: %s" ascii
    $s2 = "libtpms/tpm2: Entering failure mode; code: %d, location: %s line %d" ascii
    $s3 = "libtpms: Could not allocate %u bytes." ascii
  condition:
    2 of them
}

rule fb_l307_oath_toolkit {
  meta:
    id = "yara:fb_l307_oath_toolkit"
    extends = "oath_toolkit"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9A-Za-z]{0,4}OATH Toolkit %s/%s"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]{1,2}[\x00\x0a]{1,3}OATH Toolkit %s\/%s/
    $s1 = "liboath initialization failed: %s" ascii
    $s2 = "      --hotp                    use event-based HOTP mode  (default=on)" ascii
    $s3 = "https://www.nongnu.org/oath-toolkit/" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_openwrt_urngd {
  meta:
    id = "yara:fb_l307_openwrt_urngd"
    extends = "openwrt_urngd"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9A-Za-z]{0,4}v%s started"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00v%s started\.\x0a/
    $s1 = "injected %zub of entropy, less then %zub expected" ascii
    $s2 = "/dev/random open failed: %s" ascii
    $s3 = "jent-rng alloc failed" ascii
    $s4 = "urngd" ascii
  condition:
    $v and 1 of ($s*)
}


rule fb_l307_passwdqc_pwqcheck {
  meta:
    id = "yara:fb_l307_passwdqc_pwqcheck"
    extends = "passwdqc"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)[^0-9A-Za-z]{0,6}pwqcheck version"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00{1,4}pwqcheck version %s/
    $s1 = "load config FILE in passwdqc.conf format;" ascii
    $s2 = "libpasswdqc.so.1" ascii
    $s3 = "passwdqc_params_parse" ascii
  condition:
    $v and 1 of ($s*)
}

rule fb_l307_pcsc_tools {
  meta:
    id = "yara:fb_l307_pcsc_tools"
    extends = "pcsc_tools"
    version = "PC/SC device scanner[^0-9A-Za-z]{1,8}(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /PC\/SC device scanner\x00{1,4}[0-9]\.[0-9]\.[0-9]\x00{1,4}V %s \(c\) 2001-20[0-9][0-9], Ludovic Rousseau/
    $s1 = "  -V : print version number" ascii
    $s2 = "-t secs : quit after secs seconds" ascii
    $s3 = "pcsc_stringify_error" ascii
  condition:
    $v and 1 of ($s*)
}
