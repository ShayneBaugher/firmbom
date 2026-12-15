// firmbom YARA rules, 10x10 lane 0901: wave 9: release versions for detections that report none
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0901_bvi {
  meta:
    extends = "bvi"
    version = "version\\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = /version\x00+[0-9]\.[0-9]\.[0-9]\x00+bvi version %s %s/
    $n  = "/.bvirc" ascii
    $s1 = "Can't change type of terminal from within bvi" ascii
    $s2 = "bvi version %s %s" ascii
    $s3 = "BVIINIT" ascii
  condition:
    $ver and $n and 1 of ($s*)
}


rule fb_l0901_chromaprint {
  meta:
    extends = "chromaprint"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
    version_strings = "$ver"
  strings:
    $ver = /[0-9]\.[0-9]\.[0-9]{1,2}\x00+context can't be NULL/
    $n  = "chromaprint_get_fingerprint" ascii
    $s1 = "chromaprint::AudioProcessor::Resample() -- Resampling overwrote output buffer." ascii
    $s2 = "chromaprint::FingerprintMatcher::Match() -- Fingerprint 1 too long." ascii
    $s3 = "chromaprint::SilenceRemover::Reset() -- Expecting mono audio signal." ascii
  condition:
    $ver and $n and 1 of ($s*)
}


rule fb_l0901_gnome_online_accounts {
  meta:
    extends = "gnome_online_accounts"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
    version_strings = "$ver"
  strings:
    $ver = /[0-9]\.[0-9]{2}\.[0-9]\x00+goa-daemon/
    $n  = "org.gnome.OnlineAccounts" ascii
    $s1 = "goa-daemon version %s starting" ascii
    $s2 = "Error parsing options: %s" ascii
  condition:
    $ver and $n and 1 of ($s*)
}


rule fb_l0901_icoutils_bin {
  meta:
    extends = "icoutils"
    version = "Liljeblad\\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = /Oskar Liljeblad\x00+[0-9]\.[0-9]{1,2}\.[0-9]\x00+(icotool|wrestool)/
    $nm = "icoutils" ascii
    $s1 = "Extract resources from Microsoft Windows(R) binaries." ascii
    $s2 = "invalid index value: %s" ascii
  condition:
    $ver and $nm and 1 of ($s*)
}


rule fb_l0901_icoutils_extresso {
  meta:
    extends = "icoutils"
    version = "\\(icoutils\\) (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = /\(icoutils\) [0-9]+\.[0-9]+\.[0-9]+/
    $n  = "# extresso - Extract and convert resources using resource scripts" ascii
    $s1 = "Usage: extresso [OPTION]... [FILE]..." ascii
    $s2 = "extraction format of icon resources (see icotool)" ascii
  condition:
    $ver and $n and 1 of ($s*)
}


rule fb_l0901_kyotocabinet {
  meta:
    extends = "kyotocabinet"
    version = "Linux\\x00+(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = /Linux\x00+1\.2\.[0-9]{1,2}\x00/
    $n  = "kyotocabinet" ascii
    $s1 = "invalid magic data of WAL message" ascii
    $s2 = "too short WAL message" ascii
    $s3 = "invalid meta data of WAL message" ascii
  condition:
    $ver and $n and 1 of ($s*)
}


rule fb_l0901_mate_applets {
  meta:
    extends = "mate_applets"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00"
    version_strings = "$ver"
  strings:
    $ver = /\x00[0-9]\.[0-9]{2}\.[0-9]\x00+version\x00/
    $n  = "mate_panel_applet_factory_main" ascii
    $s1 = "Shows the state of AccessX features such as latched modifiers" ascii
    $s2 = "There was an error launching the help viewer: %s" ascii
    $s3 = "XKB Extension is not enabled" ascii
  condition:
    $ver and $n and 1 of ($s*)
}


rule fb_l0901_riemann_c_client {
  meta:
    extends = "riemann_c_client"
    version = "riemann-c-client (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $ver = /riemann-c-client [0-9]+\.[0-9]+\.[0-9]+/
    $n  = "riemann_client_version_string" ascii
    $s1 = "message->base.descriptor == &event__descriptor" ascii
    $s2 = "message->base.descriptor == &query__descriptor" ascii
  condition:
    $ver and $n and 1 of ($s*)
}

// END
