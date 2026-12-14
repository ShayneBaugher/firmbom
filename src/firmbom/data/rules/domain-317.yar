// firmbom YARA rules, lane 317: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l317_xtables_addons {
  meta:
    extends = "xtables_addons"
    version = "xtables-addons-(?P<version>[0-9]+\\.[0-9]+)/extensions"
  strings:
    $v  = /xtables-addons-[0-9]+\.[0-9]+\/extensions\/xt_CHAOS\.c/ ascii
    $s1 = "xt_CHAOS: Error: Cannot use --delude when DELUDE module not available" ascii
    $s2 = "xt_CHAOS: Warning: Could not find or load \"TARPIT\" target" ascii
    $s3 = "Xtables: Network scan slowdown with non-deterministic results" ascii
  condition:
    $v and 2 of ($s*)
}