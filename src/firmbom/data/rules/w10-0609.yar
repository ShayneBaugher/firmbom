// firmbom YARA rules, 10x10 lane 0609: wave 6: industrial/OT, building, energy and automotive stacks
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0609_neuron {
  meta:
    name = "Neuron"
    id = "yara:fb_l0609_neuron"
    license = "LGPL-3.0"
    origin = "open-source"
    upstream = "https://github.com/emqx/neuron"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00+Neuron %s \(%s %s\)/
    $s1 = "neuron start, daemon: %d, version: %s (%s %s)" ascii
    $s2 = "neuron process already running, exit." ascii
    $s3 = "neuron process failed to create neuron manager, exit!" ascii
    $s4 = "node `%s` state set to STOPPED (uid=%u); restart neuron manually" ascii
    $s5 = "If Neuron is still running, stop it first" ascii
  condition:
    $v and 2 of ($s*)
}
