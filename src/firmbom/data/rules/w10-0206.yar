// firmbom YARA rules, 10x10 lane 0206: wave 2: Android/Java/.NET/JS libraries inside apps, APKs, jars and firmware web UIs
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0206_plcrashreporter {
  meta:
    name = "PLCrashReporter"
    license = "MIT"
    origin = "open-source"
    cpe = "plausiblelabs:plcrashreporter"
    description = "PLCrashReporter crash reporting framework (Mach-O static library, iOS/macOS/tvOS)"
  strings:
    $s1 = "PLCrashReporterErrorDomain" ascii
    $m1 = "[PLCrashReporter] Warning -- bundle version unavailable" ascii
    $m2 = "Crash report is missing System Information OS version field" ascii
    $m3 = "Could not decode unsupported crash report version: %d" ascii
    $m4 = "Crash report is missing Application Information app version field" ascii
  condition:
    $s1 and 2 of ($m*)
}
