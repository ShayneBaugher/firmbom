// firmbom YARA rules, lane 116: Wave 1 embedded Linux userspace: net, utils
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l116_at {
  meta:
    id = "yara:fb_l116_at"
    name = "at"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "at version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /at version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Can't open /run/atd.pid to signal atd. No atd running?" ascii
    $s2 = "Cannot create atjob file %.500s" ascii
    $s3 = "Warning: deleting running job" ascii
    $s4 = "refusing to create job destined in the past" ascii
    $s5 = "Can't signal atd (permission denied)" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_dfu_programmer {
  meta:
    id = "yara:fb_l116_dfu_programmer"
    name = "dfu-programmer"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "dfu-programmer (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /dfu-programmer [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Usage: dfu-programmer target[:usb-bus,usb-addr] command [options] [global-options] [file|data]" ascii
    $s2 = "Type 'dfu-programmer --help'    for a list of commands" ascii
    $s3 = "dfu-programmer --targets' to list supported target devices" ascii
    $s4 = "atmel_select_memory_unit 0x%02X dfu_download failed." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_domoticz {
  meta:
    id = "yara:fb_l116_domoticz"
    name = "domoticz"
    license = "GPL-3.0-only"
    origin = "open-source"
  strings:
    $n  = "Domoticz V%s (c)2012-%d GizMoCuz" ascii
    $s1 = "Domoticz is starting up...." ascii
    $s2 = "Domoticz stopped..." ascii
    $s3 = "dzVents: check dzVents wiki (look for 'Using dzVents with Domoticz')" ascii
    $s4 = "Usage: Domoticz -www port" ascii
    $s5 = "-webroot additional web root, useful with proxy servers (for example domoticz)" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l116_dos2unix {
  meta:
    id = "yara:fb_l116_dos2unix"
    name = "dos2unix"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $n  = "DOS2UNIX_LOCALEDIR" ascii
    $s1 = "Skipping UTF-16 file %s, the size of wchar_t is %d bytes." ascii
    $s2 = "Skipping symbolic link %s, target is not a regular file." ascii
    $s3 = "Text %s has been truncated from %d to %d characters in %s to prevent a buffer overflow." ascii
    $s4 = "converting file %s to file %s in Mac format..." ascii
    $s5 = "https://waterlander.net/dos2unix/" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l116_dump1090_mutability {
  meta:
    id = "yara:fb_l116_dump1090_mutability"
    name = "dump1090-mutability"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "dump1090-mutability" ascii
    $s1 = "/usr/share/dump1090-mutability/html" ascii
    $s2 = "Use <dir> as base directory for the internal HTTP server" ascii
    $s3 = "| dump1090 ModeS Receiver     %45s |" ascii
    $s4 = "%u Mode S messages received" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l116_eza {
  meta:
    id = "yara:fb_l116_eza"
    name = "eza"
    license = "MIT"
    origin = "open-source"
    version = "v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\[\\+git\\]"
  strings:
    $v  = /v[0-9]+\.[0-9]+\.[0-9]+ \[\+git\]/
    $s1 = "A modern, maintained replacement for ls" ascii
    $s2 = "https://github.com/eza-community/eza" ascii
    $s3 = "Creating table with columns: eza::output::table" ascii
    $s4 = "EZA_CONFIG_DIR" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_irqbalance {
  meta:
    id = "yara:fb_l116_irqbalance"
    name = "irqbalance"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "irqbalance version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /irqbalance version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "IRQBALANCE_BANNED_CPULIST" ascii
    $s2 = "Prevent irq assignment to these isolated CPUs: %s" ascii
    $s3 = "Irqbalance hasn't been executed under root privileges, thus it won't in fact balance interrupts." ascii
    $s4 = "Load average increasing, re-enabling all cpus for irq balancing" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l116_kadnode {
  meta:
    id = "yara:fb_l116_kadnode"
    name = "kadnode"
    license = "MIT"
    origin = "open-source"
    version = "KadNode v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /KadNode v[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "KadNode is a small decentralized DNS resolver." ascii
    $s2 = "PEERFILE: No peers exported. KadNode needs to run at least 5 minutes." ascii
    $s3 = "Top level domain to be handled by KadNode." ascii
    $s4 = "KAD: Failed to initialize the DHT." ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_lpac {
  meta:
    id = "yara:fb_l116_lpac"
    name = "lpac"
    license = "GPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "LPAC_APDU_PCSC_DRV_IGNORE_NAME" ascii
    $s1 = "LPAC_CUSTOM_ISD_R_AID" ascii
    $s2 = "error: Invalid LPAC_APDU_MBIM_UIM_SLOT" ascii
    $s3 = "Usage: %s [iccid] [new_name]" ascii
    $s4 = "Usage: %s [iccid/aid] [refreshflag]" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l116_mhz {
  meta:
    id = "yara:fb_l116_mhz"
    name = "mhz"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "count=%ld us50=%lld us250=%lld diff=%lld cpu_MHz=%s" ascii
    $s1 = "  lines   number of measurements (one line per measurement). Def: 1" ascii
    $s2 = "  heat    pre-heat time in microseconds. Def: 0" ascii
    $s3 = "  count   calibration value, higher is slower but more accurate. Def: auto" ascii
    $s4 = "  -c      show CPU freq only (in MHz)" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l116_minicom {
  meta:
    id = "yara:fb_l116_minicom"
    name = "minicom"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "Minicom(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Minicom[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Minicom Command Summary" ascii
    $s2 = "Welcome to minicom" ascii
    $s3 = "minicom: cannot open %s: %s" ascii
    $s4 = "Wrong option in environment MINICOM" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_mmc_utils {
  meta:
    id = "yara:fb_l116_mmc_utils"
    name = "mmc-utils"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n  = "mmc-utils bootpart enable 1 0 /dev/mmcblk2" ascii
    $s1 = "mmc-utils bootbus set single_backward retain x8 /dev/mmcblk2" ascii
    $s2 = "Could not write 0x%02x to EXT_CSD[%d] in %s" ascii
    $s3 = "Changing ext_csd[BOOT_BUS_CONDITIONS] from 0x%02x to 0x%02x" ascii
    $s4 = "SECURE_WP_SUPPORT option is only available on devices >= MMC 5.0 %s" ascii
    $s5 = "Programmed total enhanced size %lu KiB cannot exceed max enhanced area %lu KiB %s" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l116_nut_upsd {
  meta:
    id = "yara:fb_l116_nut_upsd"
    name = "nut-upsd"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "networkupstools\\.org/historic/v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/"
  strings:
    $v  = /networkupstools\.org\/historic\/v[0-9]+\.[0-9]+\.[0-9]+\/index/
    $s1 = "NUT data server was built %s" ascii
    $s2 = "Network UPS Tools upsd %s - %s%s%s" ascii
    $s3 = "Fatal error: A previous upsd instance is already running!" ascii
    $s4 = "Adjusting sysmaxconn according to NUT_SYSMAXCONN_LIMIT envvar: %ld" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l116_opendoas {
  meta:
    id = "yara:fb_l116_opendoas"
    name = "opendoas"
    license = "ISC"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "can't combine nopass and persist" ascii
    $s2 = "command not permitted for %s: %s" ascii
    $s3 = "doas is not enabled, %s" ascii
    $s4 = "/run/doas/.tmp-%d" ascii
    $s5 = "/run/doas/%d-%d-%d-%llu-%d" ascii
    $s6 = "doas: executed without argv" ascii
    $s7 = "usage: doas [-Lns] [-C config] [-u user] command [args]" ascii
    $s8 = "failed to set PATH '%s'" ascii
    $s9 = "doas (%.32s@%.32s) password: " ascii
  condition:
    6 of them
}

rule fb_l116_powertop {
  meta:
    id = "yara:fb_l116_powertop"
    name = "powertop"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "PowerTOP version (?P<version>[0-9]+\\.[0-9]+(\\.[0-9]+)?)"
  strings:
    $v  = /PowerTOP version [0-9]+\.[0-9]+/
    $s1 = "PowerTOP outputting using base filename %s" ascii
    $s2 = "PowerTOP %s needs the kernel to support the 'perf' subsystem" ascii
    $s3 = "PowerTOP is out of memory. PowerTOP is Aborting" ascii
    $s4 = "<title>PowerTOP report</title>" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_procs {
  meta:
    id = "yara:fb_l116_procs"
    name = "procs"
    license = "MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+) \\( rev: [0-9a-f]+"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+ \( rev: [0-9a-f]{5,12}, rustc: [0-9.]+/
    $s1 = "https://github.com/dalance/procs#configuration to configure columns" ascii
    $s2 = "https://github.com/dalance/procs#insert-column" ascii
    $s3 = "Color256\" keyword for 8bit color is obsolete. Please see https://github.com/dalance/procs#color-list" ascii
    $s4 = "procs/etc/procs/procs.toml" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l116_rlwrap {
  meta:
    id = "yara:fb_l116_rlwrap"
    name = "rlwrap"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "RLWRAP_FILTERDIR" ascii
    $s1 = "rlwrap appears to do nothing for %s, which asks for" ascii
    $s2 = "Filters don't work very well with multi-line rlwrap!" ascii
    $s3 = "https://github.com/hanslub42/rlwrap" ascii
    $s4 = "('rlwrap -z listing' writes a list of installed filters)" ascii
  condition:
    $n and 2 of ($s*)
}
