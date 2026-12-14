// firmbom YARA rules, lane 129: Wave 1 embedded Linux userspace: bsp, core, daemons, devel, test
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l129_acpitool {
  meta:
    id = "yara:fb_l129_acpitool"
    name = "acpitool"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "AcpiTool v(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /AcpiTool v[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Sorry, but no Asus ACPI extensions were found on this system. " ascii
    $s2 = "Forcing the fan of/off is only supported on Toshiba laptops. " ascii
    $s3 = "Changing Asus LCD brightness level is only supported on Asus laptops. " ascii
    $s4 = "Switching the wireless led on/off is only supported on Asus laptops. " ascii
    $s5 = "Function Do_Suspend : unsupported sleep state, fix this" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l129_atftpd {
  meta:
    id = "yara:fb_l129_atftp"
    name = "atftp"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n1 = "atftp-%s (server)" ascii
    $s1 = "Connection from unsupported network address family refused" ascii
    $s2 = "  --no-source-port-checking  : violate RFC, see man page" ascii
    $s3 = "  --mcast-switch-client      : switch client on first timeout, see man page" ascii
    $s4 = "  --prevent-sas              : prevent Sorcerer's Apprentice Syndrome" ascii
    $s5 = "  --mtftp-port <port>        : port mtftp will listen" ascii
  condition:
    $n1 and 2 of ($s*)
}


rule fb_l129_clpeak {
  meta:
    id = "yara:fb_l129_clpeak"
    name = "clpeak"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n  = "clpeak version: " ascii
    $s1 = "  -pn, --platformName name    choose platform name" ascii
    $s2 = "  --kernel-latency            selectively run kernel latency test" ascii
    $s3 = "  --global-bandwidth          selectively run global bandwidth test" ascii
    $s4 = "clpeak_results.xml" ascii
    $s5 = "  -i, --iters                 choose the number of iterations per kernel (default: CPU=10, GPU=30)" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l129_dbus_broker {
  meta:
    id = "yara:fb_l129_dbus_broker"
    name = "dbus-broker"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "dbus-broker" ascii
    $s1 = "Linux D-Bus Message Broker" ascii
    $s2 = "Monitor :1.%llu is being disconnected as it does not support receiving file descriptors it subscribed to." ascii
    $s3 = "Peer :1.%llu is being disconnected as it does not have the resources to receive a reply or unicast signal it expects." ascii
    $s4 = "DBUS_BROKER_RECEIVER_WELL_KNOWN_NAME_%zu=%s" ascii
    $s5 = "%s: the machine ID argument is mandatory" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l129_edac_utils {
  meta:
    id = "yara:fb_l129_edac_utils"
    name = "edac-utils"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n  = "edac-util: No errors to report." ascii
    $s1 = "Valid REPORT types are default, simple, full, ue, ce" ascii
    $s2 = "EDAC drivers are loaded. %u MC%sdetected" ascii
    $s3 = "Unable to get EDAC error totals: %s" ascii
    $s4 = "Unable to create EDAC handle" ascii
    $s5 = "EDAC info unavailable." ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l129_fwts {
  meta:
    id = "yara:fb_l129_fwts"
    name = "fwts"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $n  = "fwts_acpica_init" ascii
    $s1 = "Failure to initialise iasl, aborting." ascii
    $s2 = "Kernel ACPICA driver version: %s, supports ACPI %2.1f" ascii
    $s3 = "Cannot get ACPI version info from /sys/module/acpi/parameters/acpica_version or /proc/acpi/info" ascii
    $s4 = "Determine the compiler used to generate the ACPI AML in the DSDT and SSDT." ascii
    $s5 = "The ACPI method %s exists on the port claimed not connectable by the %s." ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l129_fwupd_daemon {
  meta:
    id = "yara:fb_l129_fwupd"
    name = "fwupd"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "fwupd:fwupd"
  strings:
    $n  = "fwupd %s ready for requests (locale %s)" ascii
    $s1 = "constant FuStructUdevMonitorNetlinkHeader.prefix was not valid, expected 'libudev' and got '%s'" ascii
    $s2 = "asked to quit during a firmware update, ignoring" ascii
    $s3 = "Firmware Update D-Bus Service" ascii
    $s4 = "syscall filtering is configured but not working" ascii
    $s5 = "another service has claimed the dbus name %s" ascii
  condition:
    $n and 2 of ($s*)
}
rule fb_l129_fwupd_efi {
  meta:
    id = "yara:fb_l129_fwupd_efi"
    name = "fwupd-efi"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    version = "fwupd-efi,[0-9],Firmware update daemon,fwupd-efi,(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /fwupd-efi,[0-9],Firmware update daemon,fwupd-efi,[0-9]+\.[0-9]+/ ascii
    $s1 = "../efi/fwupdate.c" ascii
    $s2 = "fwup_check_gop_for_ux_capsule" ascii
    $s3 = "fwup_validate_capsule_size" ascii
    $s4 = "fwupd_debug_efivar_append" ascii
    $s5 = "https://github.com/fwupd/fwupd-efi" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l129_fwupd_lib {
  meta:
    id = "yara:fb_l129_fwupd"
    name = "fwupd"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
    cpe = "fwupd:fwupd"
  strings:
    $s1 = "user agent unsuitable; fwupd version required" ascii
    $s2 = "metadata signature of %s is unchanged, skipping" ascii
    $s3 = "Failed to download due to server limit" ascii
    $s4 = "failed to build FwupdDevice[DeviceAdded]: %s" ascii
    $n1 = "fwupd_client_get_devices_async" ascii
  condition:
    3 of ($s*) and $n1
}


rule fb_l129_glibmm {
  meta:
    id = "yara:fb_l129_glibmm"
    name = "glibmm"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n  = "libglibmm-2.4.so.1" ascii
    $s1 = "glib/glibmm/convert.cc" ascii
    $s2 = "glib/glibmm/iochannel.cc" ascii
    $s3 = "glib/glibmm/date.cc" ascii
    $s4 = "Glib::Date::format_string(): maximum size of strftime buffer exceeded, giving up" ascii
    $s5 = "Glib::IConv::IConv(const std::string&, const std::string&)" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l129_igmpproxy {
  meta:
    id = "yara:fb_l129_igmpproxy"
    name = "igmpproxy"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "igmpproxy (?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v  = /igmpproxy [0-9]+\.[0-9]+/ ascii
    $s1 = "Route activation request from %s for %s is from myself. Ignoring." ascii
    $s2 = "Config: Quick leave mode enabled." ascii
    $s3 = "Config: interface Default as down stream." ascii
    $s4 = "MC-Router API already in use" ascii
    $s5 = "Config: hashtablesize must be between 1 and 536870912 bytes." ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l129_ndctl {
  meta:
    id = "yara:fb_l129_ndctl"
    name = "ndctl"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "ndctl start-scrub [<bus-id> <bus-id2> ... <bus-idN>] [<options>]" ascii
    $s2 = "ndctl activate-firmware[<bus-id> <bus-id2> ... <bus-idN>] [<options>]" ascii
    $s3 = "ndctl create-nfit [<options>]" ascii
    $s4 = "%s: %s: has no devices that support firmware update." ascii
    $s5 = "error waiting for scrub completion: %s" ascii
    $s6 = "Kernel does not support setting an alignment in fsdax mode" ascii
    $s7 = "Legacy / label-less namespaces do not support sub-dividing a region" ascii
  condition:
    3 of ($s*)
}


rule fb_l129_nvme_cli {
  meta:
    id = "yara:fb_l129_nvme_cli"
    name = "nvme-cli"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "nvme-cli/(?P<version>[0-9]+\\.[0-9]+)/plugins"
  strings:
    $v  = /nvme-cli\/[0-9]+\.[0-9]+\/plugins/ ascii
    $s1 = "/etc/nvme/nvme-cli.conf" ascii
    $s2 = "set a libnvme library option (key=value[,key=value,...]);" ascii
    $s3 = "disable 64-bit IOCTL support probing" ascii
    $s4 = "--set-options: failed to set '%s=%s': %s" ascii
    $s5 = "libnvme version %s (git %s)" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l129_pmount {
  meta:
    id = "yara:fb_l129_pmount"
    name = "pmount"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $n  = "are met (see pmount(1) for details). If <label> is given, the mount point" ascii
    $s1 = "  If the mount point does not exist, it will be created." ascii
    $s2 = "  Prevent further pmounts of <device> until it is unlocked again. <pid>" ascii
    $s3 = "blkdid detected ntfs and ntfs-3g was found. Using ntfs-3g" ascii
    $s4 = "Error: could not drop all uid privileges" ascii
    $s5 = "VFAT in a UTF-8 locale: using option utf8" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l129_rasdaemon {
  meta:
    id = "yara:fb_l129_rasdaemon"
    name = "rasdaemon"
    license = "GPL-2.0-only"
    origin = "open-source"
    version = "rasdaemon (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /rasdaemon [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "Threshold of memory Corrected Errors statistics is %lld" ascii
    $s2 = "Threshold of poison page statistics is %lld kB" ascii
    $s3 = "Post-processing MCE's with raw register values" ascii
    $s4 = "Disabled ras:erst from config" ascii
    $s5 = "Kernel doesn't support uptime clock" ascii
    $s6 = "RAS daemon to log the RAS events." ascii
  condition:
    $v and 2 of ($s*)
}
