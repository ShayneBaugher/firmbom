// firmbom YARA rules, lane 311: Wave 3 version depth: release versions for existing signatures (system)
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l311_efitools {
  meta:
    extends = "efitools"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)$"
  strings:
    $v   = /%s [0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,2}/
    $s1  = "/usr/lib/debug/.dwz/aarch64-linux-gnu/efitools.debug" ascii
    $s2  = "Manipulate the UEFI key database via the efivarfs filesystem" ascii
    $s3  = "List the contents of the UEFI signature databases" ascii
    $s4  = "Poke a variable definition into a flash file" ascii
    $s5  = "Take an input X509 certificate (in PEM format) and convert it to an EFI" ascii
    $s6  = "variable %s is not a UEFI secure boot variable" ascii
    $s7  = "Cannot write to %s, wrong filesystem permissions" ascii
    $s8  = "Variable must be one of: " ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l311_gddrescue {
  meta:
    extends = "gddrescue"
    nameless = "true"
    version = "^(?P<version>1\\.[0-9]+)$"
  strings:
    $v   = /1\.[0-9]{1,2}/
    $s1  = "GNU ddrescue is a data recovery tool. It copies data from one file or block" ascii
    $s2  = "ddrescue can't resume a rescue, only reinitiate it. Be careful to not" ascii
    $s3  = "If you reboot, check the device names before restarting ddrescue." ascii
    $s4  = "ddrescue to panic." ascii
    $s5  = "Ddrescue home page: http://www.gnu.org/software/ddrescue/ddrescue.html" ascii
    $s6  = "NOTE: In versions of ddrescue prior to 1.20 the mapfile was called" ascii
    $s7  = "ddrescue.map" ascii
    $s8  = "GNU %s %s" ascii
  condition:
    $v and 5 of ($s*)
}


rule fb_l311_gptfdisk {
  meta:
    extends = "gptfdisk"
    nameless = "true"
    version = "^(?P<version>1\\.0\\.[0-9]+)$"
  strings:
    $v   = /1\.0\.[0-9]{1,2}/
    $s1  = "GPT fdisk (gdisk) version " ascii
    $s2  = "GPT fdisk (sgdisk) version " ascii
    $s3  = "Caution: Found protective or hybrid MBR and corrupt GPT" ascii
    $s4  = "Found valid GPT with protective MBR; using GPT." ascii
    $s5  = "Found invalid GPT and valid MBR; converting MBR to GPT format" ascii
    $s6  = "Found valid GPT with hybrid MBR; using GPT." ascii
    $s7  = "Problem: The CRC for the main GPT header is invalid" ascii
    $s8  = "Creating new GPT entries in memory." ascii
    $s9  = "Warning! Mismatched GPT and MBR partition! MBR partition " ascii
    $s10 = "GPT data structures destroyed! You may now partition the disk using fdisk or" ascii
  condition:
    $v and 6 of ($s*)
}


rule fb_l311_hostname {
  meta:
    extends = "hostname"
    version = "^(?P<version>3\\.[0-9]+)$"
  strings:
    $v   = /3\.[0-9]{1,2}/
    $s1  = "Usage: hostname [-b] {hostname|-F file}         set host name (from file)" ascii
    $s2  = "This command can get or set the host name or the NIS domain name." ascii
    $s3  = "you must be root to change the domain name" ascii
    $s4  = "the specified hostname is invalid" ascii
    $s5  = "%s: Local domain name not set" ascii
    $s6  = "    -b, --boot             set default hostname if none available" ascii
    $s7  = "hostname -V|--version|-h|--help          print info and exit" ascii
  condition:
    $v and 3 of ($s*)
}

