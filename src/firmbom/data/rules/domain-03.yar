// firmbom YARA rules, lane 03: Automotive: COVESA / GENIVI components
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l03_ankaios {
  meta:
    name = "Ankaios"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l03_ankaios"
  strings:
    $s1 = "Ankaios version mismatch: '" ascii
    $s2 = "(Could not connect to Ankaios server on '" ascii
    $s3 = "The connection to the Ankaios Server was interrupted: '" ascii
  condition:
    2 of them
}


rule fb_l03_dlt_daemon {
  meta:
    extends = "dlt_daemon"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00{1,2}DLT Package Version: "
    id = "yara:fb_l03_dlt_daemon"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,2}DLT Package Version: / ascii
    $s1 = "Usage: dlt-daemon [options]" ascii
    $s2 = "Failed to open ECU Software version file." ascii
    $s3 = "Too long file for ECU Software version info." ascii
    $s4 = "PathToECUSoftwareVersion" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l03_dlt_viewer {
  meta:
    name = "dlt-viewer"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_dlt_viewer"
  strings:
    $s1 = "DLT Viewer - Command line usage" ascii
    $s2 = "DLT Viewer - unnamed project - Version : " ascii
    $s3 = "Mismatch with plugin interface version of DLT Viewer." ascii
    $s4 = "org.genivi.DLT.Plugin.DLTViewerPluginViewerInterface/1.2" ascii
    $s5 = "### Terminate DLT Viewer by option -t" ascii
    $s6 = "/usr/lib/aarch64-linux-gnu/dlt-viewer/plugins" ascii
  condition:
    3 of them
}


rule fb_l03_kuksa_databroker {
  meta:
    name = "kuksa-databroker"
    license = "Apache-2.0"
    origin = "open-source"
    version = "Kuksa\\.Databroker\\.CargoVersion(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    id = "yara:fb_l03_kuksa_databroker"
  strings:
    $v  = /Kuksa\.Databroker\.CargoVersion[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Starting Kuksa Databroker " ascii
    $s2 = "Adding VSS datapoint " ascii
    $s3 = "KUKSA_DATABROKER_METADATA_FILE" ascii
    $s4 = "Providers for the following vss_ids already registered: " ascii
    $s5 = "Could not resolve vss_path of vss_id " ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l03_libdlt {
  meta:
    extends = "dlt_daemon"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00{1,2}DLT Package Version: "
    id = "yara:fb_l03_libdlt"
  strings:
    $v  = /[0-9]+\.[0-9]+\.[0-9]+\x00{1,2}DLT Package Version: / ascii
    $s1 = "DLT Library version check failed! Installed DLT library version is %s.%s - Application using DLT library version %s.%s" ascii
    $s2 = "Connected to DLT daemon (%s)" ascii
    $s3 = "dlt_user_check_library_version" ascii
    $s4 = "dlt_client_get_software_version" ascii
  condition:
    $v and 2 of ($s*)
}

