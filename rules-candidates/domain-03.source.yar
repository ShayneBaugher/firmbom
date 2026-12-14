// firmbom YARA rules, lane 03: Automotive: COVESA / GENIVI components
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l03_audiomanager {
  meta:
    name = "AudioManager"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_audiomanager"
  strings:
    $s1 = "The Audiomanager is started" ascii
    $s2 = "The AudioManager ended by throwing the exception" ascii
    $s3 = "CAmSerializer could not create mReturnPipe!" ascii
    $s4 = "CAmWatchdog::startWatchdog could not start watchdog" ascii
    $s5 = "CAmDbusWrapper::CAmDbusWrapper threads init call failed" ascii
    $s6 = "CAmSerializer::receiverCallback could not read pipe!" ascii
    $s7 = "org.genivi.audiomanager" ascii
  condition:
    3 of them
}


rule fb_l03_kuksa_can_provider {
  meta:
    name = "kuksa-can-provider"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l03_kuksa_can_provider"
  strings:
    $s1 = "Error sending {value} to databroker" ascii
    $s2 = "No token path specified. KUKSA.val Databroker must run without authentication!" ascii
    $s3 = "Transformed CAN signal [name: %s, value %s] to VSS data entry [name: %s, value: %s]" ascii
    $s4 = "vss2dbc only allowed for actuators, VSS signal %s is not an actuator!" ascii
    $s5 = "VEHICLEDATABROKER_DAPR_APP_ID" ascii
  condition:
    3 of them
}


rule fb_l03_kuksa_csv_provider {
  meta:
    name = "kuksa-csv-provider"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l03_kuksa_csv_provider"
  strings:
    $s1 = "This provider writes the content of a csv file to a kuksa.val databroker" ascii
    $s2 = "Starting to apply the signals read from %s." ascii
    $s3 = "Error while waiting for %s seconds after updating %s to %s." ascii
  condition:
    2 of them
}


rule fb_l03_node_startup_controller {
  meta:
    name = "node-startup-controller"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_node_startup_controller"
  strings:
    $s1 = "GENIVI Node Startup Controller" ascii
    $s2 = "org.genivi.NodeStartupController1" ascii
    $s3 = "/org/genivi/NodeStartupController1/ShutdownConsumer/0" ascii
    $s4 = "Prioritised LUC types:" ascii
    $s5 = "LUC start groups (ordered):" ascii
    $s6 = "NSM unavailable, starting the LUC unconditionally" ascii
    $s7 = "Trying to remember the same job twice." ascii
    $s8 = "Failed to register apps with the LUC:" ascii
  condition:
    3 of them
}


rule fb_l03_node_state_manager {
  meta:
    name = "node-state-manager"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_node_state_manager"
  strings:
    $s1 = "NSM: Registered session." ascii
    $s2 = "NSM: Failed to register session. Session already exists." ascii
    $s3 = "NSM: Unregistered session." ascii
    $s4 = "NSM: Changed NodeState." ascii
    $s5 = "NSM: Changed BootMode." ascii
    $s6 = "org.genivi.NodeStateManager.LifecycleControl" ascii
  condition:
    3 of them
}
rule fb_l03_persistence_client_library {
  meta:
    name = "persistence-client-library"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_persistence_client_library"
  strings:
    $s1 = "pclInit => Failed to load custom library config table" ascii
    $s2 = "pclInitLibrary - appName invalid" ascii
    $s3 = "pclDeinitLibrary - Err to de-initialize IPC protocol for PCL." ascii
    $s4 = "/etc/pclCustomLibConfigFile.cfg" ascii
    $s5 = "lifecycleSet - PCL_SHUTDOWN_CANCEL -" ascii
  condition:
    3 of them
}


rule fb_l03_persistence_common_object {
  meta:
    name = "persistence-common-object"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_persistence_common_object"
  strings:
    $s1 = "Failed to export PersistenceAdminConsumer interface. Error :" ascii
    $s2 = "Failed to create PersistenceAdminConsumer object." ascii
    $s3 = "DBus PersistenceAdminRequestCompleted call returned output error code :" ascii
    $s4 = "PersistenceCommonIPC Context" ascii
    $s5 = "PersistenceAdminRequest client callback failed with error code :" ascii
  condition:
    3 of them
}


rule fb_l03_vissr {
  meta:
    name = "vissr"
    license = "MPL-2.0"
    origin = "open-source"
    id = "yara:fb_l03_vissr"
  strings:
    $s1 = "Client for up/down-load of files according to VISSv3.0" ascii
    $s2 = "VISSv2-gRPC-client" ascii
    $s3 = "/var/tmp/vissv2/server-feeder-channel.sock" ascii
    $s4 = "github.com/covesa/vissr/utils" ascii
    $s5 = "VehicleVssMapData.json" ascii
  condition:
    3 of them
}

