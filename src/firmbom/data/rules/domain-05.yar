// firmbom YARA rules, lane 05: Automotive: DDS, shared memory and robotics middleware
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l05_cyclonedds {
  meta:
    id = "yara:fb_l05_cyclonedds"
    extends = "cyclonedds"
  strings:
    $n1 = "CYCLONEDDS_URI" ascii
    $s1 = "Reader's topic name will be DDS:Cyclone:%s" ascii
    $s2 = "ddsi_xqos_valid: final validation failed" ascii
    $s3 = "ddsi_udp_create_conn: failed to bind to %s: %s" ascii
    $s4 = "ddsi_tcp_sock_new: failed to create socket: %s" ascii
  condition:
    3 of them
}


rule fb_l05_cyclonedds_cxx {
  meta:
    name = "cyclonedds-cxx"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_cyclonedds_cxx"
  strings:
    $n1 = "libddscxx.so" ascii
    $s1 = "When explicitly provide a config, a specific domain id has to be provided as well." ascii
    $s2 = "Failed to create useful DomainParticipant" ascii
    $s3 = "dds_get_publication_matched_status failed." ascii
    $s4 = "dds_instance_get_key failed." ascii
    $s5 = "Failed to create domain explicitly." ascii
  condition:
    3 of them
}


rule fb_l05_ecal {
  meta:
    name = "ecal"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_ecal"
  strings:
    $n1 = "libecal_core.so" ascii
    $s1 = "Received eCAL 4 traffic" ascii
    $s2 = "Received invalid traffic (eCAL Header missing)" ascii
  condition:
    3 of them
}


rule fb_l05_fastcdr {
  meta:
    name = "fast-cdr"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_fastcdr"
  strings:
    $n1 = "libfastcdr.so" ascii
    $s1 = "Cannot serialize a member identifier equal or greater than 0x10000000" ascii
    $s2 = "Unexpected encoding algorithm received in Cdr::read_encapsulation. XCDRv2 should be selected." ascii
    $s3 = "Cannot encode XCDRv2 LongMemberHeader" ascii
    $s4 = "Cannot encode XCDRv1 ShortMemberHeader when member_id is bigger than 0x3F00" ascii
  condition:
    3 of them
}


rule fb_l05_fastdds {
  meta:
    id = "yara:fb_l05_fastdds"
    extends = "fastdds"
  strings:
    $n1 = "eprosima::fastdds::dds::" ascii
    $s1 = "Unique network flows not supported on writers" ascii
    $s2 = "WRITERQOS: LeaseDuration <= announcement period." ascii
    $s3 = "You need to create a Reader with History before removing any changes" ascii
    $s4 = "Reliable Writer need GUID_t of matched readers" ascii
    $s5 = "Couldn't add matched reader due to resource limits" ascii
  condition:
    3 of them
}


rule fb_l05_iceoryx {
  meta:
    id = "yara:fb_l05_iceoryx"
    extends = "iceoryx"
  strings:
    $n1 = "libiceoryx_posh.so" ascii
    $s1 = "RouDi not found - waiting ..." ascii
    $s2 = "Timeout registering at RouDi. Is RouDi running?" ascii
    $s3 = "Could not send request via RouDi IPC channel interface." ascii
    $s4 = "The following mempools were already added to the mempool handler:" ascii
  condition:
    3 of them
}


rule fb_l05_rcl {
  meta:
    id = "yara:fb_l05_rcl"
    extends = "ros2_rcl"
  strings:
    $n1 = "./src/rcl/client.c" ascii
    $s1 = "./src/rcl/domain_id.c" ascii
    $s2 = "Output nonros_argv pointer is not null. May leak memory." ascii
    $s3 = "Error getting env var 'RCL_DOMAIN_ID_ENV_VAR': %s" ascii
    $s4 = "Event type for publisher not supported" ascii
  condition:
    3 of them
}


rule fb_l05_rcl_action {
  meta:
    id = "yara:fb_l05_rcl_action"
    extends = "ros2_rcl"
  strings:
    $n1 = "librcl_action.so" ascii
    $s1 = "Action client finalized" ascii
    $s2 = "Failed to allocate memory for action name" ascii
    $s3 = "goal_handle attempted invalid transition from state %s with event %s" ascii
    $s4 = "./src/rcl_action/goal_handle.c" ascii
  condition:
    3 of them
}


rule fb_l05_rcl_lifecycle {
  meta:
    id = "yara:fb_l05_rcl_lifecycle"
    extends = "ros2_rcl"
  strings:
    $n1 = "librcl_lifecycle.so" ascii
    $s1 = "./src/com_interface.c" ascii
    $s2 = "Failed to destroy transition_event publisher" ascii
    $s3 = "No transition matching %d found for current state %s" ascii
    $s4 = "Failed to destroy get_transition_graph service" ascii
  condition:
    3 of them
}


rule fb_l05_rcl_logging_interface {
  meta:
    id = "yara:fb_l05_rcl_logging_interface"
    extends = "ros2_rcl"
  strings:
    $n1 = "librcl_logging_interface.so" ascii
    $s1 = "./src/logging_dir.c" ascii
    $s2 = "directory argument must point to null" ascii
    $s3 = "directory argument must not be null" ascii
  condition:
    3 of them
}


rule fb_l05_rcl_logging_spdlog {
  meta:
    id = "yara:fb_l05_rcl_logging_spdlog"
    extends = "ros2_rcl"
  strings:
    $n1 = "librcl_logging_spdlog.so" ascii
    $s1 = "./src/rcl_logging_spdlog.cpp" ascii
    $s2 = "spdlog logging backend doesn't currently support external configuration" ascii
    $s3 = "Failed to create log directory: %s" ascii
    $s4 = "%s/%s_%i_%ld.log" ascii
  condition:
    3 of them
}


rule fb_l05_rcl_yaml_param_parser {
  meta:
    id = "yara:fb_l05_rcl_yaml_param_parser"
    extends = "ros2_rcl"
  strings:
    $n1 = "librcl_yaml_param_parser.so" ascii
    $s1 = "val_array argument is null" ascii
    $s2 = "Error allocating mem" ascii
    $s3 = "Internal error. Crossing array boundary" ascii
    $s4 = "./src/node_params.c" ascii
  condition:
    3 of them
}


rule fb_l05_rclcpp {
  meta:
    id = "yara:fb_l05_rclcpp"
    extends = "ros2_rcl"
  strings:
    $n1 = "librclcpp.so" ascii
    $s1 = "Failed to fini rcl clock." ascii
    $s2 = "rcl context unexpectedly not shutdown during cleanup" ascii
    $s3 = "context destructor was called while still not shutdown" ascii
    $s4 = "Error in destruction of rcl client handle: the Node Handle was destructed too early. You will leak memory" ascii
    $s5 = "unhandled exception in ~Context(): %s" ascii
  condition:
    3 of them
}


rule fb_l05_rclcpp_action {
  meta:
    id = "yara:fb_l05_rclcpp_action"
    extends = "ros2_rcl"
  strings:
    $n1 = "librclcpp_action.so" ascii
    $s1 = "Taking data from action client but no ready event" ascii
    $s2 = "Taking data from action server but no ready event" ascii
    $s3 = "Error in destruction of rcl action client handle: %s" ascii
  condition:
    3 of them
}


rule fb_l05_rclcpp_components {
  meta:
    id = "yara:fb_l05_rclcpp_components"
    extends = "ros2_rcl"
  strings:
    $n1 = "libcomponent_manager.so" ascii
    $s1 = "Removing components from executor" ascii
    $s2 = "Could not find requested resource in ament index" ascii
    $s3 = "class_loader::ClassLoader: Calling onPluginDeletion() for obj ptr = %p." ascii
    $s4 = "Error in destruction of rcl service handle: %s" ascii
  condition:
    3 of them
}


rule fb_l05_rcpputils {
  meta:
    name = "rcpputils"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rcpputils"
  strings:
    $n1 = "librcpputils.so" ascii
    $s1 = "could not format or create the temp directory" ascii
    $s2 = "could not create the parent directory" ascii
    $s3 = "Library path is not defined" ascii
  condition:
    3 of them
}


rule fb_l05_rcutils {
  meta:
    name = "rcutils"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rcutils"
  strings:
    $n1 = "librcutils.so" ascii
    $s1 = "[rcutils|error_handling.c:65] an error string (message, file name, or formatted message) will be truncated" ascii
    $s2 = "rcutils_reallocf(): invalid allocator or allocator function pointers, memory leaked" ascii
    $s3 = "rcutils_set_error_state() given null pointer for error_string, error was not set" ascii
  condition:
    3 of them
}


rule fb_l05_rmw {
  meta:
    name = "rmw"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rmw"
  strings:
    $n1 = "librmw.so" ascii
    $s1 = "topic name must not have a token that starts with a number" ascii
    $s2 = "namespace must not end with a '/', unless only a '/'" ascii
    $s3 = "size is not less than RMW_INET_ADDRSTRLEN" ascii
    $s4 = "size is more than RMW_GID_STORAGE_SIZE" ascii
    $s5 = "topic length should not exceed '255U - 8U'" ascii
  condition:
    3 of them
}


rule fb_l05_rmw_cyclonedds_cpp {
  meta:
    name = "rmw_cyclonedds_cpp"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rmw_cyclonedds_cpp"
  strings:
    $n1 = "librmw_cyclonedds_cpp.so" ascii
    $s1 = "ros discovery info listener thread: failed to create waitset, will shutdown ..." ascii
    $s2 = "ros discovery info listener thread: failed to attach entities to waitset, will shutdown ..." ascii
    $s3 = "ros discovery info listener thread: failed to set reader status masks, will shutdown ..." ascii
    $s4 = "failed to delete writer during error handling" ascii
  condition:
    3 of them
}


rule fb_l05_rmw_fastrtps_cpp {
  meta:
    name = "rmw_fastrtps_cpp"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rmw_fastrtps_cpp"
  strings:
    $n1 = "librmw_fastrtps_cpp.so" ascii
    $s1 = "Failed to destroy participant after function: '__function__' failed." ascii
    $s2 = "Failed to destroy publisher after function: '__function__' failed." ascii
    $s3 = "Failed to destroy subscription after function: '__function__' failed." ascii
  condition:
    3 of them
}


rule fb_l05_rmw_fastrtps_shared_cpp {
  meta:
    name = "rmw_fastrtps_shared_cpp"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rmw_fastrtps_shared_cpp"
  strings:
    $n1 = "librmw_fastrtps_shared_cpp.so" ascii
    $s1 = "__create_participant failed to create participant" ascii
    $s2 = "__create_participant could not create publisher" ascii
    $s3 = "__create_participant failed to allocate CustomParticipantInfo struct" ascii
  condition:
    3 of them
}
rule fb_l05_rmw_zenoh_cpp {
  meta:
    name = "rmw_zenoh_cpp"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rmw_zenoh_cpp"
  strings:
    $n1 = "librmw_zenoh_cpp.so" ascii
    $s1 = "RMW Zenoh is not correctly configured to handle rmw_zenoh_event_type_t [%d]. Report this bug." ascii
    $s2 = "Failed to serialize sequence length" ascii
    $s3 = "Deserialization failure" ascii
    $s4 = "failed to cleanup during error handling: %s" ascii
  condition:
    3 of them
}


rule fb_l05_rosidl_runtime_c {
  meta:
    name = "rosidl_runtime_c"
    license = "Apache-2.0"
    origin = "open-source"
    id = "yara:fb_l05_rosidl_runtime_c"
  strings:
    $n1 = "librosidl_runtime_c.so" ascii
    $s1 = "Unexpected condition: string capacity was zero for allocated data! Exiting." ascii
    $s2 = "Unexpected behavior: string capacity was non-zero for deallocated data! Exiting." ascii
    $s3 = "./src/u16string_functions.c" ascii
  condition:
    3 of them
}

