// firmbom YARA rules, lane 14: IoT: messaging protocols and device cloud SDKs
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l14_aws_c_auth {
  meta:
    id = "yara:fb_l14_aws_c_auth"
    name = "aws-c-auth"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "aws-c-auth: AWS_AUTH_SIGNING_UNSUPPORTED_ALGORITHM" ascii
    $s1 = "aws-c-auth: AWS_AUTH_SIGNING_MISMATCHED_CONFIGURATION" ascii
    $s2 = "Attempt to sign an http request with an unsupported version of the AWS signing protocol" ascii
  condition:
    2 of them
}


rule fb_l14_aws_c_cal {
  meta:
    id = "yara:fb_l14_aws_c_cal"
    name = "aws-c-cal"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "aws-c-cal: AWS_ERROR_CAL_SIGNATURE_VALIDATION_FAILED" ascii
    $s1 = "Verify on a cryptographic signature failed." ascii
    $s2 = "A key length was used for an algorithm that needs a different key length." ascii
  condition:
    2 of them
}

rule fb_l14_aws_c_common {
  meta:
    id = "yara:fb_l14_aws_c_common"
    name = "aws-c-common"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "aws_common_library_init() must be called before using any functionality in aws-c-common." ascii
    $s1 = "aws-c-common: AWS_ERROR_NO_SPACE, Out of space on disk." ascii
    $s2 = "aws-c-common: AWS_ERROR_OOM, Out of memory." ascii
  condition:
    2 of them
}


rule fb_l14_aws_c_http {
  meta:
    id = "yara:fb_l14_aws_c_http"
    name = "aws-c-http"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "aws-c-http: AWS_ERROR_HTTP_HEADER_NOT_FOUND" ascii
    $s1 = "The specified header was not found" ascii
    $s2 = "Encountered an unknown error." ascii
  condition:
    $n and 1 of ($s*)
}


rule fb_l14_aws_c_io {
  meta:
    id = "yara:fb_l14_aws_c_io"
    name = "aws-c-io"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "aws-c-io: AWS_IO_CHANNEL_UNKNOWN_MESSAGE_TYPE" ascii
    $s1 = "An attempt was made to assign an io handle to an event loop, but the handle was already assigned." ascii
    $s2 = "A channel handler attempted to propagate a read larger than the upstream window" ascii
  condition:
    2 of them
}


rule fb_l14_aws_c_mqtt {
  meta:
    id = "yara:fb_l14_aws_c_mqtt"
    name = "aws-c-mqtt"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "libaws-c-mqtt: AWS_ERROR_MQTT_BUFFER_TOO_BIG" ascii
    $s1 = "Bits marked as reserved in the MQTT spec were incorrectly set." ascii
    $s2 = "Encoded UTF-8 buffers may be no bigger than 65535 bytes." ascii
  condition:
    2 of them
}


rule fb_l14_aws_c_s3 {
  meta:
    id = "yara:fb_l14_aws_c_s3"
    name = "aws-c-s3"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "aws-c-s3: AWS_ERROR_S3_MISSING_CONTENT_RANGE_HEADER" ascii
    $s1 = "Subject for aws-c-s3 logging from an aws_s3_client." ascii
    $s2 = "Response missing required Content-Range header." ascii
  condition:
    2 of them
}


rule fb_l14_azure_c_shared_utility {
  meta:
    id = "yara:fb_l14_azure_c_shared_utility"
    name = "azure-c-shared-utility"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "/deps/azure-c-shared-utility/src/sastoken.c" ascii
    $s1 = "Invalid Parameter to SASToken_Create. handle key: %p, handle scope: %p, handle keyName: %p" ascii
    $s2 = "tlsio_openssl_get_interface_description" ascii
    $s3 = "xlogging_set_log_function" ascii
  condition:
    $n and 1 of ($s*)
}
rule fb_l14_azure_uamqp_c {
  meta:
    id = "yara:fb_l14_azure_uamqp_c"
    name = "azure-uamqp-c"
    license = "MIT"
    origin = "open-source"
  strings:
    $n  = "/project/src/vendor/azure-uamqp-c/src/amqp_management.c" ascii
    $s1 = "amqp_management_set_override_status_description_key_name" ascii
    $s2 = "/project/src/vendor/azure-uamqp-c/src/message_receiver.c" ascii
    $s3 = "/project/src/vendor/azure-uamqp-c/src/message_sender.c" ascii
  condition:
    $n and 1 of ($s*)
}


rule fb_l14_librdkafka {
  meta:
    id = "yara:fb_l14_librdkafka"
    name = "librdkafka"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $n  = "librdkafka.so.1" ascii
    $s1 = "Local: Communication failure with broker" ascii
    $s2 = "Local: Broker transport failure" ascii
    $s3 = "Internal main thread terminating" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l14_nanomsg {
  meta:
    id = "yara:fb_l14_nanomsg"
    name = "nanomsg"
    license = "MIT"
    origin = "open-source"
  strings:
    $s1 = "nanomsg: socket.%s: Error: %s" ascii
    $s2 = "Nanomsg library was terminated" ascii
    $s3 = "pair.sp.nanomsg.org" ascii
    $s4 = "Missing nanomsg Required Headers" ascii
  condition:
    3 of ($s*)
}


rule fb_l14_nats_c {
  meta:
    id = "yara:fb_l14_nats_c"
    name = "nats.c"
    license = "Apache-2.0"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v   = "\"lang\":\"%s\",\"version\":\"%s\",\"protocol\":%d" ascii
    $ver = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $s1  = "natsConn_release" ascii
    $s2  = "natsAsyncCb_PostConnHandler" ascii
    $s3  = "natsBuf_CreateWithBackend" ascii
  condition:
    $v and $ver and 2 of ($s*)
}


rule fb_l14_nng {
  meta:
    extends = "nng"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $ver = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $e1  = "Hunky dory" ascii
    $e2  = "Report this at https://github.com/nanomsg/nng/issues" ascii
    $e3  = "nng_listener_create" ascii
  condition:
    $ver and 2 of ($e*)
}


rule fb_l14_paho_mqttpp {
  meta:
    id = "yara:fb_l14_paho_mqttpp"
    name = "paho.mqtt.cpp"
    license = "EPL-2.0 OR EDL-1.0"
    origin = "open-source"
    version = "Paho MQTT C\\+\\+ \\(mqttpp\\) v\\.? ?(?P<version>[0-9]+\\.[0-9]+(?:\\.[0-9]+)?)"
  strings:
    $v  = /Paho MQTT C\+\+ \(mqttpp\) v\.? ?[0-9]+\.[0-9]+/ ascii
    $s1 = "Can't reconnect before a successful connect" ascii
    $s2 = "4mqtt12async_client" ascii
    $s3 = "Frank Pagliughi" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l14_qpid_proton {
  meta:
    id = "yara:fb_l14_qpid_proton"
    name = "qpid-proton"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n  = "libqpid-proton-core.so.10" ascii
    $s1 = "pn_list_minpush" ascii
    $s2 = "pn_class_inspect" ascii
    $s3 = "pn_string_addf" ascii
    $s4 = "org.apache.qpid.proton.ssl" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l14_rabbitmq_c {
  meta:
    id = "yara:fb_l14_rabbitmq_c"
    name = "rabbitmq-c"
    license = "MIT"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $ver = /\x00[0-9]+\.[0-9]+\.[0-9]+\x00/ ascii
    $n   = "librabbitmq/amqp_mem.c" ascii
    $s1  = "amqp_publisher_confirm_wait" ascii
    $s2  = "amqp_simple_wait_frame_noblock" ascii
    $s3  = "amqp_tcp_socket_set_sockfd" ascii
  condition:
    $ver and $n and 1 of ($s*)
}

