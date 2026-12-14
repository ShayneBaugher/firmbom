// firmbom YARA rules, lane 228: Wave 2 round-1 retries: retry:Automotive: SOME/IP and Adaptive middlew, retry:EVSE and energy: metering and industrial, retry:EVSE: charging protocol stacks (OCPP / I, retry:IoT: messaging protocols and device clou
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l228_aws_crt_cpp {
  meta:
    name = "aws-crt-cpp"
    license = "Apache-2.0"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)-dev\\+"
  strings:
    $v = /[0-9]+\.[0-9]+\.[0-9]+-dev\+[0-9a-f]{8}/
    $n1 = "aws-crt-cpp-byo-crypto-hash" ascii
    $s1 = "Lifecycle event: Connection Success!" ascii
    $s2 = "Failed to publish: the Mqtt5 client or the publish option is invalid." ascii
    $s3 = "Cannot create HttpClientConnectionManager: ConnectionOptions contain invalid TLSOptions." ascii
    $s4 = "Failed to build STS credentials provider - missing required 'Provider' configuration parameter" ascii
  condition:
    $v and 2 of ($s*, $n1)
}
