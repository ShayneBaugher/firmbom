// source-tier candidates (off by default): evidenced from upstream source tags only

rule fb_l0203_flashmq {
  meta:
    name = "flashmq"
    license = "OSL-3.0"
    origin = "open-source"
  strings:
    $s1 = "Starting FlashMQ version %s, release build %s." ascii
    $s2 = "Starting FlashMQ version %s, debug build %s." ascii
    $s3 = "Error: FlashMQ was compiled with an OpenSSL without thread support." ascii
    $s4 = "is not valid (here)." ascii
  condition:
    2 of them
}