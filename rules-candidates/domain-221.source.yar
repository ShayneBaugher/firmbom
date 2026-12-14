// firmbom YARA rules, lane 221: Wave 2 MCU/RTOS libraries: espidf
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l221_esp_brookesia {
  meta:
    name = "esp-brookesia"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Activate phone(0x%p) stylesheet" ascii
    $s2 = "App(%d) is already running, just resume it" ascii
    $s3 = "All table pages are full, create a new page" ascii
    $s4 = "`LV_USE_SNAPSHOT` is not enabled" ascii
    $s5 = "`ESP_BROOKESIA_SQUARELINE_ENABLE` must be enabled in `esp_brookesia_conf.h`" ascii
  condition:
    3 of them
}

rule fb_l221_spi_nand_flash {
  meta:
    name = "spi_nand_flash"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "[spi_nand_flash]" ascii
    $s2 = "Chip detected via ONFI parameter page: page_size=%u, pages_per_block=%u" ascii
    $s3 = "Entire chip is being erased" ascii
    $s4 = "Erase range exceeds device bounds" ascii
    $s5 = "erase nand flash using block device interface [via dhara]" ascii
    $s6 = "copy nand flash pages (qio)" ascii
  condition:
    3 of them
}

