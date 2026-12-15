// firmbom YARA rules, 10x10 lane 0501: wave 5: MCU/RTOS components D misses and other ESP-IDF, Zephyr, nRF Connect modules
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l0501_esp_box {
  meta:
    name = "esp-box"
    license = "Apache-2.0"
    origin = "open-source"
    supplier = "Espressif Systems"
    category = "iot"
    requires_version = "false"
  strings:
    $path = "espressif__esp-box/esp-box.c" ascii
    $path5 = "espressif__esp-box/esp-box_idf5.c" ascii
    $f1 = "bsp_display_start_with_config" ascii
    $f2 = "bsp_display_brightness_set" ascii
    $f3 = "bsp_audio_codec_microphone_init" ascii
    $f4 = "bsp_btn_register_callback" ascii
    $m1 = "Setting LCD backlight: %d%%" ascii
    $m2 = "New panel IO failed" ascii
    $m3 = "New panel failed" ascii
  condition:
    ($path or $path5) and 2 of ($f*) and 1 of ($m*)
}


rule fb_l0501_esp_lcd_touch {
  meta:
    name = "esp-lcd-touch"
    license = "Apache-2.0"
    origin = "open-source"
    supplier = "Espressif Systems"
    category = "rtos"
    requires_version = "false"
  strings:
    $path = "espressif__esp_lcd_touch/esp_lcd_touch.c" ascii
    $f1 = "esp_lcd_touch_register_interrupt_callback" ascii
    $f2 = "esp_lcd_touch_get_coordinates" ascii
    $f3 = "esp_lcd_touch_read_data" ascii
    $f4 = "esp_lcd_touch_get_button_state" ascii
    $m1 = "GPIO ISR remove handler failed" ascii
    $m2 = "GPIO ISR disable failed" ascii
    $a1 = "tp->get_xy != NULL" ascii
  condition:
    $path and 2 of ($f*) and ($m1 or $m2 or $a1)
}

rule fb_l0501_esp_lvgl_port {
  meta:
    name = "esp-lvgl-port"
    license = "Apache-2.0"
    origin = "open-source"
    supplier = "Espressif Systems"
    category = "rtos"
    requires_version = "false"
  strings:
    $path = "espressif__esp_lvgl_port/esp_lvgl_port.c" ascii
    $f1 = "lvgl_port_init" ascii
    $f2 = "lvgl_port_add_disp" ascii
    $f3 = "lvgl_port_add_touch" ascii
    $f4 = "lvgl_port_touchpad_read" ascii
    $f5 = "lvgl_port_tick_init" ascii
    $m1 = "Creating LVGL timer filed!" ascii
    $m2 = "Create LVGL task fail!" ascii
    $m3 = "Create LVGL mutex fail!" ascii
    $m4 = "Monochromatic display must using full buffer!" ascii
  condition:
    $path and 2 of ($f*) and 2 of ($m*)
}

