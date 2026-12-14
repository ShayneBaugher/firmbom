// firmbom YARA rules, lane 110: Wave 1 embedded Linux userspace: misc
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l110_guile {
  meta:
    name = "guile"
    license = "LGPL-3.0-or-later"
    origin = "open-source"
    cpe = "gnu:guile"
    version = "guile-3\\.0-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /\/build\/reproducible-path\/guile-3\.0-[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "guile: fatal: emergency abort to unknown prompt" ascii
    $s2 = "guile: pthread_mutex_lock failed (%d)" ascii
    $s3 = "GUILE_JIT_THRESHOLD" ascii
    $s4 = "/usr/share/guile/site/3.0" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l110_ifupdown {
  meta:
    name = "ifupdown"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "%s version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v = /%s version [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "interface %s already configured" ascii
    $s2 = "this command should be called as ifup, ifdown, or ifquery" ascii
    $s3 = "IFUPDOWN_%s=%s" ascii
    $s4 = "missing required configuration variables for interface" ascii
    $s5 = "/usr/lib/ifupdown:/usr/local/sbin:/usr/local/bin" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l110_librouteros {
  meta:
    name = "librouteros"
    license = "ISC"
    origin = "open-source"
  strings:
    $n = "librouteros.so.0" ascii
    $s1 = "Ignoring misformed word: %s" ascii
    $s2 = "=password=%s" ascii
    $s3 = "=response=00%s" ascii
  condition:
    $n and 2 of ($s1, $s2, $s3)
}


rule fb_l110_libugpio {
  meta:
    name = "libugpio"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libugpio.so.1" ascii
    $s1 = "/sys/class/gpio/gpio%d/active_low" ascii
    $s2 = "/sys/class/gpio/gpio%d/edge" ascii
    $s3 = "ugpio_alterable_direction" ascii
    $s4 = "ugpio_request_one" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libulfius {
  meta:
    name = "libulfius"
    license = "LGPL-2.1-or-later"
    origin = "open-source"
  strings:
    $n = "libulfius.so.2.7" ascii
    $s1 = "Ulfius - Error allocating memory for u_map->keys" ascii
    $s2 = "Ulfius - Error gnutls_x509_crt_import: %s" ascii
    $s3 = "Ulfius - Error ulfius_url_encode for url key %s" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_bh1750 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-bh1750.so.2" ascii
    $s1 = ": bh1750_get_lux() failed" ascii
    $s2 = ": bh1750_power_up() failed" ascii
    $s3 = ": bh1750_power_down() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_bma250e {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-bma250e.so.2" ascii
    $s1 = ": bma250e_devinit() failed" ascii
    $s2 = ": bma250e_update() failed" ascii
    $s3 = ": bma250e_write_reg() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_bmg160 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-bmg160.so.2" ascii
    $s1 = ": bmg160_devinit() failed" ascii
    $s2 = ": bmg160_update() failed" ascii
    $s3 = ": bmg160_write_reg() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_bmm150 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-bmm150.so.2" ascii
    $s1 = ": bmm150_devinit() failed" ascii
    $s2 = ": bmm150_update() failed" ascii
    $s3 = ": bmm150_write_reg() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_bno055 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-bno055.so.2" ascii
    $s1 = ": bno055_update() failed" ascii
    $s2 = ": bno055_read_reg() failed" ascii
    $s3 = ": bno055_write_reg() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_cjq4435 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-cjq4435.so.2" ascii
    $s1 = ": cjq4435_set_period_us() failed" ascii
    $s2 = ": cjq4435_set_period_ms() failed" ascii
    $s3 = ": cjq4435_enable() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_lis2ds12 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-lis2ds12.so.2" ascii
    $s1 = ": lis2ds12_init() failed" ascii
    $s2 = ": lis2ds12_devinit() failed" ascii
    $s3 = ": lis2ds12_update() failed" ascii
  condition:
    $n and 2 of ($s*)
}

rule fb_l110_libupm_lis3dh {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-lis3dh.so.2" ascii
    $s1 = ": lis3dh_init() failed" ascii
    $s2 = ": lis3dh_devinit() failed" ascii
    $s3 = ": lis3dh_enable_axes() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_lsm303agr {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-lsm303agr.so.2" ascii
    $s1 = ": lsm303agr_init() failed" ascii
    $s2 = ": lsm303agr_devinit() failed" ascii
    $s3 = ": lsm303agr_update() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_lsm6dsl {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-lsm6dsl.so.2" ascii
    $s1 = ": lsm6dsl_init() failed" ascii
    $s2 = ": lsm6dsl_devinit() failed" ascii
    $s3 = ": lsm6dsl_update() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_mcp2515 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-mcp2515.so.2" ascii
    $s1 = ": mcp2515_init() failed" ascii
    $s2 = ": mcp2515_reset() failed" ascii
    $s3 = ": mcp2515_set_opmode() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_mma7660 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-mma7660.so.2" ascii
    $s1 = ": mma7660_init() failed" ascii
    $s2 = ": mma7660_write_byte() failed" ascii
    $s3 = ": mma7660_read_byte() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_ms5803 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-ms5803.so.2" ascii
    $s1 = ": ms5803_init() failed" ascii
    $s2 = ": ms5803_update() failed" ascii
    $s3 = ": ms5803_reset() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_rn2903 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-rn2903.so.2" ascii
    $s1 = ": rn2903_init() failed" ascii
    $s2 = ": rn2903_init_tty() failed" ascii
    $s3 = ": rn2903_read() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_sht1x {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-sht1x.so.2" ascii
    $s1 = ": sht1x_init() failed" ascii
    $s2 = ": sht1x_update() failed" ascii
    $s3 = ": sht1x_read_status() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_uartat {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-uartat.so.2" ascii
    $s1 = ": uartat_init() failed" ascii
    $s2 = ": uartat_init_tty() failed" ascii
    $s3 = ": uartat_read() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libupm_urm37 {
  meta:
    id = "yara:fb_l110_libupm"
    name = "libupm"
    license = "MIT"
    origin = "open-source"
  strings:
    $n = "libupm-urm37.so.2" ascii
    $s1 = ": urm37_init() failed" ascii
    $s2 = ": urm37_get_distance() failed" ascii
    $s3 = ": urm37_get_temperature() failed" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_libuwifi {
  meta:
    name = "libuwifi"
    license = "LGPL-3.0-only"
    origin = "open-source"
  strings:
    $n = "./include/uwifi/cc_list.h" ascii
    $s1 = "Setting configured channel %s" ascii
    $s2 = "Set max channel width %s" ascii
    $s3 = "Failed to initialize channels" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_lttng_ust {
  meta:
    name = "lttng-ust"
    license = "LGPL-2.1-only"
    origin = "open-source"
  strings:
    $n = "liblttng-ust.so.1" ascii
    $s1 = "liblttng_ust[%ld/%ld]: remote end closed connection" ascii
    $s2 = "liblttng_ust[%ld/%ld]: incorrect message size: %zd" ascii
    $s3 = "liblttng_ust[%ld/%ld]: Error opening shm %s" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_mailsend {
  meta:
    name = "mailsend"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "mailsend v(?P<version>[0-9]+\\.[0-9]+)(?![a-z0-9])"
  strings:
    $v = /@\(#\) mailsend v[0-9]+\.[0-9]+/ ascii
    $s1 = "Could not connect to SMTP server" ascii
    $s2 = "Expected smtp code 220, got %d" ascii
    $s3 = "Missing SMTP Port with -port" ascii
    $s4 = "Compiled with OpenSSL: %s" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l110_mandoc {
  meta:
    name = "mandoc"
    license = "ISC"
    origin = "open-source"
  strings:
    $n = "mandoc.db~" ascii
    $s1 = "outdated mandoc.db contains bogus %s entry, run makewhatis %s" ascii
    $s2 = "dbm_map(%s): Obsolete format based on SQLite 3" ascii
    $s3 = "No one-line description, using filename" ascii
    $s4 = "treating unknown key \"%s\" as \"any\"" ascii
  condition:
    $n and 2 of ($s*)
}


rule fb_l110_mbusd {
  meta:
    name = "mbusd"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n = "mbusd" ascii
    $s1 = "%s-%s Copyright (C) 2002-2003, 2011, 2013-2020 Victor Antonovich" ascii
    $s2 = "tty: trying to open %s (speed %d mode %s)" ascii
    $s3 = "conn[%s]: broadcast request sent" ascii
    $s4 = "Usage: %s [-h] [-d] [-L logfile] [-v level] [-c cfgfile]" ascii
  condition:
    $n and 2 of ($s*)
}

