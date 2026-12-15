// firmbom YARA rules, lane 122: Wave 1 embedded Linux userspace: extended, libs
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l122_codec2 {
  meta:
    id = "yara:fb_l122_codec2"
    name = "Codec 2"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $n1 = "./LPCNet/src/codec2_pitch.c" ascii
    $s1 = "./LPCNet/src/from_codec2/nlp.c" ascii
    $s2 = "./LPCNet/src/from_codec2/kiss_fftr.c" ascii
    $s3 = "error opening codebook file: %s" ascii
    $s4 = "error opening machine learning Codec 2 model file: %s" ascii
    $s5 = "ofdm->sync_start = %s" ascii
    $s6 = "error opening machine learning feature file: %s" ascii
  condition:
    $n1 and 3 of ($s*)
}

rule fb_l122_dtndht {
  meta:
    id = "yara:fb_l122_dtndht"
    name = "dtndht"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "libdtndht-0.2.so.1" ascii
    $s1 = "e1:q3:dtn1:t%d:" ascii
    $s2 = "Get_peers with no info_hash" ascii
    $s3 = "Announce_peer with wrong token" ascii
    $s4 = "Announce_peer with forbidden port number" ascii
    $s5 = "wrong bind interface: IPv4" ascii
  condition:
    $n1 and 3 of ($s*)
}

rule fb_l122_gmime {
  meta:
    id = "yara:fb_l122_gmime"
    name = "GMime"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $n1 = "libgmime-3.0.so.0" ascii
    $s1 = "gmime-filter-enriched.c" ascii
    $s2 = "gmime-application-pkcs7-mime.c" ascii
    $s3 = "GMIME_IS_AUTOCRYPT_HEADER (ah)" ascii
    $s4 = "GMIME_IS_FILTER_OPENPGP (openpgp)" ascii
    $s5 = "GMIME_IS_FILTER_YENC (yenc)" ascii
    $s6 = "addr=%s; %skeydata=" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_gnuplot {
  meta:
    id = "yara:fb_l122_gnuplot"
    name = "gnuplot"
    license = "gnuplot"
    origin = "open-source"
  strings:
    $n1 = "gnuplot home:     http://www.gnuplot.info" ascii
    $n2 = "/usr/share/gnuplot/gnuplot.gih" ascii
    $s1 = "Gnuplot exiting abnormally. Trying to execute exit handlers anyway." ascii
    $s2 = "this copy of gnuplot has no mouse support" ascii
    $s3 = "This version of gnuplot understands the following binary file types:" ascii
    $s4 = "Damaged EDF header of %s: not multiple of 512 B." ascii
    $s5 = "# Produced by gnuplot version %s" ascii
    $s6 = "gnuplot %s patchlevel %s" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_google_authenticator_cli {
  meta:
    id = "yara:fb_l122_google_authenticator"
    name = "google-authenticator-libpam"
    license = "Apache-2.0"
    origin = "open-source"
    version = "google-authenticator (?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /google-authenticator [0-9]+\.[0-9]+/ ascii
    $s1 = "Generated URL would be unreasonably large." ascii
    $s2 = " -c, --counter-based            Set up counter-based (HOTP) verification" ascii
    $s3 = " -e, --emergency-codes=N        Number of emergency codes to generate" ascii
    $s4 = "Reuse of tokens is not a meaningful parameter in counter-based mode" ascii
    $s5 = "Duplicate -d and/or -D option detected" ascii
    $s6 = "Failed to parse command line" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l122_google_authenticator_lib {
  meta:
    id = "yara:fb_l122_google_authenticator"
    name = "google-authenticator-libpam"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "pam_google_authenticator.so" ascii
    $s1 = "Trying to reuse a previously used time-based code" ascii
    $s2 = "Dummy password supplied by PAM. Did OpenSSH 'PermitRootLogin <anything but yes>'" ascii
    $s3 = "Too many concurrent login attempts" ascii
    $s4 = "Could not find a valid BASE32 encoded secret in" ascii
    $s5 = "No secret configured for user %s, asking for code anyway." ascii
    $s6 = "Accepted google_authenticator for %s" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}


rule fb_l122_ibrcommon {
  meta:
    id = "yara:fb_l122_ibrcommon"
    name = "ibrcommon"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $n1 = "libibrcommon-1.0.so.1" ascii
    $s1 = "<tcpstream> send() timed out" ascii
    $s2 = "queue function error in " ascii
    $s3 = "IBR-DTN/" ascii
    $s4 = "TmpFileBLOB::open" ascii
    $s5 = "Peer certificate could not be verified. Error: " ascii
  condition:
    $n1 and 3 of ($s*)
}

rule fb_l122_ivykis {
  meta:
    id = "yara:fb_l122_ivykis"
    name = "ivykis"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $n1 = "libivykis.so.0" ascii
    $s1 = "iv_task_register: called with task still on a list" ascii
    $s2 = "iv_timer_register: called with timer still on the heap" ascii
    $s3 = "iv_fd_register: called with invalid fd %d" ascii
    $s4 = "iv_popen_child: got error %d[%s] opening /dev/null" ascii
    $s5 = "iv_thread: pthr_create for [%s] failed with error %d[%s]" ascii
    $s6 = "iv_init: can't find suitable event dispatcher" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_libbladerf {
  meta:
    id = "yara:fb_l122_libbladerf"
    name = "bladeRF"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $n1 = "libbladeRF.so.2" ascii
    $s1 = "[DEBUG @ host/libraries/libbladeRF/src/driver/fx3_fw.c:249] FX3 firmware does have 'CY' marker." ascii
    $s2 = "Flash verification failed at byte %llu. Read %02x, expected %02x" ascii
    $s3 = "Sample rate requires r > 32" ascii
    $s4 = "FPGA v%u.%u.%u was detected. Firmware v%u.%u.%u requires FPGA v%u.%u.%u or later." ascii
    $s5 = "AGC commands for FPGA v%u.%u.%u are incompatible with this version of libbladeRF." ascii
  condition:
    $n1 and 3 of ($s*)
}

rule fb_l122_libbtbb {
  meta:
    id = "yara:fb_l122_libbtbb"
    name = "libbtbb"
    license = "GPL-2.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "Packet decoded with clock 0x%02x (rv=%d)" ascii
    $s2 = "Correct CRC! UAP = 0x%x found after %d total packets." ascii
    $s3 = "Correct CRC! CLK6 = 0x%x found after %d total packets." ascii
    $s4 = "UAP = 0x%x found after %d total packets." ascii
    $s5 = "CLK6 = 0x%x found after %d total packets." ascii
    $s6 = "clock offset = %d." ascii
    $s7 = "%s: max_ac_errors out of range" ascii
    $s8 = "  payload length: %d" ascii
    $s9 = "Failed to decode packet" ascii
  condition:
    5 of ($s*)
}

rule fb_l122_libdiscid {
  meta:
    id = "yara:fb_l122_libdiscid"
    name = "libdiscid"
    license = "LGPL-2.1"
    origin = "open-source"
    version = "libdiscid (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /libdiscid [0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "http://musicbrainz.org/cdtoc/attach" ascii
    $s2 = "http://musicbrainz.org/ws/1/release" ascii
    $s3 = "no actual audio tracks on disc: CDROM or DVD?" ascii
    $s4 = "Warning: Unable to read the disc's media catalog number." ascii
    $s5 = "cannot open device `%s'" ascii
  condition:
    $v and 2 of ($s*)
}
rule fb_l122_libelf {
  meta:
    id = "yara:fb_l122_libelf"
    name = "elfutils libelf"
    license = "GPL-3.0"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "invalid `Elf' handle" ascii
    $s2 = "invalid ELF file data" ascii
    $s3 = "ELF version not set" ascii
    $s4 = "parent->kind == ELF_K_AR" ascii
    $s5 = "elf->fildes != -1" ascii
    $s6 = "elf->state.elf.scnincr > 0" ascii
    $s7 = "(scn->flags & ELF_F_DIRTY) == 0" ascii
    $s8 = "sizeof (GElf_Move) == sizeof (Elf32_Move)" ascii
    $s9 = "-elf_getaroff.c" ascii
  condition:
    5 of ($s*)
}

rule fb_l122_libevhtp {
  meta:
    id = "yara:fb_l122_libevhtp"
    name = "libevhtp"
    license = "BSD-3-Clause"
    origin = "open-source"
    version = "libevhtp-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)/"
  strings:
    $v  = /libevhtp-[0-9]+\.[0-9]+\.[0-9]+\/evhtp\.c/ ascii
    $n1 = "libevhtp.so.1" ascii
    $s1 = "ECDH initialization failed for curve %s" ascii
    $s2 = "ECDH initialization failed: unknown curve %s" ascii
    $s3 = "DH initialization failed: unable to open file %s" ascii
    $s4 = "DH initialization failed: unable to parse file %s" ascii
  condition:
    ($v or $n1) and 2 of ($s*)
}

rule fb_l122_libfido2 {
  meta:
    id = "yara:fb_l122_libfido2"
    name = "libfido2"
    license = "BSD-2-Clause"
    origin = "open-source"
  strings:
    $n1 = "libfido2.so.1" ascii
    $s1 = "%s: fido_check_rp_id" ascii
    $s2 = "%s: fido_get_signed_hash" ascii
    $s3 = "%s: decrypt_hmac_secrets" ascii
    $s4 = "%s: bio_parse_enroll_status" ascii
    $s5 = "%s: fido_dev_get_uv_token" ascii
    $s6 = "%s: authdata_ext=0x%x != ext=0x%x" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_libgme {
  meta:
    id = "yara:fb_l122_libgme"
    name = "game-music-emu"
    license = "LGPL-2.1"
    origin = "open-source"
    version = "game-music-emu-(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
    version_strings = "$ver"
  strings:
    $n1 = "./gme/Music_Emu.cpp" ascii
    $ver = /game-music-emu-[0-9]+\.[0-9]+\.[0-9]+/ ascii
    $s1 = "./gme/Gme_File.cpp" ascii
    $s2 = "./gme/M3u_Playlist.cpp" ascii
    $s3 = "Use full emulator for playback" ascii
    $s4 = "Wrong file type for this emulator" ascii
    $s5 = "unsupported for this emulator type" ascii
    $s6 = "./gme/Classic_Emu.cpp" ascii
  condition:
    $n1 and 3 of ($s*) and ($ver or true)
}

rule fb_l122_libpciaccess {
  meta:
    id = "yara:fb_l122_libpciaccess"
    name = "libpciaccess"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "libpciaccess.so.0" ascii
    $s1 = "Unknown cap 0x%02x @ 0x%02x" ascii
    $s2 = "target PCI:%04x:%02x:%02x.%x" ascii
    $s3 = "/dev/vga_arbiter" ascii
    $s4 = "/usr/share/misc/pci.ids" ascii
    $s5 = "/sys/class/pci_bus/%04x:%02x/legacy_mem" ascii
    $s6 = "%s/%04x:%02x:%02x.%1u/resource%u_wc" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_libsensors {
  meta:
    extends = "lm_sensors"
  strings:
    $n1 = "libsensors.so.5" ascii
    $s1 = "/etc/sensors3.conf" ascii
    $s2 = "/etc/sensors.d" ascii
    $s3 = "%s: No sensors at %s." ascii
    $s4 = "%s: Not a sysfs mount." ascii
    $s5 = "%s-isa-%04x" ascii
    $s6 = "%s-i2c-%hd-%02x" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}


rule fb_l122_libsixel {
  meta:
    id = "yara:fb_l122_libsixel"
    name = "libsixel"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "sixel_allocator_new: fn_malloc() failed." ascii
    $s2 = "sixel_chunk_from_file: wait_file() failed." ascii
    $s3 = "sixel_decoder_decode: fopen() failed." ascii
    $s4 = "sixel_dither_new: palette colors must be more than 0" ascii
    $s5 = "sixel_frame_init: given width parameter is too huge." ascii
    $s6 = "sixel_encoder_output_without_macro: sixel_helper_compute_depth(%08x) failed." ascii
    $s7 = "sixel_prepare_builtin_palette: sixel_dither_get() failed." ascii
    $s8 = "load_image_callback: sixel_write_callback() failed." ascii
    $s9 = "sixel_parse_x_colorspec: sixel_allocator_malloc() failed." ascii
  condition:
    5 of ($s*)
}

rule fb_l122_libtirpc {
  meta:
    id = "yara:fb_l122_libtirpc"
    name = "libtirpc"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $n1 = "libtirpc" ascii
    $s1 = "/etc/bindresvport.blacklist" ascii
    $s2 = "rpc_broadcast_exp: sendto failed: errno %d" ascii
    $s3 = "Netconfig database has invalid format" ascii
    $s4 = "Netid not found in netconfig database" ascii
    $s5 = "clnt_bcast: Cannot receive reply to broadcast" ascii
    $s6 = "svc_tli_create: invalid netconfig" ascii
  condition:
    $n1 and 3 of ($s*)
}


rule fb_l122_libutp {
  meta:
    id = "yara:fb_l122_libutp"
    name = "libutp"
    license = "MIT"
    origin = "open-source"
    nameless = "true"
  strings:
    $s1 = "UTP_Connect conn_seed:%u packet_size:%u (B) target_delay:%u (ms) delay_history:%u delay_base_history:%u (minutes)" ascii
    $s2 = "MTU [PROBE-TIMEOUT] floor:%d ceiling:%d current:%d" ascii
    $s3 = "MTU [DUPACK] floor:%d ceiling:%d current:%d" ascii
    $s4 = "MTU [ICMP] floor:%d ceiling:%d current:%d" ascii
    $s5 = "Packet timeout. Resend. seq_nr:%u. timeout:%u max_window:%u cur_window_packets:%d" ascii
    $s6 = "Packet %u lost. Resending" ascii
    $s7 = "MTU [RESET] floor:%d ceiling:%d current:%d" ascii
    $s8 = "MTU [PROBE] floor:%d ceiling:%d current:%d" ascii
  condition:
    5 of ($s*)
}

rule fb_l122_libwacom {
  meta:
    id = "yara:fb_l122_libwacom"
    name = "libwacom"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "libwacom.so.9" ascii
    $n2 = "/usr/share/libwacom" ascii
    $s1 = "Tablet '%s' has touch switch but no touch tool. This is impossible" ascii
    $s2 = "Ignoring invalid .tablet file %s" ascii
    $s3 = "Unrecognized integration flag '%s', ignoring flag" ascii
    $s4 = "Zero tablet or stylus files found in datadirs" ascii
    $s5 = "Device '%s' is not a tablet" ascii
    $s6 = "Layout '%s' contains path separators, ignoring" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_llhttp {
  meta:
    id = "yara:fb_l122_llhttp"
    name = "llhttp"
    license = "MIT"
    origin = "open-source"
  strings:
    $n1 = "libllhttp.so.9.5" ascii
    $s1 = "Span callback error in on_protocol" ascii
    $s2 = "`on_protocol_complete` callback error" ascii
    $s3 = "Pause on CONNECT/Upgrade" ascii
    $s4 = "Pause on PRI/Upgrade" ascii
    $s5 = "Span callback error in on_chunk_extension_name" ascii
    $s6 = "Request has invalid `Transfer-Encoding`" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_openpgm {
  meta:
    id = "yara:fb_l122_openpgm"
    name = "openpgm"
    license = "LGPL-2.1"
    origin = "open-source"
  strings:
    $n1 = "libpgm-5.3.so.0" ascii
    $n2 = "OpenPGM %d.%d.%d%s%s%s %s %s %s %s" ascii
    $s1 = "PGM packet checksum mismatch, reported 0x%x whilst calculated 0x%x." ascii
    $s2 = "PGM checksum missing whilst mandatory for %cDATA packets." ascii
    $s3 = "UDP payload too small for PGM packet at %u bytes, expecting at least %zu bytes." ascii
    $s4 = "Unsupported time stamp function: PGM_TIMER=%s" ascii
    $s5 = "Not configured for IPv6 network name support, %s%s%s is an IPv6 network name." ascii
    $s6 = "Network name resolves to non-internet protocol address family %s%s%s" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}

rule fb_l122_tevent {
  meta:
    id = "yara:fb_l122_tevent"
    name = "tevent"
    license = "LGPL-3.0"
    origin = "open-source"
  strings:
    $n1 = "libtevent.so.0" ascii
    $s1 = "tevent: Violation of nesting hook rules" ascii
    $s2 = "tevent_loop_once() nesting at %s" ascii
    $s3 = "tevent_common_loop_wait() out of events" ascii
    $s4 = "tevent_common_context_destructor() active on wrapper" ascii
    $s5 = "Schedule immediate event \"%s\": %p" ascii
    $s6 = "tevent_loop_allow_nesting() with wrapper" ascii
  condition:
    1 of ($n*) and 3 of ($s*)
}
