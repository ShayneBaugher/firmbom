// Libraries inside microcontroller images (no file system, no symbols, rarely a release string). Each rule
// extends a signature of data/signatures/ and rests on what the component itself compiles into every build:
// hand-written port code, its own message strings, its own lookup table. None states a release.

// The FreeRTOS Cortex-M ports switch tasks in a PendSV handler written in assembly (port.c, portasm.s), so
// the instructions are the same from GCC, IAR and Arm Compiler builds: with BASEPRI (or PRIMASK) raised, call
// vTaskSwitchContext, then load the new stack pointer through pxCurrentTCB and its first member. No string
// is needed: this names FreeRTOS in an image that carries none.

// ARMv7-M (Cortex-M3/M4/M7): msr basepri; [dsb; isb; cpsie i]; bl; mov r0,#0; msr basepri; pop;
// ldr r1,[r3]; ldr r0,[r1]; ldmia r0!,{r4-r11[,r14]}; ...; msr psp,r0
rule freertos_port_armv7m {
  meta:
    extends = "freertos"
  strings:
    $switch = { 80 F3 11 88 [0-10] ?? F? ?? (D?|F?) (4F F0 00 00 | 00 20) 80 F3 11 88 (?? BC | BD E8 ?? ??)
                19 68 08 68 B0 E8 (F0 4F | F0 0F) [0-12] 80 F3 09 88 }
  condition:
    $switch
}

// ARMv6-M (Cortex-M0/M0+): cpsid i; bl; cpsie i; pop {r2,r3}; ldr r1,[r2]; ldr r0,[r1]
rule freertos_port_armv6m {
  meta:
    extends = "freertos"
  strings:
    $switch = { 72 B6 ?? F? ?? (D?|F?) 62 B6 0C BC 11 68 08 68 }
    $save = { EF F3 09 80 [0-4] ?? 4B 1A 68 20 38 10 60 }  // mrs r0,psp; ...; subs r0,#32; str r0,[r2]
  condition:
    all of them
}

// ARMv8-M (Cortex-M23/M33, portasm.c): the same call under BASEPRI, then ldr r1,[r2]; ldr r0,[r1];
// ldmia r0!,{r2-r11} (the frame that holds PSPLIM and EXC_RETURN)
rule freertos_port_armv8m {
  meta:
    extends = "freertos"
  strings:
    $switch = { 80 F3 11 88 BF F3 4F 8F BF F3 6F 8F ?? F? ?? (D?|F?) (4F F0 00 00 | 00 20) 80 F3 11 88
                [0-6] 11 68 08 68 B0 E8 (FC 0F | FE 0F) }
  condition:
    $switch
}

// lwIP without a release string: its httpd's server header, its tcpip thread's name, its memory pool names
// (memp_std.h, kept for statistics) and its SNTP client's messages. One alone is quoted by clients and
// scanners of lwIP devices; two kinds together are the stack's own code.
rule lwip_stack {
  meta:
    extends = "lwip"
  strings:
    $httpd1 = "Server: lwIP (http://www.sics.se/~adam/lwip/)"
    $httpd2 = /Server: lwIP\/[0-9]\.[0-9]\.[0-9][^ -~]{0,4}(\x00|\r\n\x00)/
    $thread = "tcpip_thread\x00"
    $pool1 = "TCP_PCB_LISTEN\x00"
    $pool2 = "TCPIP_MSG_INPKT\x00"
    $pool3 = "PBUF_REF/ROM\x00"
    $sntp1 = "sntp_recv: Received Kiss-of-Death"
    $sntp2 = "sntp_dns_found: Failed to resolve server address"
    $sntp3 = "sntp_try_next_server: Sending request to server"
  condition:
    (any of ($httpd*) and ($thread or any of ($pool*) or any of ($sntp*)))
    or ($thread and (2 of ($pool*) or any of ($sntp*)))
    or all of ($pool*)
}

// nanopb's decoder and encoder error texts (pb_decode.c, pb_encode.c; absent only with PB_NO_ERRMSG)
rule nanopb_messages {
  meta:
    extends = "nanopb"
  strings:
    $a1 = "parent stream too short\x00"
    $a2 = "wrong size for fixed count field\x00"
    $a3 = "incorrect fixed length bytes size\x00"
    $a4 = "submsg size changed\x00"
    $b1 = "invalid wire_type\x00"
    $b2 = "end-of-stream\x00"
    $b3 = "zero tag\x00"
    $b4 = "stream full\x00"
    $b5 = "array max size exceeded\x00"
    $b6 = "bytes size exceeded\x00"
    $b7 = "failed to set defaults\x00"
    $b8 = "no malloc support\x00"
  condition:
    any of ($a*) and 4 of them
}

// micro-ecc's API named in the caller's own log texts ("uECC_sign() failed"). A rule, not only markers: in a
// raw image a string often follows code and picks up its last byte ("FuECC_make_key() failed"), which a marker
// bounded on the left does not see. (TinyCrypt's ECC is micro-ecc's code under the same names.)
rule micro_ecc_api {
  meta:
    extends = "micro_ecc"
  strings:
    $a = "uECC_make_key("
    $b = "uECC_sign("
    $c = "uECC_verify("
    $d = "uECC_shared_secret("
  condition:
    2 of them
}

// TivaWare driverlib's crystal frequency table (sysctl.c g_pui32Xtals), 1 MHz to 25 MHz: the four last
// entries (18, 20, 24, 25 MHz) are TM4C's, which StellarisWare's shorter table does not have
rule tivaware_xtal_table {
  meta:
    extends = "tivaware"
  strings:
    $xtals = { 40 42 0F 00 00 20 1C 00 80 84 1E 00 00 80 25 00 99 9E 36 00 00 40 38 00 00 09 3D 00 00 80 3E 00
               00 00 4B 00 40 4B 4C 00 00 20 4E 00 80 8D 5B 00 00 C0 5D 00 00 80 70 00 00 12 7A 00 00 00 7D 00
               80 96 98 00 00 1B B7 00 00 80 BB 00 C0 E8 CE 00 64 7A DA 00 00 24 F4 00 00 00 FA 00 80 A8 12 01
               00 2D 31 01 00 36 6E 01 40 78 7D 01 }
  condition:
    $xtals
}
