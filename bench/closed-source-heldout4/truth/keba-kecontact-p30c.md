# Ground truth: keba-kecontact-p30c

- Product: KEBA KeContact P30 a-/b-/c-/e-series wallbox (EV charger), PDC main controller firmware 3.11.84 (TI Tiva TM4C129 class, ARM Cortex-M4F, bare metal FreeRTOS)
- Layout: KeContact P30 3.11.84.zip (public KEBA dataspace share) holds PDF guides/release notes plus two identical copies of the firmware: KEBA_P30_USB_3.11.84/firmware.bin (USB update, with firmware.chk and firmware.txt) and KEBA_P30_ETH_3.11.84/kec_pdc-v3.11.84.bin (Ethernet update, with KEBA's e2flash*.exe Windows flash tools and p30flash.cmd). firmware.bin (411510 bytes) is a raw, unencrypted Cortex-M flash image linked at address 0: vector table at 0x0 (initial SP 0x20036dc0, reset 0x6978d), KEBA header 0xceba1234 + 'KEBA P30 v 3.11.84 (260302-08234' at 0x280, Thumb-2 code with 6.3-6.8 bit/byte entropy, an lwIP httpd file system (fsdata: status.shtml, log.shtml, index.html, styles.css, GIFs) near 0x5a5b8-0x5f7c7, and the build id '@(#)KEBA P30 v 3.11.84 (260302-082343) (c)KEBA All rights reserved' at 0x60078. Offsets below are file offsets into firmware.bin.
- Download: https://dataspace.keba.com/public/download-shares/JguHHJ8DV2C9d9QBzs8qRwRri1s5uHJ6 (KeContact P30 3.11.84.zip, 2732635 bytes, SHA-256 d23abb0e6076fe7a476655b6b55bf0a1a57f6f329d3de51def35525d7fdf6417)
- Scan target: firmware.bin (411510 bytes) from the zip; no file system, so files are given as firmware.bin#offset
- Not listed: a software AES (S-box 0x5edd6, inverse S-box 0x5ecd6, Rcon 0x60784), a software SHA-256 (K table 0x5eed8, H0 0x60670; log text 'Software SHA256', 'Running Cryptor test without HW support'), CRC-32/CRC-16(0xA001)/CRC-8 tables and the C runtime library: their implementation cannot be named from the bytes

Summary: 5 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### keba-kecontact-p30-firmware @ 3.11.84  (vendor, firmware, confidence high)
- Files: `firmware.bin#0x0`, `firmware.bin#0x280`, `firmware.bin#0x60078`, `firmware.bin#0x5a5b8`
- Version basis: '@(#)KEBA P30 v 3.11.84 (260302-082343) (c)KEBA All rights reserved' at 0x60078; 'KEBA P30 v 3.11.84 (260302-08234' header at 0x280; 'P30 v 3.11.84 (260302-082343)' at 0x42d6 and 0x2fd5e; firmware.txt 'KEBA P30 v 3.11.84 (260302-08234'; file names kec_pdc-v3.11.84.bin and 'KeContact P30 3.11.84.zip'. Covers KEBA's charge-controller application (AUTARK state machine, DIO/GPB host protocol, SLIB sensor/CPLD driver, MIDLED/MVA signed metering, KMbRtu Modbus master and energy-meter drivers for ABB, B+G E-TECH SDM630, Janitza, B-control and others, SDP discovery, RFID, UDP/TCH service commands, EEPROM config, update and signing code) and its web pages (status.shtml, log.shtml, index.html, header/footer/side.html, styles.css, keba.gif, bmw1.gif, empt.gif) at 0x5a5b8-0x5f7c7

### freertos @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x1c27f`, `firmware.bin#0x32d08`, `firmware.bin#0x55878`
- Version basis: '[STAT] FreeRTOS.heap free/total: %u/%u' at 0x1c27f; FreeRTOS API name '[SLIB] xQueueReset' at 0x32d08; task statistics table 'Task Handle Stack Free MinFree' (0x1c3d8, 0x55878) and the kernel idle task name 'IDLE' (0x8e86, 0x11480, 0x42080). No kernel version string (tskKERNEL_VERSION_NUMBER) is present

### lwip @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x1c31c`, `firmware.bin#0x1f0b0`, `firmware.bin#0x4e1bf`, `firmware.bin#0x5cd40`, `firmware.bin#0x5cf83`, `firmware.bin#0x5f991`
- Version basis: httpd header strings 'Server: lwIP (http://www.sics.se/~adam/lwip/)' at 0x5cf83, 'HTTP/1.0 404 File not found', the lwIP httpd_structs content-type list ('Expires: Fri, 10 Apr 2008 14:00:00 GMT', 'application/x-shockwave-flash', 'audio/x-pn-realaudio') at 0x5cd40-0x5cf30 and SSI tags '<!--# ... -->' with default files /index.shtml, /index.ssi, /index.html; lwIP SNTP app messages 'sntp_try_next_server', 'sntp_recv: Received Kiss-of-Death', 'sntp_dns_found' at 0x4e1bf-0x4e67c; 'tcpip_thread' at 0x1f0b0; tcp_state_str table CLOSED..TIME_WAIT at 0x5f991; '[STAT] lwIP.mem ...', 'lwIP.link ...' statistics at 0x1c31c. No LWIP_VERSION string is present (the httpd Server header carries no version)

### nanopb @ not stated in image  (third-party, static, confidence high)
- Files: `firmware.bin#0x34e7b`, `firmware.bin#0x390cb`
- Version basis: nanopb pb_decode error messages 'end-of-stream', 'io error', 'varint overflow', 'size too large', 'invalid wire_type', 'parent stream too short', 'wrong size for fixed count field', 'incorrect fixed length bytes size', 'failed to set defaults', 'no malloc support' (0x34e7b-0x36528) and pb_encode messages 'stream full', 'array max size exceeded', 'submsg size changed', 'bytes size exceeded', 'unterminated string' (0x390cb-0x3a144), used by KEBA's '[GPB]' (Google Protocol Buffers) host protocol. The fixed-count-field messages only exist in nanopb 0.4.x, but no version string is present

### micro-ecc @ not stated in image  (third-party, static, confidence medium)
- Files: `firmware.bin#0x54808`, `firmware.bin#0x64130`
- Version basis: log messages 'uECC_sign() failed' (0x54808) and 'uECC_make_key() failed' (0x54833) naming the micro-ecc API, next to secp256r1 domain parameters stored as little-endian 32-bit word arrays (p at 0x64130, b at 0x64150, n at 0x64170, G at 0x642bc), the word layout micro-ecc uses. No version string

### tivaware-driverlib @ not stated in image  (third-party, static, confidence medium)
- Files: `firmware.bin#0x5fc68`, `firmware.bin#0x6427c`
- Version basis: TivaWare driverlib sysctl.c crystal-frequency table g_pui32Xtals (1000000, 1843200, 2000000, 2457600, 3579545, 3686400, 4000000 ...) at 0x5fc68; TM4C129 GPIO base-address table (0x40004000, 0x40005000, 0x40006000, 0x40007000, 0x40024000 ... 0x4003d000, 0x40061000 ... 0x40066000) at 0x6427c; driverlib call names echoed in KEBA logs 'SSI SetExpClk', 'SSIEnable' (0x55e7b); Tiva startup handler names 'NmiSR', 'FaultISR', 'IntDefaultHandler' (0x597f3-0x59823); TM4C129 EMAC base 0x400EC000 referenced from code. No TivaWare release (SW-TM4C-x.y.z) is stated
