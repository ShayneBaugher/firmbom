# Ground truth: moxa-mgate-mb3170

- Product: Moxa MGate MB3170/MB3170I Modbus TCP-to-serial gateway, firmware v4.7
- Layout: moxa-mgate-mb3170-firmware-v4.7.rom = Moxa '*FRM' header (u32 BE 1, 0x000e92cc) then one uncompressed image: embedded web pages and JavaScript (0x400..0x3a000), ARM code and rodata of Moxa's own RTOS application (Modbus gateway, ProCOM, web server 'MoxaHttp/2.2', SNMP, syslog), an mbed TLS X.509/TLS stack and PEM certificates (0xe097c..). No Linux, no compressed sections. Offsets are file offsets.

Summary: 3 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### moxa-mgate-mb3170-firmware @ 4.7  (vendor, image, confidence medium)
- Files: `moxa-mgate-mb3170-firmware-v4.7.rom`
- Version basis: model strings 'MGate MB3170', 'MGate MB3170I', 'MGate MB3170-M-SC' ... (0xdff80, 0xe24cc); 'Server: MoxaHttp/2.2' (0xd7a08); '%X.%X.%X Build %s' (0xdff5c); Modbus gateway code ('mb_transparentd', 'putReqToSlaveQ'); release 4.7 from the file name moxa-mgate-mb3170-firmware-v4.7.rom

### mbedtls @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `moxa-mgate-mb3170-firmware-v4.7.rom`
- Version basis: mbed TLS x509_crt_info()/x509 format strings '%scert. version     : %d', '%sissuer name       : ', '%s            hardware serial number : ' (0xe0a59), ' (%s, MGF1-%s, 0x%02X)' (0xe094c), TLS PRF labels 'extended master secret', 'key expansion' (0xe085c..) and 'SSLv3.0'/'TLSv1.2'; mbed TLS version string not compiled in

### folder-tree-js @ not stated in image  (third-party, static-embedded, confidence high)
- Files: `moxa-mgate-mb3170-firmware-v4.7.rom`
- Version basis: web menu script: '// You are free to copy the "Folder-Tree" script as long as you keep this copyright notice:' (0x347a3), '// Author: Marcelino Alves Martins (martins@hks.com) December '97.' (0x34844); 'insDoc(aux1, gLnk(...))' menu calls; no release stated

### sha256-js @ not stated in image  (third-party, static-embedded, confidence medium)
- Files: `moxa-mgate-mb3170-firmware-v4.7.rom`
- Version basis: web page script 'sha256.js' (0xfa0): '*  Original code by Angel Marin, Paul Johnston.' (0x337b1), 'binb2hex(core_sha256(str2binb(s), s.length * chrsz))', 'Utf8Encode'; no release stated

The firmware's own version is formatted at run time ('%X.%X.%X Build %s'); the release 4.7 comes from the download name only.
No third-party RTOS signature was found; the task layer ('task_user_ap', 'my_level1_tasks') is Moxa's own.
