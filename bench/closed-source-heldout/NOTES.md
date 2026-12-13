# Held-out set notes

## Truth changes after scanning

None. The five truth files in `truth/` are exactly as first written (commit "Held-out closed-source bench: truth for 5
never-scanned images"). The files were generated (by the assessor script) and written to disk before firmbom was run on
any image; the commit itself was made after the four small scans (the Synology scan was still running), so the git
history alone does not prove the order, the file timestamps in the working corpus do.

## Truth gaps found after scoring (NOT applied)

Reading firmbom's output showed that the truth omitted four components for which the image does carry evidence. They
were not added, because the brief forbids adjusting truth from what firmbom reports; they therefore count as false
identities in the score, and the evidence is recorded here for whoever re-baselines the set after fixes.

| image | candidate component | image evidence |
|---|---|---|
| tenda-ac6-v5 | wide-dhcpv6 (no release) | strings 'dhcp6c_duid', 'dhcp6s_duid', 'duplicated IA_NA %lu', 'unknown or unexpected DHCP6 option %s', 'dhcp6 relay: hop=%d, linkaddr=%s, peeraddr=%s', '/var/dhcp6c.conf' in the decompressed eCos image |
| wyze-cam-v3 | coremqtt (no release) | libwyzefdk.so: '.../app/wyze_fdk/fdk_src/ThirdLibrary/coreMQTT/source/core_mqtt.c' (+ core_mqtt_serializer.c, core_mqtt_state.c), symbol MQTT_Init |
| wyze-cam-v3 | wireless-tools (no release) | rootfs bin/iwconfig, iwlist, iwgetid, iwpriv with libiw symbols (iw_get_kernel_we_version, iw_ignore_version) |
| wyze-cam-v3 | SoC vendor kernel modules (audio.ko 'TXX codec driver' v2.0 by Ingenic, GPL; avpu, sinfo, tx-isp-t31, ...) | modinfo of app/driver/*.ko; whether these are "third-party components" is a judgement the truth did not make |
| wyze-cam-v3 | cjson release 1.7.14 (truth: not stated) | added 2026-12-12 after the rescan at 9b08bbd4: lib/libcjson.so.1 (MIPS32 LE) cJSON_Version at 0x2cdc calls sprintf(buf, "%i.%i.%i" at 0x59d8, 1, 7, 14) (li a2,1; li a3,7 in the delay slot; li v0,0xe stored as the fifth argument at 0x10(sp)), disassembled with capstone. The release is in the code, not in a string. Scored as a version error until re-baselined. |

Format issues of the truth itself, also left alone:
- wyze-cam-v3 vendor files are written as `demo_wcv3.bin#squashfs(@0x5c0040)/bin` (copied from the existing bench's
  region notation). firmbom's paths do not contain `@0x5c0040`, so vendor coverage scores 0% for this image whatever
  firmbom lists; this is a measurement artefact, not a firmbom miss.
- rtl8189ftv: the image string is `v4.3.24.7_21113.20170208.nova.1.02`; the truth states `4.3.24.7_21113.20170208`
  with only `4.3.24.7` as alternative, so firmbom's full string is scored a wrong version. Judge it as a naming
  difference.

## Images tried and dropped

- Zyxel NAS326 V5.21(AAZF.18)C0 (download.zyxel.com, 62.8 MB, SHA-256 61d8d801...a7cd): header + gzip zImage
  (Linux 3.10.39) readable, the rest of the 62 MB is at entropy 7.9-8.0 with no filesystem signature: encrypted, no
  public tool. Skipped.
- ST STM32WB5x BLE stack full firmware (github.com/STMicroelectronics/STM32CubeWB, 127,740 B): no readable strings,
  encrypted coprocessor image. Skipped.

## Downloads

See `corpus.json` (URL, size, SHA-256 per image). All from vendor sites or CDNs: static.tenda.com.cn,
download.wyzecam.com, firmware.shelly.cloud, global.download.synology.com.

## Applied after the set became tuned-on (2026-12-13)

The recorded gaps wide-dhcpv6 (tenda-ac6-v5), coremqtt, wireless-tools, cjson 1.7.14 and the rtl8189ftv full module string (wyze-cam-v3) were applied with adjudicate.py; see ADJUDICATION.md. The Ingenic SoC kernel modules stay out of the truth (a judgement, not a gap).

reasy-ui.js 1.0.3 (both Tenda images): a banner '/*! reasy-ui.js v1.0.3 2014-06-03 * Copyright 2014 ET.W * Licensed under Apache License v2.0 * The REasy UI for router...' in the decompressed eCos image. Whether this is Tenda's own UI library or a third party's is not settled by the image, so it is not added; it scores as a false identity.
