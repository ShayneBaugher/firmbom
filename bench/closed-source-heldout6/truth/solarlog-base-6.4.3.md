# Ground truth: solarlog-base-6.4.3

- Product: Solar-Log Base (Solar-Log Base 15/100/2000 family, NXP i.MX6UL on Kontron module, 32-bit ARM Linux), firmware 6.4.3 Build 178
- Layout: firmware_base_6.4.3_178_20261103.bin = gzip member (45,970,781 bytes) + 1850-byte signature trailer ('SL' header and PEM public key). The gzip payload is a record stream: [len][name\0][u32 size][data XOR 0xd3] for b:/temp/root.ubifs (31,363,072 bytes), b:/temp/slcore.ubifs (14,602,240), b:/temp/fun.json, a://firmware.manifest. Both ubifs files are raw UBIFS (LZO) with 126976-byte LEBs, unpacked with scripts/ubifs_x.py. Paths in this spec are relative to x/: rootfs/ is root.ubifs (Yocto scarthgap, distro ktn-solarlog 3.0.3, sysvinit, glibc 2.39, kernel 6.12.85) and slcore/ is slcore.ubifs (vfs/a bootloader and keys, vfs/b the Solar-Log application, driver .so files, web UI and the Viessmann proxy).

Summary: 88 third-party components, 1 vendor components. Built before firmbom was run on this image. Components without a stated release carry 'not stated in image'; a medium confidence entry is one whose version or presence rests on a single weaker hint.

### solar-log-base-firmware @ 6.4.3  (vendor, program, confidence high)
- Files: `slcore/vfs/b/slcore`, `slcore/vfs/b/sldog`, `slcore/vfs/b/generate_external_system_event`, `slcore/vfs/b/dll/abb_micro_grid.so`, `slcore/vfs/b/dll/abb_sun.so`, `slcore/vfs/b/dll/ads_tec_storaxe.so`, `slcore/vfs/b/dll/afore.so`, `slcore/vfs/b/dll/afore_sunspec.so`, `slcore/vfs/b/dll/ccs_sunspec.so`, `slcore/vfs/b/dll/charge_here.so`, `slcore/vfs/b/dll/chargex.so`, `slcore/vfs/b/dll/chintpower_mod.so`, `slcore/vfs/b/dll/delta.so`, `slcore/vfs/b/dll/delta_sun.so`, `slcore/vfs/b/dll/diehl.so`, `slcore/vfs/b/dll/dunext_powerhill.so`, `slcore/vfs/b/dll/e3dc_sunspec.so`, `slcore/vfs/b/dll/ego.so`, `slcore/vfs/b/dll/evoco.so`, `slcore/vfs/b/dll/fox_ess_h3_hybrid.so`, `slcore/vfs/b/dll/fox_ess_sunspec.so`, `slcore/vfs/b/dll/fox_ess_t.so`, `slcore/vfs/b/dll/fronius.so`, `slcore/vfs/b/dll/fronius_hybrid.so`, `slcore/vfs/b/dll/fronius_tcp.so`, `slcore/vfs/b/dll/gefran.so`, `slcore/vfs/b/dll/generic_sunspec.so`, `slcore/vfs/b/dll/ginlong_mod.so`, `slcore/vfs/b/dll/goodwe_ht.so`, `slcore/vfs/b/dll/goodwe_hybrid.so`, `slcore/vfs/b/dll/goodwe_mt_smt.so`, `slcore/vfs/b/dll/goodwe_sunspec.so`, `slcore/vfs/b/dll/growatt_max.so`, `slcore/vfs/b/dll/growatt_vpp.so`, `slcore/vfs/b/dll/hiq.so`, `slcore/vfs/b/dll/hopesun.so`, `slcore/vfs/b/dll/huawei.so`, `slcore/vfs/b/dll/huawei_smart_logger.so`, `slcore/vfs/b/dll/huaweim.so`, `slcore/vfs/b/dll/inepro.so`, `slcore/vfs/b/dll/intilion_scalebloc.so`, `slcore/vfs/b/dll/intilion_scalestac.so`, `slcore/vfs/b/dll/invt.so`, `slcore/vfs/b/dll/invt_xg.so`, `slcore/vfs/b/dll/janitza.so`, `slcore/vfs/b/dll/kaco485.so`, `slcore/vfs/b/dll/kaco_eth.so`, `slcore/vfs/b/dll/kehua.so`, `slcore/vfs/b/dll/kehua_spi.so`, `slcore/vfs/b/dll/kostal_modbus.so`, `slcore/vfs/b/dll/kostal_standard.so`, `slcore/vfs/b/dll/kstar_ksg.so`, `slcore/vfs/b/dll/libbfile.so`, `slcore/vfs/b/dll/libcommon.so`, `slcore/vfs/b/dll/libdevice_channels.so`, `slcore/vfs/b/dll/libdevice_entry.so`, `slcore/vfs/b/dll/libdriver_metadata.so`, `slcore/vfs/b/dll/libextmod.so`, `slcore/vfs/b/dll/libfile_handling.so`, `slcore/vfs/b/dll/libgpio_sl.so`, `slcore/vfs/b/dll/libgzcomp.so`, `slcore/vfs/b/dll/libinterfaces.so`, `slcore/vfs/b/dll/libjsoncpp.so`, `slcore/vfs/b/dll/liblogging.so`, `slcore/vfs/b/dll/libmaintenance.so`, `slcore/vfs/b/dll/libnetworking.so`, `slcore/vfs/b/dll/libparallel_mb_eth_scan.so`, `slcore/vfs/b/dll/libsal.so`, `slcore/vfs/b/dll/libsl_crypto.so`, `slcore/vfs/b/dll/libslcore_config.so`, `slcore/vfs/b/dll/libsldb.so`, `slcore/vfs/b/dll/libsolarlog_essentials.so`, `slcore/vfs/b/dll/libstring_helper.so`, `slcore/vfs/b/dll/libsys_event_db.so`, `slcore/vfs/b/dll/libthreading.so`, `slcore/vfs/b/dll/libtime.so`, `slcore/vfs/b/dll/libwrap.so`, `slcore/vfs/b/dll/mennekes_amtron.so`, `slcore/vfs/b/dll/mtsensor.so`, `slcore/vfs/b/dll/mypv.so`, `slcore/vfs/b/dll/omnik.so`, `slcore/vfs/b/dll/omron.so`, `slcore/vfs/b/dll/pixii_powershaper.so`, `slcore/vfs/b/dll/powerone.so`, `slcore/vfs/b/dll/pq_plus_meter.so`, `slcore/vfs/b/dll/prisma.so`, `slcore/vfs/b/dll/qcells.so`, `slcore/vfs/b/dll/rainwise.so`, `slcore/vfs/b/dll/rct_power.so`, `slcore/vfs/b/dll/rct_power_commercial.so`, `slcore/vfs/b/dll/reference_inverter.so`, `slcore/vfs/b/dll/reference_meter.so`, `slcore/vfs/b/dll/refu.so`, `slcore/vfs/b/dll/refu_link.so`, `slcore/vfs/b/dll/s0in.so`, `slcore/vfs/b/dll/saj_c6_r6.so`, `slcore/vfs/b/dll/saj_suntrio.so`, `slcore/vfs/b/dll/schneider_em6400ng.so`, `slcore/vfs/b/dll/schneider_iem3000.so`, `slcore/vfs/b/dll/secure_440.so`, `slcore/vfs/b/dll/sevensensors.so`, `slcore/vfs/b/dll/sineng.so`, `slcore/vfs/b/dll/sinengstring.so`, `slcore/vfs/b/dll/slsesim.so`, `slcore/vfs/b/dll/sma_modbus.so`, `slcore/vfs/b/dll/sma_si.so`, `slcore/vfs/b/dll/sma_solid_q.so`, `slcore/vfs/b/dll/sma_sunspec.so`, `slcore/vfs/b/dll/sma_sunspec_v2.so`, `slcore/vfs/b/dll/sofar_g3.so`, `slcore/vfs/b/dll/sofarsolar.so`, `slcore/vfs/b/dll/solaredge.so`, `slcore/vfs/b/dll/solarmax.so`, `slcore/vfs/b/dll/solarmg.so`, `slcore/vfs/b/dll/solax_x_pro_mic.so`, `slcore/vfs/b/dll/solaxpower_max_mega.so`, `slcore/vfs/b/dll/solaxpower_x3_commercial.so`, `slcore/vfs/b/dll/solectria_v5.so`, `slcore/vfs/b/dll/solinteg.so`, `slcore/vfs/b/dll/solplanet.so`, `slcore/vfs/b/dll/sonnenbatt_eco8.so`, `slcore/vfs/b/dll/sungrow.so`, `slcore/vfs/b/dll/sungrow_hybrid.so`, `slcore/vfs/b/dll/suntree_jfy.so`, `slcore/vfs/b/dll/tbea.so`, `slcore/vfs/b/dll/tq_meter.so`, `slcore/vfs/b/dll/varta.so`, `slcore/vfs/b/dll/weidmueller.so`, `slcore/vfs/b/dll/woodward.so`, `slcore/vfs/b/viessmann/config.json`, `slcore/vfs/b/viessmann/viessmann_proxy`, `slcore/vfs/b/extmod/mod485.bin`, `slcore/vfs/b/extmod/mod485bootmanager.bin`, `slcore/vfs/b/extmod/modio.bin`, `slcore/vfs/b/stft/arrows.bmp`, `slcore/vfs/b/stft/error.dat`, `slcore/vfs/b/stft/firmware.hex`, `slcore/vfs/b/stft/flow.bmp`, `slcore/vfs/b/stft/font_white_black.bmp`, `slcore/vfs/b/stft/font_white_blue.bmp`, `slcore/vfs/b/stft/font_yellow_black.bmp`, `slcore/vfs/b/stft/font_yellow_blue.bmp`, `slcore/vfs/b/stft/menu_00_00.bmp`, `slcore/vfs/b/stft/menu_01_00.bmp`, `slcore/vfs/b/stft/menu_02_00.bmp`, `slcore/vfs/b/stft/menu_03_00.bmp`, `slcore/vfs/b/stft/menu_04_00.bmp`, `slcore/vfs/b/stft/progress_b.bmp`, `slcore/vfs/b/stft/sllogo.dat`, `slcore/vfs/b/stft/sllogo_w.dat`, `slcore/vfs/b/script/lib_partition.sh`, `slcore/vfs/b/script/patch_root_partition.sh`, `slcore/vfs/b/script/update.sh`, `slcore/vfs/b/script/update_post_steps.sh`, `slcore/vfs/b/tmpl/fstab.tmpl`, `slcore/vfs/b/tmpl/ntp.conf.tmpl`, `slcore/vfs/b/tft/lang_DE.txt`, `slcore/vfs/b/tft/lang_EN.txt`, `slcore/vfs/b/tft/lang_ES.txt`, `slcore/vfs/b/tft/lang_FR.txt`, `slcore/vfs/b/tft/lang_IT.txt`, `slcore/vfs/b/tft/lang_ZH.txt`, `slcore/vfs/a/backup_list_gen5`, `slcore/vfs/a/bootloader`, `slcore/vfs/a/firmware.manifest`, `slcore/vfs/a/license-public.pem`, `slcore/vfs/a/master-public.pem`, `slcore/vfs/b/http2/_sdsWebIntegration.js`, `slcore/vfs/b/http2/_sdsWebIntegrationBeforeJQuery.js`, `slcore/vfs/b/http2/buildinf.json`, `slcore/vfs/b/http2/datepicker.css`, `slcore/vfs/b/http2/favicon.ico`, `slcore/vfs/b/http2/fun.json`, `slcore/vfs/b/http2/icons.css`, `slcore/vfs/b/http2/index.html`, `slcore/vfs/b/http2/jquery-ui.css`, `slcore/vfs/b/http2/jquery.jqplot.css`, `slcore/vfs/b/http2/jquery.timepicker.css`, `slcore/vfs/b/http2/lang_DE.js`, `slcore/vfs/b/http2/lang_EN.js`, `slcore/vfs/b/http2/lang_ES.js`, `slcore/vfs/b/http2/lang_FR.js`, `slcore/vfs/b/http2/lang_IT.js`, `slcore/vfs/b/http2/lang_ZH.js`, `slcore/vfs/b/http2/style.css`, `slcore/vfs/b/http2/0/content.css`, `slcore/vfs/b/http2/0/main.css`, `slcore/vfs/b/http2/0/tunnel.css`, `slcore/vfs/b/http2/0/web_integration.css`, `slcore/vfs/b/http2/menu/c_data_backup.html`, `slcore/vfs/b/http2/menu/c_data_correction.html`, `slcore/vfs/b/http2/menu/c_data_initial.html`, `slcore/vfs/b/http2/menu/c_data_reset.html`, `slcore/vfs/b/http2/menu/c_data_system.html`, `slcore/vfs/b/http2/menu/c_deviceconfig_access.html`, `slcore/vfs/b/http2/menu/c_deviceconfig_config.html`, `slcore/vfs/b/http2/menu/c_deviceconfig_order.html`, `slcore/vfs/b/http2/menu/c_devicedef_adam.html`, `slcore/vfs/b/http2/menu/c_devicedef_bigdisp.html`, `slcore/vfs/b/http2/menu/c_devicedef_ct.html`, `slcore/vfs/b/http2/menu/c_devicedef_interface.html`, `slcore/vfs/b/http2/menu/c_devicedef_scb.html`, `slcore/vfs/b/http2/menu/c_directm_directm.html`, `slcore/vfs/b/http2/menu/c_internet_access.html`, `slcore/vfs/b/http2/menu/c_internet_ftps.html`, `slcore/vfs/b/http2/menu/c_internet_web.html`, `slcore/vfs/b/http2/menu/c_messages_device.html`, `slcore/vfs/b/http2/menu/c_messages_powerfail.html`, `slcore/vfs/b/http2/menu/c_network_eth.html`, `slcore/vfs/b/http2/menu/c_network_proxy.html`, `slcore/vfs/b/http2/menu/c_plant_general.html`, `slcore/vfs/b/http2/menu/c_plant_grafic.html`, `slcore/vfs/b/http2/menu/c_plant_groups.html`, `slcore/vfs/b/http2/menu/c_plant_prognose.html`, `slcore/vfs/b/http2/menu/c_plant_tarif_cons.html`, `slcore/vfs/b/http2/menu/c_plant_tarif_prod.html`, `slcore/vfs/b/http2/menu/c_pm_feedback.html`, `slcore/vfs/b/http2/menu/c_pm_masterslave.html`, `slcore/vfs/b/http2/menu/c_pm_params.html`, `slcore/vfs/b/http2/menu/c_pm_profile.html`, `slcore/vfs/b/http2/menu/c_pm_reactive.html`, `slcore/vfs/b/http2/menu/c_pm_reduction.html`, `slcore/vfs/b/http2/menu/c_pm_remotectrl.html`, `slcore/vfs/b/http2/menu/c_smartenergy_priority.html`, `slcore/vfs/b/http2/menu/c_smartenergy_swgroups.html`, `slcore/vfs/b/http2/menu/c_system_access.html`, `slcore/vfs/b/http2/menu/c_system_display.html`, `slcore/vfs/b/http2/menu/c_system_firmware.html`, `slcore/vfs/b/http2/menu/c_system_https.html`, `slcore/vfs/b/http2/menu/c_system_licence.html`, `slcore/vfs/b/http2/menu/c_system_regional.html`, `slcore/vfs/b/http2/menu/d_batdiag_balance.html`, `slcore/vfs/b/http2/menu/d_batdiag_current.html`, `slcore/vfs/b/http2/menu/d_batdiag_history_1_day.html`, `slcore/vfs/b/http2/menu/d_batdiag_history_7_days.html`, `slcore/vfs/b/http2/menu/d_components_extmodules.html`, `slcore/vfs/b/http2/menu/d_components_radio.html`, `slcore/vfs/b/http2/menu/d_components_scbmon.html`, `slcore/vfs/b/http2/menu/d_csvexp.html`, `slcore/vfs/b/http2/menu/d_debug_db.html`, `slcore/vfs/b/http2/menu/d_debug_display.html`, `slcore/vfs/b/http2/menu/d_debug_driver.html`, `slcore/vfs/b/http2/menu/d_debug_integrity.html`, `slcore/vfs/b/http2/menu/d_debug_json.html`, `slcore/vfs/b/http2/menu/d_debug_lang.html`, `slcore/vfs/b/http2/menu/d_debug_log.html`, `slcore/vfs/b/http2/menu/d_debug_tabular_config.html`, `slcore/vfs/b/http2/menu/d_events.html`, `slcore/vfs/b/http2/menu/d_interfaces_modbus.html`, `slcore/vfs/b/http2/menu/d_interfaces_rs485.html`, `slcore/vfs/b/http2/menu/d_interfaces_s0in.html`, `slcore/vfs/b/http2/menu/d_invdiag_details.html`, `slcore/vfs/b/http2/menu/d_invdiag_mfieldcmp.html`, `slcore/vfs/b/http2/menu/d_invdiag_mppcmp.html`, `slcore/vfs/b/http2/menu/d_pm_control.html`, `slcore/vfs/b/http2/menu/d_pm_gridbalance.html`, `slcore/vfs/b/http2/menu/d_pm_history.html`, `slcore/vfs/b/http2/menu/d_pm_overview.html`, `slcore/vfs/b/http2/menu/d_pm_qgraph.html`, `slcore/vfs/b/http2/menu/d_pm_utility.html`, `slcore/vfs/b/http2/menu/d_smartenergy_history.html`, `slcore/vfs/b/http2/menu/d_smartenergy_simulation.html`, `slcore/vfs/b/http2/menu/d_smartenergy_status.html`, `slcore/vfs/b/http2/menu/d_support_access_tunnel.html`, `slcore/vfs/b/http2/menu/d_support_bundles.html`, `slcore/vfs/b/http2/menu/d_support_comm.html`, `slcore/vfs/b/http2/menu/d_support_connections.html`, `slcore/vfs/b/http2/menu/d_support_dev.html`, `slcore/vfs/b/http2/menu/d_support_general.html`, `slcore/vfs/b/http2/menu/d_support_syslog.html`, `slcore/vfs/b/http2/menu/menu.json`, `slcore/vfs/b/http2/menu/p_bilanz_all.html`, `slcore/vfs/b/http2/menu/p_bilanz_day.html`, `slcore/vfs/b/http2/menu/p_bilanz_month.html`, `slcore/vfs/b/http2/menu/p_bilanz_year.html`, `slcore/vfs/b/http2/menu/p_cons_all.html`, `slcore/vfs/b/http2/menu/p_cons_day.html`, `slcore/vfs/b/http2/menu/p_cons_month.html`, `slcore/vfs/b/http2/menu/p_cons_year.html`, `slcore/vfs/b/http2/menu/p_live_cockpit.html`, `slcore/vfs/b/http2/menu/p_live_flow.html`, `slcore/vfs/b/http2/menu/p_live_table.html`, `slcore/vfs/b/http2/menu/p_prod_all.html`, `slcore/vfs/b/http2/menu/p_prod_day.html`, `slcore/vfs/b/http2/menu/p_prod_month.html`, `slcore/vfs/b/http2/menu/p_prod_year.html`, `slcore/vfs/b/http2/menu/p_sensor_day.html`, `slcore/vfs/b/http2/menu/p_system.html`, `slcore/vfs/b/http2/tests/_testGlobals.js`, `rootfs/etc/init.d/check-bundles.sh`, `rootfs/etc/init.d/check-integrity.sh`, `rootfs/etc/init.d/checkrootlogin.sh`, `rootfs/etc/init.d/ledoff.sh`, `rootfs/etc/init.d/solarlog`, `rootfs/etc/init.d/viessmann-proxy`, `rootfs/etc/sl_check_integrity/check_sldata.sh`, `rootfs/etc/sl_check_integrity/check_ssh_keys.sh`, `rootfs/usr/bin/get-sl-serial`, `rootfs/usr/bin/readbootlog`, `rootfs/usr/bin/slinfo`, `rootfs/etc/lighttpd.d/fcgi.conf`, `rootfs/etc/lighttpd.d/mime.conf`, `rootfs/etc/lighttpd.d/ssl/conf_solarlog.tmpl`, `rootfs/etc/lighttpd.d/ssl/create_solarlog`, `rootfs/etc/lighttpd.d/ssl/verify_solarlog.sh`, `rootfs/etc/lighttpd/lighttpd.conf`
- Version basis: firmware.manifest '06.04.03-178 03.11.26'; slcore/vfs/b/http2/buildinf.json build date 2026-11-03; file name firmware_base_6.4.3_178_20261103.bin; etc/buildinfo DISTRO ktn-solarlog 3.0.3; slcore application, 100+ device driver shared objects (dll/*.so), Viessmann proxy, web UI pages, MCU firmware for mod485/modio and the TFT controller

### linux @ 6.12.85  (third-party, kernel, confidence high)
- Files: `rootfs/boot/imx6ul-sds-sl60.dtb`, `rootfs/boot/zImage-6.12.85-solar-log-gbf51287352e8`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.alias`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.alias.bin`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.builtin`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.builtin.alias.bin`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.builtin.bin`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.builtin.modinfo`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.dep`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.dep.bin`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.devname`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.order`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.softdep`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.symbols`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/modules.symbols.bin`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/crypto/tcrypt.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/char/hw_random/arm_smccc_trng.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/char/hw_random/imx-rngc.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/input/evbug.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/input/misc/pwm-beeper.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/input/serio/serport.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/irqchip/irq-imx-mu-msi.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/leds/uleds.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/net/phy/ax88796b.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/pwm/pwm-imx-tpm.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/pwm/pwm-imx1.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/uio/uio_dmem_genirq.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/uio/uio_pdrv_genirq.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/usb/serial/ftdi_sio.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/usb/serial/option.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/usb/serial/usb_wwan.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/usb/storage/uas.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/drivers/usb/storage/usb-storage.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/fs/binfmt_misc.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/fs/fat/msdos.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/fs/isofs/isofs.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/fs/nls/nls_iso8859-15.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/fs/udf/udf.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/lib/crc-ccitt.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/lib/crc-itu-t.ko`, `rootfs/lib/modules/6.12.85-solar-log-gbf51287352e8/kernel/lib/crc7.ko`
- Version basis: vermagic=6.12.85-solar-log-gbf51287352e8 in every .ko; boot/zImage-6.12.85-solar-log-gbf51287352e8; legal_notices kernel-base 6.12.85+git; 26 kernel-module packages listed

### u-boot @ 2024.01  (third-party, firmware-blob, confidence medium)
- Files: `slcore/vfs/a/bootloader`, `rootfs/etc/u-boot-initial-env-kontron-mx6ul-kontron-mx6ul-2024.01-r0`, `rootfs/etc/fw_env.config`
- Version basis: slcore/vfs/a/bootloader is an ELF containing 'U-Boot SPL'; etc/u-boot-initial-env-kontron-mx6ul-kontron-mx6ul-2024.01-r0; legal_notices u-boot-ktn-env 2024.01 (version of the environment recipe; SPL banner carries no number)

### libubootenv @ 0.3.5  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libubootenv.so.0.3.5`, `rootfs/usr/bin/fw_printenv`
- Version basis: libubootenv.so.0.3.5 file name and string '0.3.5'; legal_notices libubootenv 0.3.5

### glibc @ 2.39  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/ld-linux-armhf.so.3`, `rootfs/lib/libBrokenLocale.so.1`, `rootfs/lib/libanl.so.1`, `rootfs/lib/libc.so.6`, `rootfs/lib/libdl.so.2`, `rootfs/lib/libm.so.6`, `rootfs/lib/libnsl.so.1`, `rootfs/lib/libnss_compat.so.2`, `rootfs/lib/libnss_dns.so.2`, `rootfs/lib/libnss_files.so.2`, `rootfs/lib/libnss_mdns.so.2`, `rootfs/lib/libnss_mdns4.so.2`, `rootfs/lib/libnss_mdns4_minimal.so.2`, `rootfs/lib/libnss_mdns6.so.2`, `rootfs/lib/libnss_mdns6_minimal.so.2`, `rootfs/lib/libnss_mdns_minimal.so.2`, `rootfs/lib/libpthread.so.0`, `rootfs/lib/libresolv.so.2`, `rootfs/lib/librt.so.1`, `rootfs/lib/libutil.so.1`, `rootfs/sbin/ldconfig`, `rootfs/etc/host.conf`, `rootfs/etc/ld.so.conf`, `rootfs/etc/nsswitch.conf`
- Version basis: lib/libc.so.6 banner 'GNU C Library (GNU libc) stable release version 2.39'; legal_notices glibc 2.39+git

### gcc-runtime @ 13.4.0  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/libgcc_s.so.1`, `rootfs/usr/lib/libstdc++.so.6.0.32`
- Version basis: GLIBCXX_3.4.32 in libstdc++.so.6.0.32; 'GCC: (GNU) 13.4.0' comment in every vendor .so/ELF; legal_notices libgcc 13.4.0, libstdc++ 13.4.0

### busybox @ 1.36.1  (third-party, executable, confidence high)
- Files: `rootfs/bin/busybox.nosuid`, `rootfs/bin/busybox.suid`, `rootfs/etc/busybox.links.nosuid`, `rootfs/etc/busybox.links.suid`, `rootfs/etc/syslog-startup.conf`, `rootfs/etc/syslog.conf`
- Version basis: bin/busybox.nosuid and busybox.suid banner 'BusyBox v1.36.1'; legal_notices busybox 1.36.1 (+hwclock, syslog, udhcpc)

### sysvinit @ 3.04  (third-party, executable, confidence high)
- Files: `rootfs/sbin/halt.sysvinit`, `rootfs/sbin/init.sysvinit`, `rootfs/sbin/runlevel.sysvinit`, `rootfs/sbin/shutdown.sysvinit`, `rootfs/sbin/bootlogd`, `rootfs/sbin/killall5`, `rootfs/etc/inittab`, `rootfs/bin/mountpoint.sysvinit`, `rootfs/usr/bin/last.sysvinit`, `rootfs/usr/bin/mesg.sysvinit`, `rootfs/usr/bin/utmpdump.sysvinit`, `rootfs/usr/bin/wall.sysvinit`
- Version basis: sbin/init.sysvinit string 'sysvinit-3.04'; legal_notices sysvinit 3.04, sysvinit-inittab 2.88dsf

### util-linux @ 2.39.3  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/libblkid.so.1.1.0`, `rootfs/lib/libmount.so.1.1.0`, `rootfs/usr/lib/libuuid.so.1.3.0`, `rootfs/sbin/sulogin.util-linux`, `rootfs/usr/bin/fcntl-lock`, `rootfs/usr/sbin/ttyrun`
- Version basis: libblkid.so.1.1.0 embeds 'util-linux/2.39.3/libblkid/src'; sbin/sulogin.util-linux banner 'util-linux 2.39.3'; legal_notices util-linux-libblkid, -libmount, -libuuid, -sulogin, -fcntl-lock 2.39.3

### ttyrun @ 2.31.0  (third-party, executable, confidence medium)
- Files: `rootfs/usr/sbin/ttyrun`
- Version basis: legal_notices ttyrun PV 2.31.0 (ttyrun, MIT licence)

### e2fsprogs @ 1.47.0  (third-party, executable, confidence high)
- Files: `rootfs/sbin/badblocks`, `rootfs/sbin/debugfs`, `rootfs/sbin/dumpe2fs`, `rootfs/sbin/e2freefrag`, `rootfs/sbin/e2fsck`, `rootfs/sbin/e2image`, `rootfs/sbin/e2mmpstatus`, `rootfs/sbin/e2undo`, `rootfs/sbin/e4crypt`, `rootfs/sbin/e4defrag`, `rootfs/sbin/filefrag`, `rootfs/sbin/fsck.ext2`, `rootfs/sbin/fsck.ext3`, `rootfs/sbin/fsck.ext4`, `rootfs/sbin/logsave`, `rootfs/sbin/mke2fs.e2fsprogs`, `rootfs/sbin/mkfs.ext2.e2fsprogs`, `rootfs/sbin/mkfs.ext3`, `rootfs/sbin/mkfs.ext4`, `rootfs/sbin/mklost+found`, `rootfs/sbin/populate-extfs.sh`, `rootfs/lib/libcom_err.so.2.1`, `rootfs/lib/libe2p.so.2.3`, `rootfs/lib/libext2fs.so.2.4`, `rootfs/lib/libss.so.2.0`, `rootfs/etc/e2scrub.conf`, `rootfs/etc/mke2fs.conf`, `rootfs/bin/chattr.e2fsprogs`, `rootfs/bin/lsattr.e2fsprogs`
- Version basis: sbin/e2fsck and lib/libext2fs.so.2.4 contain '1.47.0'; legal_notices e2fsprogs 1.47.0, libcomerr, libe2p, libext2fs, libss 1.47.0

### kmod @ 31  (third-party, executable, confidence high)
- Files: `rootfs/usr/lib/libkmod.so.2.4.1`, `rootfs/bin/kmod`
- Version basis: libkmod.so.2.4.1 string '31'; legal_notices kmod 31, libkmod 31

### eudev @ 3.2.14  (third-party, executable, confidence high)
- Files: `rootfs/sbin/udevd`, `rootfs/usr/bin/udevadm`, `rootfs/lib/libudev.so.1.6.3`, `rootfs/etc/init.d/udev`
- Version basis: sbin/udevd embeds 'eudev-3.2.14' and 'eudev/3.2.14/src/udev/udevd.c'; legal_notices eudev 3.2.14, libudev 3.2.14

### shadow @ 4.14.2  (third-party, executable, confidence high)
- Files: `rootfs/usr/bin/chage`, `rootfs/usr/bin/chfn.shadow`, `rootfs/usr/bin/chsh.shadow`, `rootfs/usr/bin/expiry`, `rootfs/usr/bin/getsubids`, `rootfs/usr/bin/gpasswd`, `rootfs/usr/bin/groups.shadow`, `rootfs/usr/bin/newgidmap`, `rootfs/usr/bin/newgrp.shadow`, `rootfs/usr/bin/newuidmap`, `rootfs/usr/bin/passwd.shadow`, `rootfs/usr/lib/libsubid.so.4.0.0`, `rootfs/usr/sbin/chpasswd.shadow`, `rootfs/usr/sbin/groupadd`, `rootfs/usr/sbin/groupdel`, `rootfs/usr/sbin/groupmems`, `rootfs/usr/sbin/groupmod`, `rootfs/usr/sbin/grpck`, `rootfs/usr/sbin/grpconv`, `rootfs/usr/sbin/grpunconv`, `rootfs/usr/sbin/logoutd`, `rootfs/usr/sbin/newusers`, `rootfs/usr/sbin/pwck`, `rootfs/usr/sbin/pwconv`, `rootfs/usr/sbin/pwunconv`, `rootfs/usr/sbin/useradd`, `rootfs/usr/sbin/userdel`, `rootfs/usr/sbin/usermod`, `rootfs/bin/login.shadow`, `rootfs/bin/su.shadow`, `rootfs/sbin/nologin.shadow`
- Version basis: libsubid.so.4.0.0 and chage embed 'shadow/4.14.2/lib/...'; legal_notices shadow 4.14.2

### linux-pam @ 1.5.3  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/libpam.so.0.85.1`, `rootfs/lib/libpam_misc.so.0.82.1`, `rootfs/lib/libpamc.so.0.82.1`, `rootfs/lib/security/pam_access.so`, `rootfs/lib/security/pam_cap.so`, `rootfs/lib/security/pam_deny.so`, `rootfs/lib/security/pam_env.so`, `rootfs/lib/security/pam_faildelay.so`, `rootfs/lib/security/pam_group.so`, `rootfs/lib/security/pam_keyinit.so`, `rootfs/lib/security/pam_limits.so`, `rootfs/lib/security/pam_loginuid.so`, `rootfs/lib/security/pam_mail.so`, `rootfs/lib/security/pam_motd.so`, `rootfs/lib/security/pam_nologin.so`, `rootfs/lib/security/pam_permit.so`, `rootfs/lib/security/pam_rootok.so`, `rootfs/lib/security/pam_securetty.so`, `rootfs/lib/security/pam_shells.so`, `rootfs/lib/security/pam_unix.so`, `rootfs/lib/security/pam_warn.so`, `rootfs/etc/pam.d/chfn`, `rootfs/etc/pam.d/chpasswd`, `rootfs/etc/pam.d/chsh`, `rootfs/etc/pam.d/common-account`, `rootfs/etc/pam.d/common-auth`, `rootfs/etc/pam.d/common-password`, `rootfs/etc/pam.d/common-session`, `rootfs/etc/pam.d/common-session-noninteractive`, `rootfs/etc/pam.d/crond`, `rootfs/etc/pam.d/groupmems`, `rootfs/etc/pam.d/login`, `rootfs/etc/pam.d/newusers`, `rootfs/etc/pam.d/other`, `rootfs/etc/pam.d/passwd`, `rootfs/etc/pam.d/sshd`, `rootfs/etc/pam.d/su`, `rootfs/etc/security/access.conf`, `rootfs/etc/security/faillock.conf`, `rootfs/etc/security/group.conf`, `rootfs/etc/security/limits.conf`, `rootfs/etc/security/namespace.conf`, `rootfs/etc/security/namespace.init`, `rootfs/etc/security/pam_env.conf`, `rootfs/etc/security/pwhistory.conf`, `rootfs/etc/security/time.conf`
- Version basis: legal_notices libpam 1.5.3 and pam-plugin-* 1.5.3; lib/libpam.so.0.85.1 'Linux-PAM'

### libcap @ 2.69  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/libcap.so.2.69`, `rootfs/usr/lib/libpsx.so.2.69`
- Version basis: libcap.so.2.69 file name and string 'libcap-2.69'; legal_notices libcap 2.69

### libcap-ng @ 0.8.5  (third-party, shared-library, confidence medium)
- Files: `rootfs/lib/libcap-ng.so.0.0.0`, `rootfs/usr/lib/libdrop_ambient.so.0.0.0`
- Version basis: legal_notices libcap-ng 0.8.5; libcap-ng.so.0.0.0 and libdrop_ambient.so.0.0.0 present

### attr @ 2.5.1  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libattr.so.1.1.2501`
- Version basis: libattr.so.1.1.2501 (libtool 2501 = 2.5.1); legal_notices libattr 2.5.1

### libxcrypt @ 4.4.36  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libcrypt.so.2.0.0`
- Version basis: libcrypt.so.2.0.0 embeds 'libxcrypt/4.4.36/lib/...'; legal_notices libxcrypt 4.4.36

### libtirpc @ 1.3.4  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libtirpc.so.3.0.0`, `rootfs/etc/netconfig`, `rootfs/etc/bindresvport.blacklist`
- Version basis: libtirpc.so.3.0.0 embeds 'libtirpc/1.3.4/src/...'; legal_notices libtirpc 1.3.4

### nfs-utils @ 2.6.4  (third-party, executable, confidence high)
- Files: `rootfs/sbin/mount.nfs`, `rootfs/etc/rpc`
- Version basis: sbin/mount.nfs string 'nfs-utils 2.6.4'; legal_notices nfs-utils-mount 2.6.4

### libidn2 @ 2.3.7  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libidn2.so.0.4.0`
- Version basis: libidn2.so.0.4.0 contains '2.3.7'; legal_notices libidn2 2.3.7

### libunistring @ 1.2  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libunistring.so.5.1.0`
- Version basis: libunistring.so.5.1.0 (soname minor corresponds to 1.2); legal_notices libunistring 1.2

### libusb @ 1.0.27  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/libusb-1.0.so.0.4.0`
- Version basis: lib/libusb-1.0.so.0.4.0 embeds 'libusb1/1.0.27'; legal_notices libusb1 1.0.27

### usbutils @ 017  (third-party, executable, confidence medium)
- Files: `rootfs/usr/bin/lsusb.usbutils`, `rootfs/usr/bin/usb-devices`, `rootfs/usr/bin/usbhid-dump`
- Version basis: legal_notices usbutils PV 017; lsusb.usbutils present

### libyaml @ 0.2.5  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libyaml-0.so.2.0.9`
- Version basis: libyaml-0.so.2.0.9 contains '0.2.5'; legal_notices libyaml 0.2.5

### libmnl @ 1.0.5  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libmnl.so.0.2.0`
- Version basis: legal_notices libmnl 1.0.5; libmnl.so.0.2.0 present

### libsolv @ 0.7.28  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libsolv.so.1`
- Version basis: libsolv.so.1 contains '0.7.28'; legal_notices libsolv 0.7.28

### opkg @ 0.6.3  (third-party, executable, confidence high)
- Files: `rootfs/usr/bin/opkg`, `rootfs/usr/bin/opkg-check-config`, `rootfs/usr/lib/libopkg.so.1.0.0`, `rootfs/etc/opkg/arch.conf`, `rootfs/etc/opkg/opkg.conf`, `rootfs/usr/bin/update-alternatives`, `rootfs/usr/share/opkg/intercept/depmod`, `rootfs/usr/share/opkg/intercept/ldconfig`, `rootfs/usr/share/opkg/intercept/update-modules`
- Version basis: usr/bin/opkg string 'opkg version 0.6.3'; legal_notices opkg, libopkg 0.6.3

### update-rc.d @ 0.8+git  (third-party, script, confidence medium)
- Files: `rootfs/usr/sbin/update-rc.d`, `rootfs/usr/sbin/service`
- Version basis: legal_notices update-rc.d 0.8+git, init-system-helpers-service 1.66

### ca-certificates @ 20260223  (third-party, script, confidence high)
- Files: `rootfs/usr/share/ca-certificates/mozilla/ACCVRAIZ1.crt`, `rootfs/usr/share/ca-certificates/mozilla/AC_RAIZ_FNMT-RCM.crt`, `rootfs/usr/share/ca-certificates/mozilla/AC_RAIZ_FNMT-RCM_SERVIDORES_SEGUROS.crt`, `rootfs/usr/share/ca-certificates/mozilla/ANF_Secure_Server_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Actalis_Authentication_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/AffirmTrust_Commercial.crt`, `rootfs/usr/share/ca-certificates/mozilla/AffirmTrust_Networking.crt`, `rootfs/usr/share/ca-certificates/mozilla/AffirmTrust_Premium.crt`, `rootfs/usr/share/ca-certificates/mozilla/AffirmTrust_Premium_ECC.crt`, `rootfs/usr/share/ca-certificates/mozilla/Amazon_Root_CA_1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Amazon_Root_CA_2.crt`, `rootfs/usr/share/ca-certificates/mozilla/Amazon_Root_CA_3.crt`, `rootfs/usr/share/ca-certificates/mozilla/Amazon_Root_CA_4.crt`, `rootfs/usr/share/ca-certificates/mozilla/Atos_TrustedRoot_2011.crt`, `rootfs/usr/share/ca-certificates/mozilla/Atos_TrustedRoot_Root_CA_ECC_TLS_2021.crt`, `rootfs/usr/share/ca-certificates/mozilla/Atos_TrustedRoot_Root_CA_RSA_TLS_2021.crt`, `rootfs/usr/share/ca-certificates/mozilla/Autoridad_de_Certificacion_Firmaprofesional_CIF_A62634068.crt`, `rootfs/usr/share/ca-certificates/mozilla/BJCA_Global_Root_CA1.crt`, `rootfs/usr/share/ca-certificates/mozilla/BJCA_Global_Root_CA2.crt`, `rootfs/usr/share/ca-certificates/mozilla/Buypass_Class_2_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Buypass_Class_3_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/CA_Disig_Root_R2.crt`, `rootfs/usr/share/ca-certificates/mozilla/CFCA_EV_ROOT.crt`, `rootfs/usr/share/ca-certificates/mozilla/COMODO_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/COMODO_ECC_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/COMODO_RSA_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certainly_Root_E1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certainly_Root_R1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certigna.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certigna_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certum_EC-384_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certum_Trusted_Network_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certum_Trusted_Network_CA_2.crt`, `rootfs/usr/share/ca-certificates/mozilla/Certum_Trusted_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/D-TRUST_BR_Root_CA_1_2020.crt`, `rootfs/usr/share/ca-certificates/mozilla/D-TRUST_BR_Root_CA_2_2023.crt`, `rootfs/usr/share/ca-certificates/mozilla/D-TRUST_EV_Root_CA_1_2020.crt`, `rootfs/usr/share/ca-certificates/mozilla/D-TRUST_EV_Root_CA_2_2023.crt`, `rootfs/usr/share/ca-certificates/mozilla/D-TRUST_Root_Class_3_CA_2_2009.crt`, `rootfs/usr/share/ca-certificates/mozilla/D-TRUST_Root_Class_3_CA_2_EV_2009.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Assured_ID_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Assured_ID_Root_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Assured_ID_Root_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Global_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Global_Root_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Global_Root_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_High_Assurance_EV_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_TLS_ECC_P384_Root_G5.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_TLS_RSA4096_Root_G5.crt`, `rootfs/usr/share/ca-certificates/mozilla/DigiCert_Trusted_Root_G4.crt`, `rootfs/usr/share/ca-certificates/mozilla/Entrust_Root_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/Entrust_Root_Certification_Authority_-_EC1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Entrust_Root_Certification_Authority_-_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/FIRMAPROFESIONAL_CA_ROOT-A_WEB.crt`, `rootfs/usr/share/ca-certificates/mozilla/GDCA_TrustAUTH_R5_ROOT.crt`, `rootfs/usr/share/ca-certificates/mozilla/GLOBALTRUST_2020.crt`, `rootfs/usr/share/ca-certificates/mozilla/GTS_Root_R1.crt`, `rootfs/usr/share/ca-certificates/mozilla/GTS_Root_R2.crt`, `rootfs/usr/share/ca-certificates/mozilla/GTS_Root_R3.crt`, `rootfs/usr/share/ca-certificates/mozilla/GTS_Root_R4.crt`, `rootfs/usr/share/ca-certificates/mozilla/GlobalSign_ECC_Root_CA_-_R4.crt`, `rootfs/usr/share/ca-certificates/mozilla/GlobalSign_ECC_Root_CA_-_R5.crt`, `rootfs/usr/share/ca-certificates/mozilla/GlobalSign_Root_CA_-_R3.crt`, `rootfs/usr/share/ca-certificates/mozilla/GlobalSign_Root_CA_-_R6.crt`, `rootfs/usr/share/ca-certificates/mozilla/GlobalSign_Root_E46.crt`, `rootfs/usr/share/ca-certificates/mozilla/GlobalSign_Root_R46.crt`, `rootfs/usr/share/ca-certificates/mozilla/Go_Daddy_Root_Certificate_Authority_-_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/HARICA_TLS_ECC_Root_CA_2021.crt`, `rootfs/usr/share/ca-certificates/mozilla/HARICA_TLS_RSA_Root_CA_2021.crt`, `rootfs/usr/share/ca-certificates/mozilla/Hellenic_Academic_and_Research_Institutions_ECC_RootCA_2015.crt`, `rootfs/usr/share/ca-certificates/mozilla/Hellenic_Academic_and_Research_Institutions_RootCA_2015.crt`, `rootfs/usr/share/ca-certificates/mozilla/HiPKI_Root_CA_-_G1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Hongkong_Post_Root_CA_3.crt`, `rootfs/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt`, `rootfs/usr/share/ca-certificates/mozilla/ISRG_Root_X2.crt`, `rootfs/usr/share/ca-certificates/mozilla/IdenTrust_Commercial_Root_CA_1.crt`, `rootfs/usr/share/ca-certificates/mozilla/IdenTrust_Public_Sector_Root_CA_1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Izenpe.com.crt`, `rootfs/usr/share/ca-certificates/mozilla/Microsec_e-Szigno_Root_CA_2009.crt`, `rootfs/usr/share/ca-certificates/mozilla/Microsoft_ECC_Root_Certificate_Authority_2017.crt`, `rootfs/usr/share/ca-certificates/mozilla/Microsoft_RSA_Root_Certificate_Authority_2017.crt`, `rootfs/usr/share/ca-certificates/mozilla/NAVER_Global_Root_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/NetLock_Arany_=Class_Gold=_Főtanúsítvány.crt`, `rootfs/usr/share/ca-certificates/mozilla/OISTE_Server_Root_ECC_G1.crt`, `rootfs/usr/share/ca-certificates/mozilla/OISTE_WISeKey_Global_Root_GB_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/OISTE_WISeKey_Global_Root_GC_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/QuoVadis_Root_CA_1_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/QuoVadis_Root_CA_2.crt`, `rootfs/usr/share/ca-certificates/mozilla/QuoVadis_Root_CA_2_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/QuoVadis_Root_CA_3.crt`, `rootfs/usr/share/ca-certificates/mozilla/QuoVadis_Root_CA_3_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/SSL.com_EV_Root_Certification_Authority_ECC.crt`, `rootfs/usr/share/ca-certificates/mozilla/SSL.com_EV_Root_Certification_Authority_RSA_R2.crt`, `rootfs/usr/share/ca-certificates/mozilla/SSL.com_Root_Certification_Authority_ECC.crt`, `rootfs/usr/share/ca-certificates/mozilla/SSL.com_Root_Certification_Authority_RSA.crt`, `rootfs/usr/share/ca-certificates/mozilla/SSL.com_TLS_ECC_Root_CA_2022.crt`, `rootfs/usr/share/ca-certificates/mozilla/SSL.com_TLS_RSA_Root_CA_2022.crt`, `rootfs/usr/share/ca-certificates/mozilla/SZAFIR_ROOT_CA2.crt`, `rootfs/usr/share/ca-certificates/mozilla/Sectigo_Public_Server_Authentication_Root_E46.crt`, `rootfs/usr/share/ca-certificates/mozilla/Sectigo_Public_Server_Authentication_Root_R46.crt`, `rootfs/usr/share/ca-certificates/mozilla/SecureSign_Root_CA12.crt`, `rootfs/usr/share/ca-certificates/mozilla/SecureSign_Root_CA14.crt`, `rootfs/usr/share/ca-certificates/mozilla/SecureSign_Root_CA15.crt`, `rootfs/usr/share/ca-certificates/mozilla/SecureTrust_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Secure_Global_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Security_Communication_ECC_RootCA1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Security_Communication_RootCA2.crt`, `rootfs/usr/share/ca-certificates/mozilla/Starfield_Root_Certificate_Authority_-_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/Starfield_Services_Root_Certificate_Authority_-_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/SwissSign_Gold_CA_-_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/SwissSign_RSA_TLS_Root_CA_2022_-_1.crt`, `rootfs/usr/share/ca-certificates/mozilla/T-TeleSec_GlobalRoot_Class_2.crt`, `rootfs/usr/share/ca-certificates/mozilla/T-TeleSec_GlobalRoot_Class_3.crt`, `rootfs/usr/share/ca-certificates/mozilla/TUBITAK_Kamu_SM_SSL_Kok_Sertifikasi_-_Surum_1.crt`, `rootfs/usr/share/ca-certificates/mozilla/TWCA_CYBER_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/TWCA_Global_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/TWCA_Root_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/Telekom_Security_TLS_ECC_Root_2020.crt`, `rootfs/usr/share/ca-certificates/mozilla/Telekom_Security_TLS_RSA_Root_2023.crt`, `rootfs/usr/share/ca-certificates/mozilla/TeliaSonera_Root_CA_v1.crt`, `rootfs/usr/share/ca-certificates/mozilla/Telia_Root_CA_v2.crt`, `rootfs/usr/share/ca-certificates/mozilla/TrustAsia_Global_Root_CA_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/TrustAsia_Global_Root_CA_G4.crt`, `rootfs/usr/share/ca-certificates/mozilla/TrustAsia_TLS_ECC_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/TrustAsia_TLS_RSA_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/Trustwave_Global_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/Trustwave_Global_ECC_P256_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/Trustwave_Global_ECC_P384_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/TunTrust_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/UCA_Extended_Validation_Root.crt`, `rootfs/usr/share/ca-certificates/mozilla/UCA_Global_G2_Root.crt`, `rootfs/usr/share/ca-certificates/mozilla/USERTrust_ECC_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/USERTrust_RSA_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/_OISTE_Server_Root_RSA_G1.crt`, `rootfs/usr/share/ca-certificates/mozilla/certSIGN_ROOT_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/certSIGN_Root_CA_G2.crt`, `rootfs/usr/share/ca-certificates/mozilla/e-Szigno_Root_CA_2017.crt`, `rootfs/usr/share/ca-certificates/mozilla/ePKI_Root_Certification_Authority.crt`, `rootfs/usr/share/ca-certificates/mozilla/emSign_ECC_Root_CA_-_C3.crt`, `rootfs/usr/share/ca-certificates/mozilla/emSign_ECC_Root_CA_-_G3.crt`, `rootfs/usr/share/ca-certificates/mozilla/emSign_Root_CA_-_C1.crt`, `rootfs/usr/share/ca-certificates/mozilla/emSign_Root_CA_-_G1.crt`, `rootfs/usr/share/ca-certificates/mozilla/vTrus_ECC_Root_CA.crt`, `rootfs/usr/share/ca-certificates/mozilla/vTrus_Root_CA.crt`, `rootfs/etc/ca-certificates.conf`, `rootfs/usr/sbin/update-ca-certificates`
- Version basis: legal_notices ca-certificates PV 20260223; mozilla/*.crt bundle present

### netbase @ 6.4  (third-party, script, confidence medium)
- Files: `rootfs/etc/ethertypes`, `rootfs/etc/protocols`, `rootfs/etc/services`
- Version basis: legal_notices netbase 6.4; etc/protocols, services, ethertypes present

### linux-firmware-imx-sdma @ 20240909  (third-party, firmware-blob, confidence high)
- Files: `rootfs/lib/firmware/imx/sdma/sdma-imx6q.bin`, `rootfs/lib/firmware/imx/sdma/sdma-imx7d.bin`, `rootfs/lib/firmware/LICENSE.sdma_firmware`
- Version basis: legal_notices linux-firmware-imx-sdma-imx6q/imx7d 20240909; firmware files present

### firmware-imx-vpu @ 8.26.1  (third-party, firmware-blob, confidence high)
- Files: `rootfs/lib/firmware/vpu/vpu_fw_imx6d.bin`, `rootfs/lib/firmware/vpu/vpu_fw_imx6q.bin`
- Version basis: legal_notices firmware-imx-vpu-imx6d, -imx6q 8.26.1; vpu_fw_imx6d.bin, vpu_fw_imx6q.bin present (NXP proprietary)

### openssl @ 3.5.6  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libcrypto.so.3`, `rootfs/usr/lib/libssl.so.3`, `rootfs/usr/bin/openssl`, `rootfs/usr/lib/ossl-modules/legacy.so`, `rootfs/etc/ssl/openssl.cnf`, `rootfs/usr/lib/ssl-3/ct_log_list.cnf`, `rootfs/usr/lib/ssl-3/ct_log_list.cnf.dist`, `rootfs/usr/lib/ssl-3/openssl.cnf.dist`
- Version basis: usr/bin/openssl and libcrypto.so.3 banner 'OpenSSL 3.5.6 7 Apr 2026'; legal_notices openssl 3.5.6

### curl @ 8.7.1  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/bin/curl`, `rootfs/usr/lib/libcurl.so.4.8.0`
- Version basis: usr/bin/curl 'curl 8.7.1'; libcurl.so.4.8.0 'libcurl/8.7.1'; legal_notices curl, libcurl 8.7.1

### openssh @ 9.6p1  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/sshd`, `rootfs/usr/bin/scp.openssh`, `rootfs/usr/bin/ssh-keygen`, `rootfs/usr/bin/ssh.openssh`, `rootfs/usr/libexec/sftp-server`, `rootfs/usr/libexec/openssh/sshd_check_keys`, `rootfs/etc/ssh/moduli`, `rootfs/etc/ssh/ssh_config`, `rootfs/etc/ssh/sshd_config`, `rootfs/etc/ssh/sshd_config_readonly`, `rootfs/etc/init.d/sshd`
- Version basis: usr/sbin/sshd and ssh banner 'OpenSSH_9.6p1'; legal_notices openssh 9.6p1

### openvpn @ 2.6.14  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/openvpn`, `rootfs/usr/lib/openvpn/plugins/openvpn-plugin-auth-pam.so`, `rootfs/usr/lib/openvpn/plugins/openvpn-plugin-down-root.so`, `rootfs/etc/openvpn/openssl-legacy.cnf`, `rootfs/etc/init.d/openvpn`
- Version basis: usr/sbin/openvpn banner 'OpenVPN 2.6.14 arm-ked-linux-gnueabi [SSL (OpenSSL)]'; legal_notices openvpn 2.6.14

### lighttpd @ 1.4.74  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/lighttpd`, `rootfs/usr/sbin/lighttpd-angel`, `rootfs/usr/lib/lighttpd/mod_accesslog.so`, `rootfs/usr/lib/lighttpd/mod_cgi.so`, `rootfs/usr/lib/lighttpd/mod_dirlisting.so`, `rootfs/usr/lib/lighttpd/mod_extforward.so`, `rootfs/usr/lib/lighttpd/mod_openssl.so`
- Version basis: usr/lib/lighttpd/mod_*.so and usr/sbin/lighttpd contain 'lighttpd/1.4.74'; legal_notices lighttpd and 5 lighttpd modules 1.4.74

### fcgi @ 2.4.2  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libfcgi++.so.0.0.0`, `rootfs/usr/lib/libfcgi.so.0.0.0`, `rootfs/usr/bin/cgi-fcgi`
- Version basis: libfcgi.so.0.0.0 contains '2.4.2'; legal_notices fcgi 2.4.2

### dbus @ 1.14.10  (third-party, executable, confidence high)
- Files: `rootfs/usr/bin/dbus-cleanup-sockets`, `rootfs/usr/bin/dbus-daemon`, `rootfs/usr/bin/dbus-launch`, `rootfs/usr/bin/dbus-monitor`, `rootfs/usr/bin/dbus-run-session`, `rootfs/usr/bin/dbus-send`, `rootfs/usr/bin/dbus-update-activation-environment`, `rootfs/usr/bin/dbus-uuidgen`, `rootfs/usr/lib/libdbus-1.so.3.32.4`, `rootfs/usr/libexec/dbus-daemon-launch-helper`, `rootfs/etc/dbus-1/session.conf`, `rootfs/etc/dbus-1/system.conf`, `rootfs/etc/init.d/dbus-1`
- Version basis: usr/bin/dbus-daemon and libdbus-1.so.3.32.4 contain '1.14.10'; legal_notices dbus 1.14.10

### avahi @ 0.8  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/avahi-daemon`, `rootfs/usr/bin/avahi-browse`, `rootfs/usr/bin/avahi-publish`, `rootfs/usr/bin/avahi-resolve`, `rootfs/usr/bin/avahi-set-host-name`, `rootfs/usr/lib/libavahi-client.so.3.2.9`, `rootfs/usr/lib/libavahi-common.so.3.5.4`, `rootfs/usr/lib/libavahi-core.so.7.1.0`, `rootfs/etc/avahi/avahi-daemon.conf`, `rootfs/etc/avahi/hosts`, `rootfs/etc/init.d/avahi-daemon`, `rootfs/etc/init.d/avahi-publish`
- Version basis: usr/sbin/avahi-daemon string 'avahi 0.8'; legal_notices avahi-daemon, avahi-utils, libavahi-* 0.8

### libdaemon @ 0.14  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libdaemon.so.0.5.0`
- Version basis: libdaemon.so.0.5.0 embeds 'libdaemon/0.14/libdaemon/dexec'; legal_notices libdaemon 0.14

### nss-mdns @ 0.15.1  (third-party, shared-library, confidence high)
- Files: `rootfs/lib/libnss_mdns.so.2`, `rootfs/lib/libnss_mdns4.so.2`, `rootfs/lib/libnss_mdns4_minimal.so.2`, `rootfs/lib/libnss_mdns6.so.2`, `rootfs/lib/libnss_mdns6_minimal.so.2`, `rootfs/lib/libnss_mdns_minimal.so.2`
- Version basis: lib/libnss_mdns.so.2 embeds 'nss-mdns/0.15.1/src/util.c'; legal_notices libnss-mdns 0.15.1

### ntp @ 4.2.8p17  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/ntpd.ntp`, `rootfs/usr/sbin/tickadj`, `rootfs/etc/ntp.conf.custom`, `rootfs/etc/ntp.conf.default`, `rootfs/etc/ntp.conf.disabled`, `rootfs/etc/init.d/ntpd`
- Version basis: usr/sbin/ntpd.ntp string 'ntpd 4.2.8p17@1.4004-o'; legal_notices ntp, ntp-tickadj 4.2.8p17

### iptables @ 1.8.10  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/xtables-legacy-multi`, `rootfs/usr/lib/xtables/libip6t_DNPT.so`, `rootfs/usr/lib/xtables/libip6t_HL.so`, `rootfs/usr/lib/xtables/libip6t_NETMAP.so`, `rootfs/usr/lib/xtables/libip6t_REJECT.so`, `rootfs/usr/lib/xtables/libip6t_SNPT.so`, `rootfs/usr/lib/xtables/libip6t_ah.so`, `rootfs/usr/lib/xtables/libip6t_dst.so`, `rootfs/usr/lib/xtables/libip6t_eui64.so`, `rootfs/usr/lib/xtables/libip6t_frag.so`, `rootfs/usr/lib/xtables/libip6t_hbh.so`, `rootfs/usr/lib/xtables/libip6t_icmp6.so`, `rootfs/usr/lib/xtables/libip6t_ipv6header.so`, `rootfs/usr/lib/xtables/libip6t_mh.so`, `rootfs/usr/lib/xtables/libip6t_rt.so`, `rootfs/usr/lib/xtables/libip6t_srh.so`, `rootfs/usr/lib/xtables/libipt_CLUSTERIP.so`, `rootfs/usr/lib/xtables/libipt_ECN.so`, `rootfs/usr/lib/xtables/libipt_NETMAP.so`, `rootfs/usr/lib/xtables/libipt_REJECT.so`, `rootfs/usr/lib/xtables/libipt_TTL.so`, `rootfs/usr/lib/xtables/libipt_ULOG.so`, `rootfs/usr/lib/xtables/libipt_ah.so`, `rootfs/usr/lib/xtables/libipt_icmp.so`, `rootfs/usr/lib/xtables/libipt_realm.so`, `rootfs/usr/lib/xtables/libxt_AUDIT.so`, `rootfs/usr/lib/xtables/libxt_CHECKSUM.so`, `rootfs/usr/lib/xtables/libxt_CLASSIFY.so`, `rootfs/usr/lib/xtables/libxt_CONNMARK.so`, `rootfs/usr/lib/xtables/libxt_CONNSECMARK.so`, `rootfs/usr/lib/xtables/libxt_CT.so`, `rootfs/usr/lib/xtables/libxt_DSCP.so`, `rootfs/usr/lib/xtables/libxt_HMARK.so`, `rootfs/usr/lib/xtables/libxt_IDLETIMER.so`, `rootfs/usr/lib/xtables/libxt_LED.so`, `rootfs/usr/lib/xtables/libxt_LOG.so`, `rootfs/usr/lib/xtables/libxt_MARK.so`, `rootfs/usr/lib/xtables/libxt_NAT.so`, `rootfs/usr/lib/xtables/libxt_NFLOG.so`, `rootfs/usr/lib/xtables/libxt_NFQUEUE.so`, `rootfs/usr/lib/xtables/libxt_RATEEST.so`, `rootfs/usr/lib/xtables/libxt_SECMARK.so`, `rootfs/usr/lib/xtables/libxt_SET.so`, `rootfs/usr/lib/xtables/libxt_SYNPROXY.so`, `rootfs/usr/lib/xtables/libxt_TCPMSS.so`, `rootfs/usr/lib/xtables/libxt_TCPOPTSTRIP.so`, `rootfs/usr/lib/xtables/libxt_TEE.so`, `rootfs/usr/lib/xtables/libxt_TOS.so`, `rootfs/usr/lib/xtables/libxt_TPROXY.so`, `rootfs/usr/lib/xtables/libxt_TRACE.so`, `rootfs/usr/lib/xtables/libxt_addrtype.so`, `rootfs/usr/lib/xtables/libxt_bpf.so`, `rootfs/usr/lib/xtables/libxt_cgroup.so`, `rootfs/usr/lib/xtables/libxt_cluster.so`, `rootfs/usr/lib/xtables/libxt_comment.so`, `rootfs/usr/lib/xtables/libxt_connbytes.so`, `rootfs/usr/lib/xtables/libxt_connlimit.so`, `rootfs/usr/lib/xtables/libxt_conntrack.so`, `rootfs/usr/lib/xtables/libxt_cpu.so`, `rootfs/usr/lib/xtables/libxt_dccp.so`, `rootfs/usr/lib/xtables/libxt_devgroup.so`, `rootfs/usr/lib/xtables/libxt_ecn.so`, `rootfs/usr/lib/xtables/libxt_esp.so`, `rootfs/usr/lib/xtables/libxt_hashlimit.so`, `rootfs/usr/lib/xtables/libxt_helper.so`, `rootfs/usr/lib/xtables/libxt_ipcomp.so`, `rootfs/usr/lib/xtables/libxt_iprange.so`, `rootfs/usr/lib/xtables/libxt_ipvs.so`, `rootfs/usr/lib/xtables/libxt_length.so`, `rootfs/usr/lib/xtables/libxt_limit.so`, `rootfs/usr/lib/xtables/libxt_mac.so`, `rootfs/usr/lib/xtables/libxt_multiport.so`, `rootfs/usr/lib/xtables/libxt_nfacct.so`, `rootfs/usr/lib/xtables/libxt_osf.so`, `rootfs/usr/lib/xtables/libxt_owner.so`, `rootfs/usr/lib/xtables/libxt_physdev.so`, `rootfs/usr/lib/xtables/libxt_pkttype.so`, `rootfs/usr/lib/xtables/libxt_policy.so`, `rootfs/usr/lib/xtables/libxt_quota.so`, `rootfs/usr/lib/xtables/libxt_recent.so`, `rootfs/usr/lib/xtables/libxt_rpfilter.so`, `rootfs/usr/lib/xtables/libxt_sctp.so`, `rootfs/usr/lib/xtables/libxt_socket.so`, `rootfs/usr/lib/xtables/libxt_standard.so`, `rootfs/usr/lib/xtables/libxt_statistic.so`, `rootfs/usr/lib/xtables/libxt_string.so`, `rootfs/usr/lib/xtables/libxt_tcp.so`, `rootfs/usr/lib/xtables/libxt_time.so`, `rootfs/usr/lib/xtables/libxt_u32.so`, `rootfs/usr/lib/xtables/libxt_udp.so`, `rootfs/usr/lib/libip4tc.so.2.0.0`, `rootfs/usr/lib/libip6tc.so.2.0.0`, `rootfs/usr/lib/libxtables.so.12.7.0`, `rootfs/etc/init.d/iptables_init`
- Version basis: usr/sbin/xtables-legacy-multi 'iptables v1.8.10'; legal_notices iptables and iptables-module-* 1.8.10

### iproute2 @ 6.7.0  (third-party, executable, confidence high)
- Files: `rootfs/sbin/bridge`, `rootfs/sbin/ip.iproute2`, `rootfs/sbin/rtmon`
- Version basis: sbin/ip.iproute2 contains '6.7.0' with 'iproute2-%s'; legal_notices iproute2, iproute2-ip 6.7.0

### libelf @ 0.191  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libelf-0.191.so`
- Version basis: libelf-0.191.so file name and string '0.191'; legal_notices libelf 0.191 (elfutils)

### libarchive @ 3.7.9  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libarchive.so.13.7.9`, `rootfs/usr/bin/bsdcat`, `rootfs/usr/bin/bsdunzip`
- Version basis: libarchive.so.13.7.9 string 'libarchive 3.7.9'; legal_notices libarchive 3.7.9

### bzip2 @ 1.0.8  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libbz2.so.1.0.8`
- Version basis: libbz2.so.1.0.8 string '1.0.8, 13-Jul-2019'; legal_notices libbz2 1.0.8

### xz @ 5.4.7  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/liblzma.so.5.4.7`
- Version basis: liblzma.so.5.4.7; legal_notices liblzma 5.4.7

### lz4 @ 1.9.4  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/liblz4.so.1.9.4`, `rootfs/usr/bin/lz4`
- Version basis: liblz4.so.1.9.4; usr/bin/lz4 contains '1.9.4'; legal_notices lz4 1.9.4

### lzo @ 2.10  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/liblzo2.so.2.0.0`
- Version basis: liblzo2.so.2.0.0 contains '2.10'; legal_notices lzo 2.10

### zstd @ 1.5.5  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libzstd.so.1.5.5`
- Version basis: libzstd.so.1.5.5 string 'zstd/1.5.5'; legal_notices zstd 1.5.5

### zlib @ 1.3.1  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libz.so.1.3.1`, `slcore/vfs/b/dll/libgzcomp.so`
- Version basis: usr/lib/libz.so.1.3.1 banner 'deflate 1.3.1 Copyright 1995-2024 Jean-loup Gailly and Mark Adler'; legal_notices zlib 1.3.1. slcore/vfs/b/dll/libgzcomp.so statically bundles an older copy, banner 'deflate 1.2.8 Copyright 1995-2013'

### expat @ 2.6.4  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libexpat.so.1.10.0`
- Version basis: libexpat.so.1.10.0 string 'expat_2.6.4'; legal_notices expat 2.6.4

### pcre2 @ 10.43  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libpcre2-8.so.0.12.0`, `rootfs/usr/lib/libpcre2-posix.so.3.0.5`
- Version basis: libpcre2-8.so.0.12.0 string '10.43 2024-02-16'; legal_notices libpcre2 10.43

### sqlite @ 3.45.3  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/bin/sqlite3`, `rootfs/usr/lib/libsqlite3.so.0.8.6`
- Version basis: libsqlite3.so.0.8.6 and usr/bin/sqlite3 source id '2024-04-15 13:34:05 8653b758870e6ef0c...' (= 3.45.3); legal_notices sqlite3 3.45.3

### libmodbus @ 3.1.10  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libmodbus.so.5.1.0`
- Version basis: libmodbus.so.5.1.0 string 'libmodbus/3.1.10'; legal_notices libmodbus 3.1.10

### libgpiod @ 2.1.3  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libgpiod.so.3.1.2`, `rootfs/usr/bin/gpiodetect`, `rootfs/usr/bin/gpioget`, `rootfs/usr/bin/gpioinfo`, `rootfs/usr/bin/gpiomon`, `rootfs/usr/bin/gpionotify`, `rootfs/usr/bin/gpioset`
- Version basis: libgpiod.so.3.1.2 embeds 'libgpiod/2.1.3/lib/chip.c'; legal_notices libgpiod, libgpiod-tools 2.1.3

### i2c-tools @ 4.3  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/i2cdetect.i2c-tools`, `rootfs/usr/sbin/i2cdump.i2c-tools`, `rootfs/usr/sbin/i2cget.i2c-tools`, `rootfs/usr/sbin/i2cset.i2c-tools`, `rootfs/usr/sbin/i2ctransfer.i2c-tools`, `rootfs/usr/lib/libi2c.so.0.1.1`
- Version basis: legal_notices i2c-tools 4.3; libi2c.so.0.1.1 and i2cdetect/i2cdump/i2cget/i2cset/i2ctransfer present

### can-utils @ 2023.03  (third-party, executable, confidence medium)
- Files: `rootfs/usr/bin/candump.can-utils`, `rootfs/usr/bin/cangen`, `rootfs/usr/bin/canplayer`, `rootfs/usr/bin/cansend.can-utils`, `rootfs/usr/bin/cansequence.can-utils`, `rootfs/usr/bin/cansniffer`
- Version basis: legal_notices can-utils 2023.03; candump, cangen, canplayer, cansend, cansequence, cansniffer present

### libsocketcan @ 0.0.12  (third-party, shared-library, confidence medium)
- Files: `rootfs/usr/lib/libsocketcan.so.2.3.1`
- Version basis: libsocketcan.so.2.3.1; legal_notices libsocketcan 0.0.12

### mtd-utils @ 2.1.6  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/eeprog`, `rootfs/usr/sbin/fectest`, `rootfs/usr/sbin/flash_erase`, `rootfs/usr/sbin/flash_eraseall.mtd-utils`, `rootfs/usr/sbin/flash_lock.mtd-utils`, `rootfs/usr/sbin/flash_unlock.mtd-utils`, `rootfs/usr/sbin/flashcp.mtd-utils`, `rootfs/usr/sbin/lsmtd`, `rootfs/usr/sbin/mkfs.ubifs`, `rootfs/usr/sbin/mount.ubifs`, `rootfs/usr/sbin/mtd_debug`, `rootfs/usr/sbin/mtdinfo`, `rootfs/usr/sbin/mtdpart`, `rootfs/usr/sbin/nanddump.mtd-utils`, `rootfs/usr/sbin/nandflipbits`, `rootfs/usr/sbin/nandtest`, `rootfs/usr/sbin/nandwrite.mtd-utils`, `rootfs/usr/sbin/ubiattach.mtd-utils`, `rootfs/usr/sbin/ubiblock`, `rootfs/usr/sbin/ubidetach.mtd-utils`, `rootfs/usr/sbin/ubiformat`, `rootfs/usr/sbin/ubihealthd`, `rootfs/usr/sbin/ubimkvol.mtd-utils`, `rootfs/usr/sbin/ubinfo`, `rootfs/usr/sbin/ubinize`, `rootfs/usr/sbin/ubirename.mtd-utils`, `rootfs/usr/sbin/ubirmvol.mtd-utils`, `rootfs/usr/sbin/ubirsvol.mtd-utils`, `rootfs/usr/sbin/ubiscan`, `rootfs/usr/sbin/ubiupdatevol.mtd-utils`
- Version basis: legal_notices mtd-utils, mtd-utils-ubifs 2.1.6; mkfs.ubifs, ubi* tools, nand* tools present

### mmc-utils @ 0.1+git  (third-party, executable, confidence medium)
- Files: `rootfs/usr/bin/mmc`
- Version basis: legal_notices mmc-utils 0.1+git; usr/bin/mmc present

### phytool @ 2+git  (third-party, executable, confidence medium)
- Files: `rootfs/usr/bin/phytool`
- Version basis: legal_notices phytool 2+git; usr/bin/phytool present

### rng-tools @ 6.16  (third-party, executable, confidence medium)
- Files: `rootfs/usr/sbin/rngd`, `rootfs/usr/bin/randstat`, `rootfs/usr/bin/rngtest`
- Version basis: legal_notices rng-tools 6.16; usr/sbin/rngd present

### libjitterentropy @ 3.4.1  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libjitterentropy.so.3.4.1`
- Version basis: libjitterentropy.so.3.4.1 string '3.4.1'; legal_notices libjitterentropy 3.4.1

### mhash @ 0.9.9.9  (third-party, shared-library, confidence medium)
- Files: `rootfs/usr/lib/libmhash.so.2.0.1`
- Version basis: libmhash.so.2.0.1; legal_notices libmhash 0.9.9.9

### cronie @ 1.7.2  (third-party, executable, confidence high)
- Files: `rootfs/usr/sbin/crond`, `rootfs/usr/bin/cronnext`, `rootfs/usr/bin/crontab`, `rootfs/etc/cron.deny`, `rootfs/etc/crontab`, `rootfs/etc/cron.hourly/check-avahi-publish`, `rootfs/etc/cron.hourly/check-openvpn`, `rootfs/etc/init.d/crond`
- Version basis: usr/sbin/crond string 'cronie 1.7.2'; legal_notices cronie 1.7.2

### beep @ 1.4.12  (third-party, executable, confidence high)
- Files: `rootfs/usr/bin/beep`
- Version basis: usr/bin/beep string 'beep 1.4'; legal_notices beep 1.4.12

### boost @ 1.84.0  (third-party, shared-library, confidence high)
- Files: `rootfs/usr/lib/libboost_atomic.so.1.84.0`, `rootfs/usr/lib/libboost_chrono.so.1.84.0`, `rootfs/usr/lib/libboost_filesystem.so.1.84.0`, `rootfs/usr/lib/libboost_program_options.so.1.84.0`, `rootfs/usr/lib/libboost_regex.so.1.84.0`, `rootfs/usr/lib/libboost_system.so.1.84.0`, `rootfs/usr/lib/libboost_thread.so.1.84.0`, `slcore/vfs/b/viessmann/viessmann_proxy`
- Version basis: libboost_*.so.1.84.0 (7 libraries: atomic, chrono, filesystem, program_options, regex, system, thread); legal_notices boost-* 1.84.0; viessmann_proxy statically uses Boost.Asio/Beast (build paths .../boost/asio/ssl/stream.h, boost/beast/http/parser.h)

### asio @ 1.30.2  (third-party, static, confidence medium)
- Files: `slcore/vfs/b/viessmann/viessmann_proxy`
- Version basis: legal_notices asio 1.30.2; viessmann_proxy built with header-only boost/asio headers (build path .../usr/include/boost/asio/basic_socket.h)

### nlohmann-json @ not stated in image  (third-party, static, confidence high)
- Files: `slcore/vfs/b/viessmann/viessmann_proxy`
- Version basis: mangled symbols 'nlohmann6detail...' and 'nlohmann10basic_json...' in viessmann_proxy; release not stated

### jsoncpp @ 1.9.5  (third-party, shared-library, confidence medium)
- Files: `slcore/vfs/b/dll/libjsoncpp.so`
- Version basis: legal_notices.json 'JsonCpp 1.9.5' with legal_notices/jsoncpp/LICENSE; slcore/vfs/b/dll/libjsoncpp.so is a bundled jsoncpp build (DT_NEEDED jsoncpp.so in slcore), release not printed in binary

### curlcpp @ 3.1  (third-party, static, confidence medium)
- Files: `slcore/vfs/b/slcore`
- Version basis: legal_notices.json 'curlcpp 3.1' with legal_notices/curlcpp/LICENSE; slcore binary carries curlcpp template symbols 'CURL*, CURLoption, Value'

### bcrypt @ not stated in image  (third-party, static, confidence medium)
- Files: `slcore/vfs/b/slcore`
- Version basis: slcore DT_NEEDED/strings 'bcrypt.so.2', 'bcrypto.so.3'; no release printed

### jquery @ 1.11.3  (third-party, web-asset, confidence high)
- Files: `slcore/vfs/b/http2/compressed.js`
- Version basis: compressed.js: jQuery.fn=jQuery.prototype={jquery:"1.11.3"; legal_notices.json 'jQuery JavaScript Library 1.11.3'

### jquery-ui @ 1.11.4  (third-party, web-asset, confidence high)
- Files: `slcore/vfs/b/http2/compressed.js`, `slcore/vfs/b/http2/jquery-ui.css`
- Version basis: compressed.js: $.ui version "1.11.4"; jquery-ui.css banner 'jQuery UI - v1.11.4'; legal_notices.json

### jqplot @ 1.0.8  (third-party, web-asset, confidence high)
- Files: `slcore/vfs/b/http2/compressed.js`, `slcore/vfs/b/http2/jquery.jqplot.css`
- Version basis: compressed.js: $.jqplot.version="1.0.8", revision "1250"; legal_notices.json 'jqPlot Charts 1.0.8'

### jquery-timepicker @ 1.8.2  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/compressed.js`, `slcore/vfs/b/http2/jquery.timepicker.css`
- Version basis: compressed.js contains the jquery-timepicker plugin ($.fn.timepicker.defaults); version from legal_notices.json 'jquery-timepicker 1.8.2'

### jquery.scrollTo @ 1.4.3.1  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/compressed.js`
- Version basis: compressed.js contains $.scrollTo / $scrollTo.defaults; version from legal_notices.json 'jQuery.ScrollTo 1.4.3.1'

### jquery-form @ 3.18  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/compressed.js`
- Version basis: compressed.js contains $.fn.ajaxSubmit ('[jquery.form]' log prefix); version from legal_notices.json 'jQuery Form Plugin 3.18'

### jquery-tipsy @ 1.0.0a  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/compressed.js`
- Version basis: compressed.js contains Tipsy ($.fn.tipsy, 'original-title'); version from legal_notices.json 'jQuery tipsy Plugin 1.0.0a'

### bcrypt.js @ 2.4.0  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/compressed.js`
- Version basis: compressed.js contains the bcrypt.js UMD wrapper (dcodeIO.bcrypt, 'Use bcrypt.setRandomFallback'); version from legal_notices.json 'bcrypt.js 2.4.0'

### dompurify @ 3.1.6  (third-party, web-asset, confidence high)
- Files: `slcore/vfs/b/http2/compressed.js`
- Version basis: compressed.js: DOMPurify.version="3.1.6" (not in legal_notices.json)

### d3 @ 5.9.2  (third-party, web-asset, confidence high)
- Files: `slcore/vfs/b/http2/libs/d3.min.js`
- Version basis: libs/d3.min.js banner 'https://d3js.org v5.9.2'; legal_notices.json 'd3 5.9.2'

### qr-code-generator @ 1.4.0  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/libs/qrcodegen.js`
- Version basis: libs/qrcodegen.js header 'QR Code generator library (JavaScript) Copyright (c) Project Nayuki'; version 1.4.0 from legal_notices.json (file prints none)

### material-icons @ 4.0.0  (third-party, web-asset, confidence medium)
- Files: `slcore/vfs/b/http2/0/images/MaterialIcons-Regular.woff2`
- Version basis: MaterialIcons-Regular.woff2 present; compressed.js references 'Material Icons'; version from legal_notices.json 'Material Icons / Material Symbols 4.0.0'
