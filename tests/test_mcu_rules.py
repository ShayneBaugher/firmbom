"""Libraries inside microcontroller images (data/rules/mcu-rtos.yar and the signatures it extends), on small
synthetic fixtures: instruction sequences assembled by hand, the libraries' own message strings, a lookup table."""

import struct

import pytest

from firmbom.analyze.rules.index import get_database

pytest.importorskip("yara")


def _hits(data: bytes) -> set:
    return {(h.sig, h.version) for h in get_database().yara_hits(data)}


def _strings(*texts: str) -> list:
    return [(i * 64, t) for i, t in enumerate(texts)]


def _code(hexes: str) -> bytes:
    return b"\x00" * 16 + bytes.fromhex(hexes) + b"\x00" * 16


# msr basepri,r0; bl; mov.w r0,#0; msr basepri,r0; ldmia sp!,{r3,r14}; ldr r1,[r3]; ldr r0,[r1];
# ldmia r0!,{r4-r11,r14}; tst lr,#16; it eq; vldmiaeq r0!,{s16-s31}; msr psp,r0
PENDSV_M4_IAR = "80f31188 e8f75dfb 4ff00000 80f31188 bde80840 1968 0868 b0e8f04f 1ef0100f 08bf b0ec108a 80f30988"
# the GCC port: dsb/isb before the call, pop {r0,r3}, Cortex-M3 without r14, isb after msr psp
PENDSV_M3_GCC = "80f31188 bff34f8f bff36f8f 00f0d5fe 4ff00000 80f31188 09bc 1968 0868 b0e8f00f 80f30988"
# cpsid i; bl; cpsie i; pop {r2,r3}; ldr r1,[r2]; ldr r0,[r1] after mrs r0,psp; ldr r3; ldr r2,[r3]; subs; str
PENDSV_M0 = "eff30980 0f4b 1a68 2038 1060 f0c0 08b5 72b6 00f0d5fe 62b6 0cbc 1168 0868"
PENDSV_M33 = "80f31188 bff34f8f bff36f8f 00f0d5fe 4ff00000 80f31188 0a4a 1168 0868 b0e8fc0f 82f30a88 80f30988"


@pytest.mark.parametrize("code", [PENDSV_M4_IAR, PENDSV_M3_GCC, PENDSV_M0, PENDSV_M33])
def test_freertos_named_by_its_context_switch_alone(code):
    assert _hits(_code(code)) == {("freertos", None)}


def test_another_kernels_context_switch_is_not_freertos():
    # raise BASEPRI, call the scheduler, then take the next thread's registers from a pointer kept elsewhere
    other = "80f31188 00f0d5fe 4ff00000 80f31188 d2f800c0 bce8f00f 8cf30988 7047"
    assert _hits(_code(other)) == set()


def test_lwip_needs_two_kinds_of_its_strings():
    server = b"Server: lwIP (http://www.sics.se/~adam/lwip/)\r\n\x00"
    assert _hits(server) == set()  # a client that matches lwIP devices by their header
    assert _hits(server + b"tcpip_thread\x00") == {("lwip", None)}
    assert _hits(b"tcpip_thread\x00sntp_recv: Received Kiss-of-Death\n\x00") == {("lwip", None)}
    assert _hits(b"TCP_PCB_LISTEN\x00TCPIP_MSG_INPKT\x00PBUF_REF/ROM\x00") == {("lwip", None)}
    assert _hits(b"tcpip_thread\x00TCP_PCB_LISTEN\x00") == set()


def test_nanopb_messages():
    messages = [b"parent stream too short", b"invalid wire_type", b"end-of-stream", b"zero tag"]
    assert _hits(b"\x00".join(messages) + b"\x00") == {("nanopb", None)}
    # the generic ones alone are any decoder's
    assert _hits(b"end-of-stream\x00zero tag\x00stream full\x00invalid wire_type\x00") == set()


def test_micro_ecc_api_names_glued_to_code_bytes():
    data = b"\x00uECC_sign() failed\x00\x00FuECC_make_key() failed\x00"
    assert _hits(data) == {("micro_ecc", None)}
    assert _hits(b"\x00uECC_sign() failed\x00") == set()


XTALS = (1000000, 1843200, 2000000, 2457600, 3579545, 3686400, 4000000, 4096000, 4915200, 5000000, 5120000,
         6000000, 6144000, 7372800, 8000000, 8192000, 10000000, 12000000, 12288000, 13560000, 14318180, 16000000,
         16384000, 18000000, 20000000, 24000000, 25000000)


def test_tivaware_crystal_table():
    assert _hits(struct.pack(f"<{len(XTALS)}I", *XTALS)) == {("tivaware", None)}
    assert _hits(struct.pack("<23I", *XTALS[:23]) + bytes(16)) == set()  # StellarisWare's shorter table


@pytest.mark.parametrize("texts,expected", [
    (("[STAT] FreeRTOS.heap free/total", "[SLIB] xQueueReset"), ("freertos", None)),
    (("uECC_sign() failed", "uECC_make_key() failed"), ("micro_ecc", None)),
    (("librail.a",), ("silabs_rail", None)),
    (("lower-mac-rail-802.15.4.c",), ("silabs_rail", None)),
    (("/src/gecko_sdk_4.5.0/protocol/zigbee/stack/zigbee/aps-keys-full.c",), ("emberznet", None)),
    (('{"ezsp_version": "7.5.1.0", "fw_type": "zigbee_ncp"}',), ("emberznet", "7.5.1.0")),
    (("C:/ti/TivaWare_C_Series-2.2.0.295/driverlib/sysctl.c",), ("tivaware", "2.2.0.295")),
])
def test_signature_strings(texts, expected):
    assert expected in {(h.sig, h.version) for h in get_database().scan(_strings(*texts))}


def test_a_release_manifest_line_is_not_the_stack():
    hits = get_database().scan(_strings('        "ezsp_version": "7.5.1.0",', '        "fw_type": "zigbee_ncp",'))
    assert not [h for h in hits if h.sig == "emberznet"]
