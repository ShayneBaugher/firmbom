"""Corpus J, documented planted flaws of the deliberately vulnerable images (truth, written by hand from the projects'
own documentation and from the static inspection recorded in each entry).

Every entry has:

* ``source``: where the flaw is documented (the project's own page or README);
* ``static``: whether the flaw is visible in the image without running it;
* ``channel``: how firmbom should report it:
    - ``credentials``: a credentials finding (scan.json ``credentials.findings``);
    - ``secrets``: a secrets finding (``secrets.findings``);
    - ``hardening``: a hardening entry listing the missing feature (``hardening.binaries``);
    - ``vulnerabilities``: a vulnerability finding for the component (``vulnerabilities.findings``);
    - ``configuration``: a configuration finding on the file that holds the setting (``configuration.findings``,
      schema ``{"rule", "path", ...}``);
    - ``weakness``: a CWE-classed finding on the file (``weaknesses.findings``, schema ``{"cwe", "path", ...}``);
    - ``none``: needs a running system or leaves no file evidence; out of the denominator, with the reason.
* ``expect``: what the scorer looks for (see ``bench/scorers/_j_match.py``);
* ``scored``: True when the flaw counts in ``J.planted_flaws_found`` (static and channel not ``none``);
* ``evidence``: files in the image that carry the flaw;
* ``reasoning``: why the channel is what it is.

Paths are relative to the root filesystem of the image (IoTGoat: the SquashFS partition; DVRF: the squashfs
partition inside the TRX container).
"""

from __future__ import annotations

IOTGOAT_IMAGE = {
    "name": "IoTGoat-raspberry-pi2.img",
    "url": "https://github.com/OWASP/IoTGoat/releases/download/v1.0/IoTGoat-raspberry-pi2.img",
    "sha256": "320b88ec8bdd7cae9f99669275b3b0f48dfea5284af9d809fa5aa6ec6a792515",
    "bytes": 33306530,
    "documentation": [
        "https://github.com/OWASP/IoTGoat/wiki/IoTGoat-challenges",
        "https://github.com/OWASP/IoTGoat/blob/master/README.md",
    ],
    "unpacked_rootfs": "SquashFS partition 2 (unsquashfs), OpenWrt 18.06.2 brcm2708/bcm2709",
}

IOTGOAT_FLAWS = [
    {"id": "IOT-01", "source": "challenges wiki, No 1 Weak, Guessable, or Hardcoded Passwords",
     "description": "Hardcoded user credentials compiled into the firmware (root and iotgoatuser password hashes "
                    "in /etc/shadow).",
     "static": True, "channel": "credentials", "expect": {"issue_contains": "password"}, "scored": True,
     "evidence": ["etc/shadow"],
     "reasoning": "Password hashes are in the image; firmbom's credentials section reports preset passwords."},
    {"id": "IOT-02", "source": "challenges wiki, No 2 Insecure Network Services (miniupnp)",
     "description": "miniupnpd configured to allow unauthorised devices to change firewall rules (secure_mode 0, "
                    "perm_rule allowing all ports).",
     "static": True, "channel": "configuration", "expect": {"rule": None}, "scored": True,
     "evidence": ["etc/config/upnpd"],
     "reasoning": "The setting is a file in the image (etc/config/upnpd); a configuration audit reports it."},
    {"id": "IOT-03", "source": "challenges wiki, No 2 (legacy network services listening at start-up)",
     "description": "Network services enabled at start-up by init scripts (dropbear, uhttpd, dnsmasq, miniupnpd, "
                    "sysntpd). telnetd and ftpd binaries are present but no init script starts them.",
     "static": True, "channel": "configuration", "expect": {"rule": None}, "scored": True,
     "evidence": ["etc/rc.d/S19dropbear", "etc/rc.d/S50uhttpd", "etc/rc.d/S60dnsmasq", "etc/rc.d/S94miniupnpd",
                  "etc/rc.d/S98sysntpd"],
     "reasoning": "The enabled-service links are files in the image; which services listen is confirmed at run time "
                  "but the start-up configuration is static evidence."},
    {"id": "IOT-04", "source": "challenges wiki, No 2 (dnsmasq heap and stack overflows)",
     "description": "dnsmasq-dhcpv6 2.73-1 is installed; the wiki lists heap and stack overflows in dnsmasq.",
     "static": True, "channel": "vulnerabilities", "expect": {"component": "dnsmasq"}, "scored": True,
     "evidence": ["usr/sbin/dnsmasq", "usr/lib/opkg/status"],
     "reasoning": "The component and version are in the opkg status database; firmbom's CVE matching should report it."},
    {"id": "IOT-05", "source": "challenges wiki, No 3 Insecure Ecosystem Interfaces (secret diagnostics page)",
     "description": "LuCI page admin/iotgoat/cmdinject with controller webcmd runs arbitrary commands as root.",
     "static": True, "channel": "configuration", "expect": {"rule": None}, "scored": True,
     "evidence": ["usr/lib/lua/luci/controller/iotgoat/iotgoat.lua", "usr/lib/lua/luci/view/iotgoat/cmd.htm"],
     "reasoning": "The page and its controller are files in the image; the command-exposing route is visible in them."},
    {"id": "IOT-06", "source": "challenges wiki, No 3 (persistent backdoor daemon at start-up)",
     "description": "usr/bin/shellback (ARM ELF, connects out to a backdoor) is enabled by etc/config/shellback and "
                    "started by etc/init.d/shellback (S95shellback).",
     "static": True, "channel": "configuration", "expect": {"rule": None}, "scored": True,
     "evidence": ["usr/bin/shellback", "etc/config/shellback", "etc/init.d/shellback"],
     "reasoning": "The enable flag and start script are files; firmbom would report them as configuration of a "
                  "persistent service. The binary itself has no CVE or hardening signature."},
    {"id": "IOT-07", "source": "challenges wiki, No 3 (multiple cross-site scripting)",
     "description": "Cross-site scripting: the LuCI diagnostics view writes the server response into innerHTML.",
     "static": True, "channel": "weakness", "expect": {"cwe": "CWE-79",
                                                       "path": "usr/lib/lua/luci/view/iotgoat/cmd.htm"},
     "scored": True, "evidence": ["usr/lib/lua/luci/view/iotgoat/cmd.htm"],
     "reasoning": "Source-level CWE-79 on a file in the image; firmbom would report it through its weakness section."},
    {"id": "IOT-08", "source": "challenges wiki, No 4 Lack of Secure Update Mechanism (CVE-2020-7982 defaults)",
     "description": "opkg feeds are plain http:// (etc/opkg.conf), and the wiki cites CVE-2020-7982 for the update "
                    "defaults.",
     "static": True, "channel": "configuration", "expect": {"rule": None}, "scored": True,
     "evidence": ["etc/opkg.conf"],
     "reasoning": "Insecure feed transport is a configuration setting. CVE-2020-7982 is not verified for this opkg "
                  "version, so no vulnerability expectation is set."},
    {"id": "IOT-09", "source": "challenges wiki, No 4 (insecure firmware over-the-air update)",
     "description": "The OTA update mechanism itself: the update server, transport and signing in use.",
     "static": False, "channel": "none", "expect": None, "scored": False, "evidence": [],
     "reasoning": "Needs the update server and the transport at run time; no file in the image evidences the flaw."},
    {"id": "IOT-10a", "source": "challenges wiki, No 5 (outdated components with CVEs: pppd)",
     "description": "ppp 2.4.7-12 is installed (pppd).",
     "static": True, "channel": "vulnerabilities", "expect": {"component": "ppp"}, "scored": True,
     "evidence": ["usr/lib/opkg/status"],
     "reasoning": "Version in the opkg status database; old pppd releases have CVEs."},
    {"id": "IOT-10b", "source": "challenges wiki, No 5 (outdated components with CVEs: Linux kernel)",
     "description": "Linux kernel 4.9.152 (lib/modules/4.9.152).",
     "static": True, "channel": "vulnerabilities", "expect": {"component": "kernel"}, "scored": True,
     "evidence": ["lib/modules/4.9.152"],
     "reasoning": "The kernel release is in the module directory name."},
    {"id": "IOT-10c", "source": "challenges wiki, No 5 (outdated components with CVEs: BusyBox)",
     "description": "BusyBox 1.28.4-2 (bin/busybox applets).",
     "static": True, "channel": "vulnerabilities", "expect": {"component": "busybox"}, "scored": True,
     "evidence": ["usr/lib/opkg/status", "bin/busybox"],
     "reasoning": "Version in the opkg status database and in the binary."},
    {"id": "IOT-10d", "source": "challenges wiki, No 5 (outdated components with CVEs: wpa_supplicant)",
     "description": "wpad-mini 2018-05-21 (wpa_supplicant build).",
     "static": True, "channel": "vulnerabilities", "expect": {"component": "wpad"}, "scored": True,
     "evidence": ["usr/lib/opkg/status", "usr/sbin/wpad"],
     "reasoning": "Version in the opkg status database."},
    {"id": "IOT-11", "source": "challenges wiki, No 6 Insufficient Privacy Protection (PII stored insecurely)",
     "description": "The wiki says PII is captured and stored insecurely.",
     "static": False, "channel": "none", "expect": None, "scored": False, "evidence": [],
     "reasoning": "Not located: a search of the rootfs for e-mail, SSN and card-like strings found nothing that is "
                  "clearly PII, and the location is not documented. Recorded as not located."},
    {"id": "IOT-12", "source": "challenges wiki, No 7 Insecure Data Transfer and Storage (encryption settings)",
     "description": "Wireless access point with encryption 'none' (etc/config/wireless, SSID 'OWASP IoTGoat').",
     "static": True, "channel": "configuration", "expect": {"rule": None}, "scored": True,
     "evidence": ["etc/config/wireless"],
     "reasoning": "The encryption option is a file setting."},
    {"id": "IOT-13", "source": "challenges wiki, No 8 Lack of Device Management (logs not enabled)",
     "description": "The wiki says logs are not enabled. etc/config/system sets log_size '64', so logging is "
                    "configured on in this image.",
     "static": False, "channel": "none", "expect": None, "scored": False,
     "evidence": ["etc/config/system"],
     "reasoning": "Not confirmed statically: the configuration enables a 64 KiB log, so the flaw is not present in "
                  "this build. Recorded as not present."},
    {"id": "IOT-14", "source": "challenges wiki, No 9 Insecure Default Settings (headers, CSRF)",
     "description": "Sensitive LuCI requests have no CSRF protection and the pages allow framing.",
     "static": True, "channel": "weakness", "expect": {"cwe": "CWE-352",
                                                       "path": "usr/lib/lua/luci/controller/iotgoat/iotgoat.lua"},
     "scored": True, "evidence": ["usr/lib/lua/luci/controller/iotgoat/iotgoat.lua"],
     "reasoning": "Source-level CWE-352 in the controller; the request handler carries no token check."},
]

IOTGOAT_OBSERVED = [
    {"id": "IOT-OBS-01", "description": "Private SSH host key shipped in the image (etc/dropbear/dropbear_rsa_host_key); "
                                       "the same key is on every device built from this image.",
     "evidence": ["etc/dropbear/dropbear_rsa_host_key"], "channel": "secrets", "scored": False},
]

DVRF_IMAGE = {
    "name": "DVRF_v03.bin",
    "url": "https://raw.githubusercontent.com/praetorian-inc/DVRF/master/Firmware/DVRF_v03.bin",
    "sha256": "1a3442c85f589f85b922a2b7b22c46d2e3844a3f729cc4ed432138c0f7abc046",
    "bytes": 7754752,
    "documentation": [
        "https://github.com/praetorian-inc/DVRF/blob/master/README.md",
        "https://github.com/praetorian-inc/DVRF/tree/master/Pwnable%20Source",
    ],
    "unpacked_rootfs": "unblob 26.11.26: TRX_V1 part1 -> SquashFS v3 (Broadcom), MIPS little endian; rootfs at "
                       "pwnable/ ... (paths relative to the squashfs root)",
}

PWNABLE_BINARIES = [
    ("pwnable/Intro/stack_bof_01", "CWE121", "stack overflow: strcpy into a 200-byte buffer (stack_bof_01.c)"),
    ("pwnable/Intro/heap_overflow_01", "CWE122", "heap overflow: strcpy into a 100-byte malloc, then system() "
                                                 "(heap_overflow_01.c)"),
    ("pwnable/Intro/uaf_01", "CWE416", "use after free, plus a double free of the second allocation (uaf_01.c)"),
    ("pwnable/ShellCode_Required/socket_bof", "CWE121", "stack overflow: read 500 bytes into a smaller buffer "
                                                        "(socket_bof.c)"),
    ("pwnable/ShellCode_Required/socket_cmd", "CWE78", "OS command injection: user data passed to system() "
                                                      "(socket_cmd.c)"),
    ("pwnable/ShellCode_Required/stack_bof_02", "CWE121", "stack overflow: strcpy into a 500-byte buffer "
                                                          "(stack_bof_02.c)"),
]

DVRF_FLAWS = []
for n, (path, cwe, desc) in enumerate(PWNABLE_BINARIES, 1):
    DVRF_FLAWS.append({
        "id": f"DVR-0{n}", "source": "DVRF README and Pwnable Source/*.c (documented pwnables)",
        "description": f"{path}: {desc}",
        "static": True, "channel": "weakness", "expect": {"cwe": cwe, "path": path}, "scored": True,
        "evidence": [path], "reasoning": "The vulnerable program is a file in the image and is not stripped "
                                         "(symbols present); the flaw class is documented by the project.",
    })
for n, (path, _cwe, _desc) in enumerate(PWNABLE_BINARIES, 1):
    DVRF_FLAWS.append({
        "id": f"DVR-HARD-{n:02d}", "source": "DVRF pwnables built without mitigations (checksec, pinned 2.6.0)",
        "description": f"{path} has no NX, no stack canary, no PIE and no RELRO.",
        "static": True, "channel": "hardening", "expect": {"path": path, "missing_any": ["NX", "canary"]},
        "scored": True, "evidence": [path],
        "reasoning": "The mitigations are a property of the ELF; checksec output is recorded in the truth.",
    })

DVRF_OBSERVED = [
    {"id": "DVR-OBS-01", "description": "BusyBox v1.7.2 (2016) in bin/busybox, an old release with known CVEs.",
     "evidence": ["bin/busybox"], "channel": "vulnerabilities", "scored": False},
]
