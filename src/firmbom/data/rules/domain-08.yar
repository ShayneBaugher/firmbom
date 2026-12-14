// firmbom YARA rules, lane 08: Hypervisors, separation kernels and containers
// Each rule passed tools gate: firmbom compile, lint, positive samples, zero negative-corpus hits.

rule fb_l08_cloud_hypervisor {
  meta:
    name = "cloud-hypervisor"
    license = "Apache-2.0 AND BSD-3-Clause"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+)"
  strings:
    $v  = /cloud-hypervisor v[0-9]+\.[0-9]+/
    $s1 = "Cloud Hypervisor exited successfully" ascii
    $s2 = "Terminate Cloud Hypervisor on prohibited system calls" ascii
    $s3 = "Launch a cloud-hypervisor VMM" ascii
    $s4 = "Cloud Hypervisor API" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l08_conmon {
  meta:
    name = "conmon"
    license = "Apache-2.0"
    origin = "open-source"
    version = "conmon version (?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /conmon version [0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Failed to write conmon pidfile" ascii
    $s2 = "Invalid LISTEN_PID" ascii
    $s3 = "CONTAINER_PARTIAL_MESSAGE=true" ascii
    $s4 = "recvfd: expected SCM_RIGHTS in cmsg" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l08_criu {
  meta:
    name = "criu"
    license = "GPL-2.0-only"
    origin = "open-source"
  strings:
    $s1 = "criu/cr-dump.c" ascii
    $s2 = "Dumping finished successfully" ascii
    $s3 = "setcap cap_checkpoint_restore+eip %s" ascii
    $s4 = "/etc/criu/default.conf" ascii
    $s5 = "Error (%s:%d): Restoring FAILED." ascii
  condition:
    3 of ($s*)
}


rule fb_l08_crosvm {
  meta:
    name = "crosvm"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "Start a new crosvm instance" ascii
    $s2 = "crosvm run --syslog-tag" ascii
    $s3 = "crosvm.dev/book/devices/input.html" ascii
    $s4 = "Crosvm Virtio Touchscreen" ascii
    $s5 = "Crosvm Virtio Rotary" ascii
  condition:
    2 of ($s*)
}


rule fb_l08_crun {
  meta:
    name = "crun"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+)\\x00{0,8}crun\\x00{0,8}%s version"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}\x00{1,8}crun\x00{1,8}%s version %s/
    $s1 = "run.oci.crun.checkpoint.enabled" ascii
    $s2 = "https://github.com/containers/crun/issues" ascii
    $s3 = "Failed to re-execute libcrun via memory file descriptor" ascii
    $s4 = "run_oci_seccomp_notify_handle_request" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l08_firecracker {
  meta:
    name = "firecracker"
    license = "Apache-2.0"
    origin = "open-source"
  strings:
    $s1 = "Firecracker exiting with error. exit_code=" ascii
    $s2 = "Could not set Firecracker stdout to non-blocking." ascii
    $s3 = "Server: Firecracker API" ascii
    $s4 = "firecracker::api_server" ascii
    $s5 = "Cannot create API kill switch." ascii
  condition:
    3 of ($s*)
}


rule fb_l08_firejail {
  meta:
    name = "firejail"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00{0,3}firejail version"
  strings:
    $v  = /[0-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,3}firejail version %s/
    $s1 = "Error: --allow-debuggers is disabled on Linux kernels prior to 4.8" ascii
    $s2 = "FIREJAIL_CHROOT_X11" ascii
    $s3 = "Error: invalid line %d in firejail configuration file" ascii
    $s4 = "/run/firejail/mnt/oroot" ascii
  condition:
    $v and 2 of ($s*)
}

rule fb_l08_fuse_overlayfs {
  meta:
    name = "fuse-overlayfs"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "FUSE_OVERLAYFS_DISABLE_OVL_WHITEOUT" ascii
    $s2 = "fuse-overlayfs: invalid mapping specified: %s" ascii
    $s3 = "fuse-overlayfs: fuse-overlayfs only supports redirect_dir=off" ascii
    $s4 = "fuse-overlayfs: no mountpoint specified" ascii
    $s5 = "fuse-overlayfs: version %s" ascii
  condition:
    3 of ($s*)
}


rule fb_l08_lxc_version {
  meta:
    extends = "lxc"
    version = "(?P<version>[2-9]\\.[0-9]+\\.[0-9]+)\\x00{0,3}copy destination %s exists"
  strings:
    $v  = /[2-9]\.[0-9]{1,2}\.[0-9]{1,2}\x00{1,3}copy destination %s exists/
    $s1 = "Out of memory setting new lxc path" ascii
    $s2 = "Failed to set environment variable LXC_HOOK_VERSION=%u" ascii
    $s3 = "Error printing out config file name" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l08_minijail {
  meta:
    name = "minijail"
    license = "BSD-3-Clause"
    origin = "open-source"
  strings:
    $s1 = "libminijail[%d]: seccomp(tsync) failed: %m" ascii
    $s2 = "libminijail[%d]: logging seccomp filter failures" ascii
    $s3 = "libminijail[%d]: can only do one of inherit, keep, or set supplementary groups" ascii
    $s4 = "libminijail[%d]: running with (HW)ASan, not setting seccomp filter" ascii
    $s5 = "libminijail[%d]: cannot resolve mount target '%s'" ascii
  condition:
    3 of ($s*)
}


rule fb_l08_passt {
  meta:
    name = "passt"
    license = "GPL-2.0-or-later"
    origin = "open-source"
  strings:
    $s1 = "--netns is for pasta mode only" ascii
    $s2 = "--one-off is for passt mode only" ascii
    $s3 = "Invalid passt-repair path: %s" ascii
    $s4 = "connect it via pasta." ascii
    $s5 = "probe free path starting from /tmp/passt_%i.socket" ascii
  condition:
    3 of ($s*)
}


rule fb_l08_slirp4netns {
  meta:
    name = "slirp4netns"
    license = "GPL-2.0-or-later"
    origin = "open-source"
    version = "(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)\\x00{0,3}slirp4netns version"
  strings:
    $v  = /[0-9]\.[0-9]\.[0-9]\x00{1,3}slirp4netns version %s/
    $s1 = "-e, --exit-fd=FD         specify the FD for terminating slirp4netns" ascii
    $s2 = "do_slirp is exiting" ascii
    $s3 = "bad request: add_hostfwd: slirp_add_hostfwd failed" ascii
  condition:
    $v and 2 of ($s*)
}


rule fb_l08_virtiofsd {
  meta:
    name = "virtiofsd"
    license = "Apache-2.0 AND BSD-3-Clause"
    origin = "open-source"
    version = "Launch a virtiofsd backend\\.(?P<version>[0-9]+\\.[0-9]+\\.[0-9]+)"
  strings:
    $v  = /Launch a virtiofsd backend\.[0-9]+\.[0-9]+\.[0-9]+/
    $s1 = "Waiting for vhost-user socket connection..." ascii
    $s2 = "Client connected, servicing requests" ascii
    $s3 = "Filesystem does not support file handles, falling back to O_PATH FDs" ascii
    $s4 = "Cannot announce submounts, client does not support it" ascii
  condition:
    $v and 2 of ($s*)
}

