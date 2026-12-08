# Builder for corpus G (unpacking completeness). Packages are Debian trixie; the generator is mounted at run time
# from bench/corpora/_g_container.py and bench/corpora/_g_packers.py so that the image carries no corpus logic.
FROM debian:trixie-slim

ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 ca-certificates file \
      squashfs-tools squashfs-tools-ng e2fsprogs \
      gzip xz-utils bzip2 lzop lz4 zstd zip p7zip-full cpio binutils \
      mtd-utils genromfs dosfstools mtools \
      fdisk gdisk util-linux qemu-utils u-boot-tools device-tree-compiler \
      android-sdk-libsparse-utils xorriso genisoimage erofs-utils f2fs-tools \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
