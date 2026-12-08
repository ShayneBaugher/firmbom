# Builder for corpus C (static libraries and stripped test programs). Debian trixie cross toolchains on an x86-64
# host: no emulation is needed, because the builds never run the target binaries. The recipes and the builder
# script are mounted at run time from bench/corpora, so the image carries no corpus logic.
FROM debian:trixie-slim

ENV LANG=C.UTF-8 LC_ALL=C.UTF-8 DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential make cmake autoconf automake libtool pkg-config python3 ca-certificates \
      tar bzip2 xz-utils gzip file perl \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu \
      gcc-arm-linux-gnueabihf libc6-dev-armhf-cross binutils-arm-linux-gnueabihf \
      gcc-mipsel-linux-gnu libc6-dev-mipsel-cross binutils-mipsel-linux-gnu \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /work
