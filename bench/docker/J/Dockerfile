FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
# Native and cross toolchains for the Juliet builds, plus tools to unpack the IoTGoat image and checksec for the
# hardening comparison. Versions are whatever trixie ships; the build records them in the manifest.
RUN apt-get update && apt-get install -y --no-install-recommends \
      gcc libc6-dev binutils make \
      gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu \
      gcc-arm-linux-gnueabihf libc6-dev-armhf-cross binutils-arm-linux-gnueabihf \
      gcc-mipsel-linux-gnu libc6-dev-mipsel-cross binutils-mipsel-linux-gnu \
      checksec squashfs-tools p7zip-full python3 file ca-certificates \
    && rm -rf /var/lib/apt/lists/*
