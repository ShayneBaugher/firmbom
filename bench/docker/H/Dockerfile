FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends squashfs-tools e2fsprogs dosfstools mtools genisoimage mtd-utils erofs-utils zstd lz4 lzop p7zip-full cpio \
 && rm -rf /var/lib/apt/lists/*


