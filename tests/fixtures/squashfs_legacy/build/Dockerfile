# Builds the squashfs_legacy test fixtures with the real tools. Commands are in build_fixtures.py.
#
# Two images, one per architecture:
#   linux/amd64  -> little-endian 2.1, 3.1 and 4.0 images (squashfs-tools 2.2-r2 and 3.4 built here, 4.6.1 from
#                   apt), plus big-endian 4.0 images converted from 4.6.1 output by swap_v4.py (NOT tool-built:
#                   squashfs-tools 4.x only writes little-endian v4).
#   linux/s390x  -> big-endian 2.1 and 3.1 images. s390x is a big-endian host, so mksquashfs 2.2/3.4 write
#                   big-endian images natively; no converter is involved.
#
# Tarball hashes are pinned below; the build fails if sourceforge serves anything else.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl python3 xz-utils squashfs-tools \
      zlib1g-dev liblzma-dev liblz4-dev libzstd-dev liblzo2-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/src
RUN mkdir -p /opt/tools \
 && curl -fsSL -o squashfs3.4.tar.gz \
      "https://downloads.sourceforge.net/project/squashfs/squashfs/squashfs3.4/squashfs3.4.tar.gz" \
 && echo "9ea1a9b3bd4f387ca11b5e96f00f8ae996fb81c4c7ad41f7c7f359917628a339  squashfs3.4.tar.gz" | sha256sum -c - \
 && tar xzf squashfs3.4.tar.gz \
 && make -C squashfs3.4/squashfs-tools CFLAGS="-I. -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -D_GNU_SOURCE -O2 -fcommon -fgnu89-inline -include sys/sysmacros.h -w" \
 && install -m 0755 squashfs3.4/squashfs-tools/mksquashfs /opt/tools/mksquashfs-3.4

RUN curl -fsSL -o squashfs2.2-r2.tar.gz \
      "https://downloads.sourceforge.net/project/squashfs/squashfs/squashfs2.2-r2/squashfs2.2-r2.tar.gz" \
 && echo "750a7a4896d782698a0f531ca30582f0ddd365fe317a04c4dd4fa1ce2eb053eb  squashfs2.2-r2.tar.gz" | sha256sum -c - \
 && tar xzf squashfs2.2-r2.tar.gz \
 && make -C squashfs2.2-r2/squashfs-tools mksquashfs CFLAGS="-I. -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -O2 -fcommon -fgnu89-inline -include sys/sysmacros.h -w" \
 && install -m 0755 squashfs2.2-r2/squashfs-tools/mksquashfs /opt/tools/mksquashfs-2.2

# squashfs-tools 4.x from apt (4.6.1 on noble): /usr/bin/mksquashfs

COPY build_fixtures.py swap_v4.py /opt/build/
ENTRYPOINT ["python3", "/opt/build/build_fixtures.py"]
CMD ["/out"]
