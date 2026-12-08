# Builder for corpus B (Buildroot images). Native x86-64 cross compilation; no emulated builds.
FROM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 LC_ALL=C.UTF-8
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential bc binutils bison flex gawk git gzip bzip2 xz-utils unzip zip cpio rsync file \
      wget curl ca-certificates libncurses-dev texinfo perl python3 python3-dev python3-setuptools \
      patch diffutils findutils tar sed make procps ccache libssl-dev pkg-config libtool autoconf \
      automake gettext dos2unix less \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --uid 1000 builder \
 && mkdir -p /work /dl /ccache /out && chown builder:builder /work /dl /ccache /out
USER builder
WORKDIR /home/builder

COPY build-config.sh /usr/local/bin/build-config.sh
COPY buildroot-fragment.config /opt/firmbom/buildroot-fragment.config
ENTRYPOINT ["/bin/bash", "/usr/local/bin/build-config.sh"]
