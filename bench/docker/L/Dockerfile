# Generator image for corpus L (planted secrets). Tools only; the corpus script runs the generator inside it.
# Build: docker build -t firmbom-bench-l-gen:1 bench/docker/L
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 openssl openssh-client gnupg dropbear-bin putty-tools \
      default-jdk-headless ca-certificates \
 && rm -rf /var/lib/apt/lists/*
