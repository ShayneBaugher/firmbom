#!/bin/bash
# Build one Buildroot QEMU defconfig with the corpus B fragment, then copy the truth and the image to /out.
#
#   build-config.sh <defconfig> [source]
#
# Mounts: /work (named volume: buildroot tree, build trees), /dl (download cache, shared), /ccache (shared),
#         /out (per-config results). The 'source' mode only fetches sources (serial pre-fetch step).
set -euo pipefail

CFG="${1:?defconfig name}"
MODE="${2:-build}"
BRVER="${BR_VERSION:-2026.02.3}"
BR="/work/buildroot-${BRVER}"
O="/work/out-${CFG}"
JOBS="${BR_JOBS:-4}"

mkdir -p /work /dl /ccache /out
if [ ! -d "$BR" ]; then
  cd /work
  curl -fsSL -o "buildroot-${BRVER}.tar.gz" "https://buildroot.org/downloads/buildroot-${BRVER}.tar.gz"
  tar -xzf "buildroot-${BRVER}.tar.gz"
  rm -f "buildroot-${BRVER}.tar.gz"
fi

mkdir -p "$O"
make -C "$BR" O="$O" "${CFG}_defconfig"
cat /opt/firmbom/buildroot-fragment.config >> "$O/.config"
make -C "$BR" O="$O" olddefconfig

if [ "$MODE" = "source" ]; then
  make -C "$BR" O="$O" source
  echo "source done for $CFG"
  exit 0
fi

make -C "$BR" O="$O" -j"$JOBS"
make -C "$BR" O="$O" legal-info

DEST="/out/${CFG}"
rm -rf "$DEST"
mkdir -p "$DEST"
cp "$O/images/rootfs.tar" "$DEST/rootfs.tar"
cp "$O/legal-info/manifest.csv" "$DEST/manifest.csv"
cp "$O/build/packages-file-list.txt" "$DEST/packages-file-list.txt"
cp "$O/.config" "$DEST/config"
echo "buildroot ${BRVER}" > "$DEST/BUILDROOT_VERSION"
echo "done ${CFG}"
