#!/bin/sh
# Reproduce the IP-FROM localhost authentication bypass in ioos (127.0.0.1:81) in emulation.
# Usage: reproduce.sh <path-to-extracted-rootfs-COPY>
# ioos is run inside a chroot in a private network namespace (no root needed).
# Run it on a COPY of the rootfs: the chroot runs firmware shell scripts.
# Needs: qemu-mipsel with binfmt_misc registered for MIPS (or copy qemu-mipsel into <rootfs>/usr/bin),
#        python3, unshare (util-linux), QEMU_CPU=74Kf.
set -e
R="$1"
[ -d "$R/bin" ] || { echo "usage: $0 <rootfs-copy>"; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
unshare -rmn sh -c "
  ip link set lo up 2>/dev/null
  export QEMU_CPU=74Kf
  chroot '$R' /bin/ioos 81 >/dev/null 2>&1 &
  IOOS_PID=\$!
  sleep 3
  python3 -I '$HERE/check.py'
  kill \$IOOS_PID 2>/dev/null || true
  wait \$IOOS_PID 2>/dev/null || true
"
