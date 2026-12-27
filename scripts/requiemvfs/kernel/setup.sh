#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# RequiemVFS Tier 0A in-tree kernel integration script.
# Run from the kernel source root (the directory containing fs/Kconfig and fs/Makefile,
# e.g. $COMMON_KERNEL_FOLDER in OnePlus_FinaSU_SUSFS).
#
# Usage:
#   ./setup.sh                    # clone RYM-REQUIEM/RequiemVFS (main) and integrate
#   ./setup.sh <ref>              # clone specific branch/tag/commit
#   ./setup.sh --dir /path/to/RequiemVFS
#   ./setup.sh --cleanup          # remove fs/requiemvfs symlink and Kconfig/Makefile hooks

set -euo pipefail

REPO_URL="${REQUIEMVFS_REPO:-https://github.com/RYM-REQUIEM/RequiemVFS.git}"
REF="main"
LOCAL_DIR=""
CLEANUP=0

while [ $# -gt 0 ]; do
    case "$1" in
        --dir)
            LOCAL_DIR="${2:-}"
            shift 2
            ;;
        --cleanup)
            CLEANUP=1
            shift
            ;;
        -h|--help)
            echo "Usage: $0 [--dir /path/to/RequiemVFS | --cleanup | <git-ref>]"
            exit 0
            ;;
        *)
            REF="$1"
            shift
            ;;
    esac
done

[ -f "fs/Kconfig" ] && [ -f "fs/Makefile" ] || {
    echo "ERROR: run $0 from kernel source root (directory containing fs/Kconfig and fs/Makefile)" >&2
    exit 1
}

cleanup_integration() {
    rm -f fs/requiemvfs
    if grep -q 'fs/requiemvfs/Kconfig' fs/Kconfig 2>/dev/null; then
        sed -i '/fs\/requiemvfs\/Kconfig/d' fs/Kconfig
    fi
    if grep -q 'CONFIG_REQUIEM_VFS' fs/Makefile 2>/dev/null; then
        sed -i '/CONFIG_REQUIEM_VFS/d' fs/Makefile
    fi
    echo "[RequiemVFS] Cleaned up in-tree integration."
}

if [ "$CLEANUP" -eq 1 ]; then
    cleanup_integration
    exit 0
fi

if [ -n "$LOCAL_DIR" ]; then
    SRC_ROOT="$(cd "$LOCAL_DIR" && pwd)"
else
    SRC_ROOT="$(pwd)/RequiemVFS"
    if [ -d "$SRC_ROOT/.git" ]; then
        git -C "$SRC_ROOT" fetch --depth 1 origin "$REF"
        git -C "$SRC_ROOT" checkout -q FETCH_HEAD
    else
        rm -rf "$SRC_ROOT"
        git clone --depth 1 --branch "$REF" "$REPO_URL" "$SRC_ROOT" 2>/dev/null || {
            git clone "$REPO_URL" "$SRC_ROOT"
            git -C "$SRC_ROOT" checkout -q "$REF"
        }
    fi
fi

[ -d "$SRC_ROOT/kernel/src" ] || {
    echo "ERROR: $SRC_ROOT/kernel/src not found" >&2
    exit 1
}

# Remove conflicting stock NoMount in-tree hook if present
if [ -L "fs/nomount" ]; then
    echo "[RequiemVFS] Notice: fs/nomount symlink detected. Disable CONFIG_NOMOUNT in defconfig to avoid double-VFS bloat."
fi

ln -sfn "$SRC_ROOT/kernel" fs/requiemvfs

if ! grep -q 'source "fs/requiemvfs/Kconfig"' fs/Kconfig; then
    awk '
        { lines[NR] = $0; if ($0 ~ /^endmenu/) last_end = NR }
        END {
            for (i = 1; i <= NR; i++) {
                if (last_end > 0 && i == last_end)
                    print "source \"fs/requiemvfs/Kconfig\""
                print lines[i]
            }
            if (last_end == 0)
                print "source \"fs/requiemvfs/Kconfig\""
        }
    ' fs/Kconfig > fs/Kconfig.tmp && mv fs/Kconfig.tmp fs/Kconfig
fi

if ! grep -q 'obj-\$(CONFIG_REQUIEM_VFS) += requiemvfs/' fs/Makefile; then
    printf '\nobj-$(CONFIG_REQUIEM_VFS) += requiemvfs/\n' >> fs/Makefile
fi

echo "[RequiemVFS] Tier 0A integrated at fs/requiemvfs -> $SRC_ROOT/kernel"
echo "[RequiemVFS] Enable with: scripts/config --file arch/arm64/configs/gki_defconfig -e REQUIEM_VFS -d NOMOUNT"
