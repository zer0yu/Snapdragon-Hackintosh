#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Fail-safe launcher for x1e-npud (Hexagon CDSP/NPU reverse FastRPC daemon),
# adapted from PIANO piano-npud-start.sh (same license; YOGA sysctl probes).
# Exits 0 without launching when disabled, missing runtime files, or when the
# CDSP transport does not become ready in time, preventing launchd crash loops.
set -eu

DISABLED_FILE="${X1E_ANE_DISABLED_FILE:-/private/var/db/x1e-ane-disabled}"
DSP_DIR="${X1E_DSP_DIR:-/usr/local/lib/dsp}"
NPUD_BIN="${X1E_NPUD_BIN:-/usr/local/bin/x1e-npud}"
SYSCTL_BIN="${X1E_SYSCTL_BIN:-/usr/sbin/sysctl}"
SLEEP_BIN="${X1E_SLEEP_BIN:-/bin/sleep}"
READY_TIMEOUT="${X1E_CDSP_READY_TIMEOUT:-20}"

if [ -e "$DISABLED_FILE" ]; then
    echo "x1e-npud-start: disabled via $DISABLED_FILE"
    exit 0
fi

if [ ! -f "$DSP_DIR/fastrpc_shell_unsigned_3" ] || [ ! -f "$DSP_DIR/libx1e_npu_skel.so" ] ||
   [ ! -x "$NPUD_BIN" ]; then
    echo "x1e-npud-start: missing DSP runtime or x1e-npud; skipping"
    exit 0
fi

if [ "${X1E_CDSP_READY_SKIP:-0}" != "1" ]; then
    waited=0
    ready=0
    while [ "$waited" -lt "$READY_TIMEOUT" ]; do
        stats="$("$SYSCTL_BIN" -n debug.x1e_cdsp_stats 2>/dev/null || true)"
        if printf '%s\n' "$stats" | grep -q 'stage=11 glinkUp=1' &&
           printf '%s\n' "$stats" | grep -q 'rootPdStage=5'; then
            ready=1
            break
        fi
        "$SLEEP_BIN" 1
        waited=$((waited + 1))
    done
    if [ "$ready" != "1" ]; then
        echo "x1e-npud-start: CDSP transport not ready after ${READY_TIMEOUT}s; skipping"
        exit 0
    fi
fi

exec "$NPUD_BIN"
