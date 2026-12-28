#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Fail-safe bootstrap for x1e-aned, adapted from PIANO piano-ane-bootstrap.sh
# (same BSD-2-Clause-Patent license; YOGA paths/probes, no board values copied).
# Promotes com.x1e.aned only after x1e-npud is online with HMX ready; on any
# failure rolls back to stock com.apple.aned / com.apple.aneuserd. Never exits
# nonzero for readiness failures so launchd does not crash-loop.
set -eu

 DISABLED_FILE="${X1E_ANE_DISABLED_FILE:-/private/var/db/x1e-ane-disabled}"
 DSP_DIR="${X1E_DSP_DIR:-/usr/local/lib/dsp}"
 FW_DSP_DIR="${X1E_FW_DSP_DIR:-/private/var/firmware/qcom/x1e80100/LENOVO/83ED/dsp}"
 ANED_BIN="${X1E_ANED_BIN:-/usr/local/libexec/x1e-aned}"
ANED_PLIST="${X1E_ANED_PLIST:-/Library/LaunchDaemons/com.x1e.aned.plist}"
NPUD_SOCK="${X1E_NPUD_SOCK:-/var/run/x1e-npud.sock}"
ANE_STAT_BIN="${X1E_ANE_STAT_BIN:-/usr/local/bin/x1e-ane-stat}"
DISABLED_DB="${X1E_LAUNCHD_DISABLED_DB:-/private/var/db/com.apple.xpc.launchd/disabled.plist}"
DISABLED_BAK="${X1E_LAUNCHD_DISABLED_BAK:-/private/var/db/x1e-ane-backup-disabled.plist}"
WAIT_TIMEOUT="${X1E_ANE_WAIT_TIMEOUT:-40}"
LAUNCHCTL_BIN="${X1E_LAUNCHCTL_BIN:-/bin/launchctl}"
SYSCTL_BIN="${X1E_SYSCTL_BIN:-/usr/sbin/sysctl}"
SLEEP_BIN="${X1E_SLEEP_BIN:-/bin/sleep}"
APPLE_ANED_PLIST="${X1E_APPLE_ANED_PLIST:-/System/Library/LaunchDaemons/com.apple.aned.plist}"
APPLE_ANEUSERD_PLIST="${X1E_APPLE_ANEUSERD_PLIST:-/System/Library/LaunchDaemons/com.apple.aneuserd.plist}"
LABEL="com.x1e.aned"

rollback_apple_ane() {
    "$SYSCTL_BIN" -w debug.x1e_ane_chipid=0 >/dev/null 2>&1 || true
    "$LAUNCHCTL_BIN" bootout "system/$LABEL" >/dev/null 2>&1 || true
    "$LAUNCHCTL_BIN" disable "system/$LABEL" >/dev/null 2>&1 || true
    "$LAUNCHCTL_BIN" enable system/com.apple.aned >/dev/null 2>&1 || true
    "$LAUNCHCTL_BIN" enable system/com.apple.aneuserd >/dev/null 2>&1 || true
    "$LAUNCHCTL_BIN" bootstrap system "$APPLE_ANED_PLIST" >/dev/null 2>&1 || true
    "$LAUNCHCTL_BIN" bootstrap system "$APPLE_ANEUSERD_PLIST" >/dev/null 2>&1 || true
}

if [ -e "$DISABLED_FILE" ]; then
    echo "x1e-ane-bootstrap: disabled via $DISABLED_FILE; keeping stock ANE"
    rollback_apple_ane
    exit 0
fi

 has_runtime() {
     [ -f "$DSP_DIR/fastrpc_shell_unsigned_3" ] || [ -f "$FW_DSP_DIR/fastrpc_shell_unsigned_3" ]
 }
 has_skel() {
     [ -f "$DSP_DIR/libx1e_npu_skel.so" ] || [ -f "$FW_DSP_DIR/libx1e_npu_skel.so" ]
 }
 if [ ! -x "$ANED_BIN" ] || [ ! -f "$ANED_PLIST" ] || ! has_runtime || ! has_skel; then
    echo "x1e-ane-bootstrap: missing DSP runtime or x1e-aned/plist; keeping stock ANE"
    rollback_apple_ane
    exit 0
fi

waited=0
ready=0
while [ "$waited" -lt "$WAIT_TIMEOUT" ]; do
    if [ -S "$NPUD_SOCK" ] && [ -x "$ANE_STAT_BIN" ]; then
        if "$ANE_STAT_BIN" 2>/dev/null | grep -Eq 'npud.*online.*hmx=1'; then
            ready=1
            break
        fi
    fi
    "$SLEEP_BIN" 1
    waited=$((waited + 1))
done
if [ "$ready" != "1" ]; then
    echo "x1e-ane-bootstrap: x1e-npud HMX not ready after ${WAIT_TIMEOUT}s; keeping stock ANE"
    rollback_apple_ane
    exit 0
fi

if [ ! -f "$DISABLED_BAK" ] && [ -f "$DISABLED_DB" ]; then
    cp -p "$DISABLED_DB" "$DISABLED_BAK" 2>/dev/null || true
fi

"$LAUNCHCTL_BIN" bootout system/com.apple.aned >/dev/null 2>&1 || true
"$LAUNCHCTL_BIN" bootout system/com.apple.aneuserd >/dev/null 2>&1 || true
"$LAUNCHCTL_BIN" disable system/com.apple.aned >/dev/null 2>&1 || true
"$LAUNCHCTL_BIN" disable system/com.apple.aneuserd >/dev/null 2>&1 || true

"$LAUNCHCTL_BIN" bootout "system/$LABEL" >/dev/null 2>&1 || true
"$LAUNCHCTL_BIN" enable "system/$LABEL" >/dev/null 2>&1 || true
"$LAUNCHCTL_BIN" bootstrap system "$ANED_PLIST" >/dev/null 2>&1 || true
"$LAUNCHCTL_BIN" kickstart -k "system/$LABEL" >/dev/null 2>&1 || true

running=0
i=0
while [ "$i" -lt 5 ]; do
    if "$LAUNCHCTL_BIN" print "system/$LABEL" 2>/dev/null | grep -q 'state = running'; then
        running=1
        break
    fi
    "$SLEEP_BIN" 1
    i=$((i + 1))
done

if [ "$running" != "1" ]; then
    echo "x1e-ane-bootstrap: com.x1e.aned failed to reach running state; rolling back to Apple ANE"
    rollback_apple_ane
    exit 0
fi

"$SYSCTL_BIN" -w debug.x1e_ane_chipid=1 >/dev/null 2>&1 || true
echo "x1e-ane-bootstrap: com.x1e.aned running; stock ANE disabled (backup: $DISABLED_BAK)"
