#!/bin/sh
# SPDX-License-Identifier: MIT
# Optional wrappers for the two existing Yoga launchd jobs. RunAtLoad owns
# the single PAS attempt. KeepAlive may restart npud but must never boot PAS.
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

fail() { echo "x1e-npu: $*" >&2; exit 1; }
read_knob() { sysctl -n "debug.x1e_$1" 2>/dev/null; }
set_knob() { sysctl -w "debug.x1e_$1=$2" >/dev/null || fail "cannot set $1"; }

window_ready() {
    pgrep -x WindowServer >/dev/null
}

vpu_ready() {
    case $(read_knob vpu_status) in
        'st=20 err=0 '*' sysErr=0 '* ) return 0 ;;
        *) return 1 ;;
    esac
}

transport_ready() {
    [ "$(read_knob cdsp_fw)" = 1 ] || return 1
    case "$(read_knob cdsp_stats) " in
        'stage=11 glinkUp=1 '*' rootPdStage=5 '*) return 0 ;;
        *) return 1 ;;
    esac
}

npud_ready() {
    transport_ready && [ "$(read_knob cdsp_irq)" = 1 ] &&
        [ "$(read_knob cdsp_coherent)" = 1 ]
}

wait_for() {
    remaining=$2
    while ! "$1"; do
        [ "$remaining" -gt 0 ] || fail "timed out waiting for $1"
        remaining=$((remaining - 1))
        sleep 1
    done
}

case ${0##*/} in
    x1e-npud-launch.sh)
        wait_for npud_ready 180
        exec /usr/local/bin/x1e-npud ;;
    x1e-cdsp-npu-boot.sh) ;;
    *) fail 'Install only as a CDSP boot or npud launch wrapper.' ;;
esac

read_knob cdsp_irq >/dev/null || fail "missing CDSP IRQ support"
read_knob cdsp_coherent >/dev/null || fail "missing CDSP coherency support"

# The VPU and CDSP both initialize the applications SMMU during startup.
# WindowServer can appear long before the first VPU initialization completes.
# VPU33 itself is initialized lazily on the first encode/decode session, so a
# cold boot without video use would otherwise wait forever for st=20.  Request
# the kernel's documented boot+SYS_INIT bring-up once when needed, and let the
# initialized VPU idle-collapse after CDSP has claimed its own SMMU context.
vpu_booted=0
case $(read_knob cdsp_pas) in
    0)
        # Let login settle before taking the VPU SMMU context bank.
        sleep 60
        wait_for window_ready 90
        if ! vpu_ready; then
            set_knob vpu_ctrl 2
            vpu_booted=1
        fi
        wait_for vpu_ready 30
        sleep 3
        window_ready && vpu_ready || fail 'VPU readiness changed'
        [ "$(read_knob cdsp_pas)" = 0 ] || fail 'PAS stage changed'
        echo 'x1e-npu: VPU ready, starting CDSP'
        set_knob cdsp_fw 1
        set_knob cdsp_pas 2 ;;
    11) ;;
    *) fail 'unknown or intermediate PAS stage' ;;
esac
wait_for transport_ready 15
[ "$(read_knob cdsp_irq)" = 1 ] || set_knob cdsp_irq 1
[ "$(read_knob cdsp_coherent)" = 1 ] || set_knob cdsp_coherent 1
npud_ready || fail 'CDSP settings did not take effect'
if [ "$vpu_booted" = 1 ]; then
    set_knob vpu_ctrl 101
fi
echo 'x1e-npu: transport ready'
