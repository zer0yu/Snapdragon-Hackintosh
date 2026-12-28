#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Single-clean-build capture wrapper for YOGA 83ED Phase-2 Stage A.
# Runs offline route check -> reviewed preflight -> attempt marker ->
# prepare-tree -> build-kc in one VM shell context and emits the exact
# sanitized verification-build.log contract consumed by verify_packet.py.
set -euo pipefail

FRESH_ROOT=""
EXPECTED_HEAD=""
BUILD_LOG=""
PRIVATE_PREFLIGHT_LOG=""
EXPECTED_PREFLIGHT_SHA="fd65b14167e59e72623205a097c44e0cbfb91bac184a5ee5141df896d0b32eea"
EXPECTED_TRUSTCACHE_SHA="e005bbf6e4fe079e357487b28767e1aec0c6384d075c0e51e40a98f2f99d9d25"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --fresh-root) FRESH_ROOT="${2:-}"; shift 2 ;;
    --expected-head) EXPECTED_HEAD="${2:-}"; shift 2 ;;
    --build-log) BUILD_LOG="${2:-}"; shift 2 ;;
    --private-preflight-log) PRIVATE_PREFLIGHT_LOG="${2:-}"; shift 2 ;;
    *)
      echo "usage: $0 --fresh-root DIR --expected-head SHA --build-log FILE --private-preflight-log FILE" >&2
      exit 2
      ;;
  esac
done

if [ -z "$FRESH_ROOT" ] || [ -z "$BUILD_LOG" ] || [ -z "$PRIVATE_PREFLIGHT_LOG" ]; then
  echo "missing required arguments" >&2
  exit 2
fi
[[ "$EXPECTED_HEAD" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid expected head" >&2; exit 2; }
[ -d "$FRESH_ROOT" ] || { echo "fresh root missing" >&2; exit 2; }
FRESH_ROOT="$(cd "$FRESH_ROOT" && pwd)"
: "${DVM_DIR:?DVM_DIR must be set from env.sh}"
: "${X1E_CAMERA_LINUX:?X1E_CAMERA_LINUX must be set from env.sh}"
export X1E_KC_PROFILE="26C62"
export IONETWORKING_DIR="$FRESH_ROOT/build/IONetworkingFamily-188"
export MACOS_SDK="$DVM_DIR/toolchains/sdks/MacOSX26.1.sdk"
export GIT_ALLOW_PROTOCOL=file GIT_TERMINAL_PROMPT=0 GIT_ASKPASS=/bin/false
export http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9
export X1E_USB4=1 WIFI_ADDON=1 KERNEL_CONFIG=DEVELOPMENT KC_ONLY=0
export X1E_WIFI_BUNDLE_REUSE=0

[ -f "$IONETWORKING_DIR/IOEthernetController.h" ] || { echo "missing network headers" >&2; exit 4; }
[ "$(git -C "$FRESH_ROOT" rev-parse HEAD)" = "$EXPECTED_HEAD" ] || { echo "frozen HEAD mismatch" >&2; exit 2; }
MARKER="$FRESH_ROOT/.phase2-build-attempted"
if [ -e "$MARKER" ]; then echo "build attempted before; STOP" >&2; exit 90; fi
[ -z "$(git -C "$FRESH_ROOT" status --porcelain)" ] || { echo "fresh tree not clean" >&2; exit 3; }

PREFLIGHT="$FRESH_ROOT/tools/phase2/preflight-v2-inputs.sh"
[ -f "$PREFLIGHT" ] || { echo "preflight script missing" >&2; exit 8; }
[ "$(sha256sum "$PREFLIGHT" | cut -d' ' -f1)" = "$EXPECTED_PREFLIGHT_SHA" ] || {
  echo "preflight script differs from reviewed P2-00 bytes" >&2; exit 8;
}

OUT_EFI="$FRESH_ROOT/build/xnu-x1e/$X1E_KC_PROFILE/efi"
TC="$OUT_EFI/kc-x1e.macho.trustcache"
[ -f "$TC" ] || { echo "staged trustcache missing" >&2; exit 5; }
[ "$(sha256sum "$TC" | cut -d' ' -f1)" = "$EXPECTED_TRUSTCACHE_SHA" ] || {
  echo "staged trustcache mismatch" >&2; exit 5;
}

# Network must be disabled BEFORE preflight and before the attempt marker.
# Reject any route in ANY routing table except the loopback/local table entries
# on lo, and reject any non-loopback interface/address.
command -v ip >/dev/null 2>&1 || { echo "cannot verify offline" >&2; exit 7; }
V4="$(ip -4 route show table all 2>/dev/null)" || { echo "IPv4 route query failed" >&2; exit 7; }
V6="$(ip -6 route show table all 2>/dev/null)" || { echo "IPv6 route query failed" >&2; exit 7; }
if [ -n "$V4" ]; then
  if ! printf '%s\n' "$V4" | awk '
    NF == 0 { next }
    /^(local 127\.0\.0\.1|local 127\.0\.0\.0\/8|broadcast 127\.0\.0\.0|broadcast 127\.255\.255\.255)([[:space:]]|$)/ && /([[:space:]]|^)dev lo([[:space:]]|$)/ { next }
    { bad=1 }
    END { exit bad ? 1 : 0 }'; then
    echo "VM has an IPv4 route outside loopback/local tables; disconnect network before build" >&2
    exit 7
  fi
fi
if [ -n "$V6" ]; then
  if ! printf '%s\n' "$V6" | awk '
    NF == 0 { next }
    /^((local (::1|fe80::\/10|::ffff:127\.0\.0\.1))|((multicast )?ff00::\/8))([[:space:]]|$)/ && /([[:space:]]|^)dev lo([[:space:]]|$)/ { next }
    { bad=1 }
    END { exit bad ? 1 : 0 }'; then
    echo "VM has an IPv6 route outside loopback/local tables; disconnect network before build" >&2
    exit 7
  fi
fi
UP_LINKS="$(ip -o link show up 2>/dev/null)" || { echo "link query failed" >&2; exit 7; }
if ! printf '%s\n' "$UP_LINKS" | awk 'NF && $2 !~ /^lo:?$/ {bad=1} END {exit bad ? 1 : 0}'; then
  echo "non-loopback interface is up; disconnect network before build" >&2
  exit 7
fi
ADDRS="$(ip -o addr show 2>/dev/null)" || { echo "address query failed" >&2; exit 7; }
if ! printf '%s\n' "$ADDRS" | awk 'NF && $2 !~ /^lo:?$/ {bad=1} END {exit bad ? 1 : 0}'; then
  echo "non-loopback address present; disconnect network before build" >&2
  exit 7
fi

mkdir -p "$(dirname "$BUILD_LOG")" "$(dirname "$PRIVATE_PREFLIGHT_LOG")"
WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/x1e-phase2-build.XXXXXX")"
LOG_TMP="$WORK_TMP/verification-build.log"
cleanup() { rm -rf "$WORK_TMP"; }
trap cleanup EXIT

sanitize() {
  sed -E 's#/(Users|home)/[A-Za-z0-9._-]+#<VM_HOME>#g'
}

printf 'PHASE2_BEGIN preflight\n' >> "$LOG_TMP"
set +e
( cd "$FRESH_ROOT" && bash "$PREFLIGHT" "$FRESH_ROOT" ) > "$PRIVATE_PREFLIGHT_LOG" 2>&1
PF_RC=$?
set -e
sanitize < "$PRIVATE_PREFLIGHT_LOG" >> "$LOG_TMP"
printf 'PHASE2_END preflight rc=%d\n' "$PF_RC" >> "$LOG_TMP"
if [ "$PF_RC" -ne 0 ] || ! grep -qx 'RESULT: 40 passed, 0 blocked' "$PRIVATE_PREFLIGHT_LOG"; then
  echo "preflight is not exactly 40/0" >&2
  exit 6
fi

TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
printf '%s\n' "$TS" > "$MARKER"
sync

run_section() {
  local name="$1"
  shift
  printf 'PHASE2_BEGIN %s\n' "$name" >> "$LOG_TMP"
  local out="$WORK_TMP/${name}.out"
  local rc=0
  set +e
  ( cd "$FRESH_ROOT" && "$@" ) > "$out" 2>&1
  rc=$?
  set -e
  sanitize < "$out" >> "$LOG_TMP"
  printf 'PHASE2_END %s rc=%d\n' "$name" "$rc" >> "$LOG_TMP"
  rm -f "$out"
  return "$rc"
}

if ! run_section prepare-tree bash "$FRESH_ROOT/tools/stage1-kernel/prepare-tree.sh"; then
  echo "prepare-tree failed; build attempt consumed" >&2
  exit 31
fi
if ! run_section build-kc bash "$FRESH_ROOT/tools/stage1-kc/build-kc-x1e.sh"; then
  echo "build-kc failed; build attempt consumed" >&2
  exit 32
fi

[ "$(sha256sum "$TC" | cut -d' ' -f1)" = "$EXPECTED_TRUSTCACHE_SHA" ] || {
  echo "staged trustcache changed during build" >&2; exit 5;
}
for f in "$OUT_EFI/kc-x1e.macho" "$OUT_EFI/kc-x1e.macho.adt" "$OUT_EFI/kc-x1e.macho.gpuaddon" "$TC"; do
  [ -s "$f" ] || { echo "build artifact missing: $(basename "$f")" >&2; exit 33; }
done

printf 'PHASE2_BEGIN artifacts\n' >> "$LOG_TMP"
sha256sum "$OUT_EFI/kc-x1e.macho" "$OUT_EFI/kc-x1e.macho.adt" "$OUT_EFI/kc-x1e.macho.gpuaddon" "$TC" | sanitize >> "$LOG_TMP"
printf 'PHASE2_END artifacts rc=0\n' >> "$LOG_TMP"

KC_SHA="$(sha256sum "$OUT_EFI/kc-x1e.macho" | cut -d' ' -f1)"
ADT_SHA="$(sha256sum "$OUT_EFI/kc-x1e.macho.adt" | cut -d' ' -f1)"
GPU_SHA="$(sha256sum "$OUT_EFI/kc-x1e.macho.gpuaddon" | cut -d' ' -f1)"
cat >> "$LOG_TMP" <<EOF
PHASE2_EVIDENCE frozen_head=$EXPECTED_HEAD
PHASE2_EVIDENCE build_count=1
PHASE2_EVIDENCE build_attempted=true
PHASE2_EVIDENCE source_tree_clean=true
PHASE2_EVIDENCE preflight_result=RESULT: 40 passed, 0 blocked
PHASE2_EVIDENCE prepare_tree_exit=0
PHASE2_EVIDENCE build_kc_exit=0
PHASE2_EVIDENCE staged_trustcache_before=$EXPECTED_TRUSTCACHE_SHA
PHASE2_EVIDENCE staged_trustcache_after=$EXPECTED_TRUSTCACHE_SHA
PHASE2_EVIDENCE kc_sha256=$KC_SHA
PHASE2_EVIDENCE adt_sha256=$ADT_SHA
PHASE2_EVIDENCE gpuaddon_sha256=$GPU_SHA
PHASE2_EVIDENCE trustcache_sha256=$EXPECTED_TRUSTCACHE_SHA
PHASE2_EVIDENCE attempt_marker=$TS
EOF
mv "$LOG_TMP" "$BUILD_LOG"
sync
echo "PHASE2_BUILD_LOG_WRITTEN $BUILD_LOG"
