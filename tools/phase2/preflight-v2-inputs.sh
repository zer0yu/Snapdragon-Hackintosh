#!/usr/bin/env bash
# V2 input gate. Run inside the Lima Linux VM with env.sh sourced (or after exporting DVM_DIR/X1E_CAMERA_LINUX).
# Prints PASS/BLOCKED per item; never prints identity or firmware contents.
set -u
ROOT="${1:-$PWD}"
: "${DVM_DIR:=$HOME/Documents/Github/xnulinux-dvm}"
: "${X1E_CAMERA_LINUX:=$HOME/src/linux-7.3.8}"
pass=0; blocked=0
ok()   { pass=$((pass+1)); printf 'PASS     %s\n' "$*"; }
bad()  { blocked=$((blocked+1)); printf 'BLOCKED  %s\n' "$*"; }
chk_file() { if [ -s "$1" ]; then ok "$2"; else bad "$2 (missing: $1)"; fi; }
chk_sha() {
  local path="$1" want="$2" label="$3"
  if [ ! -s "$path" ]; then bad "$label (missing: $path)"; return; fi
  local got; got=$(sha256sum "$path" | awk '{print $1}')
  if [ "$got" = "$want" ]; then ok "$label ($got)"; else bad "$label (sha256 $got != $want)"; fi
}
chk_dir() { if [ -d "$1" ]; then ok "$2"; else bad "$2 (missing dir: $1)"; fi; }

[ -d "$ROOT" ] || { echo "BLOCKED repo root missing: $ROOT"; exit 1; }
echo "== V2 input preflight =="
echo "repo=$ROOT"
echo "DVM_DIR=$DVM_DIR"
echo "X1E_CAMERA_LINUX=$X1E_CAMERA_LINUX"
echo "MACOS_SDK=${MACOS_SDK:-}"

# Repo-side inputs
if [ -f "$ROOT/config/machine.env" ]; then
  missing=""
  for k in X1E_SERIAL X1E_MLB X1E_ECID X1E_MAC_PREFIX X1E_ROOT_UUID X1E_BOOT_UUID X1E_APFS_CONTAINER_UUID X1E_NVME_SAFE_FIRST X1E_NVME_SAFE_LAST X1E_NVME_LOG_RING_LBA; do
    v=$(sed -n "s/^${k}=//p" "$ROOT/config/machine.env" | head -1)
    [ -n "$v" ] || missing="$missing $k"
  done
  if [ -z "$missing" ]; then ok "config/machine.env all 10 fields populated (values not printed)"; else bad "config/machine.env empty fields:$missing"; fi
else
  bad "config/machine.env missing"
fi
chk_sha "$ROOT/build/26C62/kc-26C62-vma2.bin" 96d4d0ca6f528aebf92d6ed4cd6c0abce454d044f85d0c89cb117187ff771c3c "Apple 27.3 vma2 kernelcache (build/26C62/kc-26C62-vma2.bin)"
chk_file "$ROOT/build/xnu-x1e/26C62/efi/kc-x1e.macho.trustcache" "27.3 trustcache generated from IPSW"
chk_sha "$ROOT/build/usb4/x1e-usb4-uc.bin" cd4f5929b51f2dbb0b583693ff8d024521c87f0d2e45c7adc142fed976650b99 "USB4 firmware (build/usb4/x1e-usb4-uc.bin)"
chk_file "$ROOT/build/IONetworkingFamily-188/IOEthernetController.h" "IONetworkingFamily-188 headers (no implicit clone)"
chk_file "$ROOT/refs/lenzhang_UniXNU-xiaomipad8pro/tooling/k27/xhci-abi.py" "pinned lenzhang xhci-abi.py"
chk_file "$ROOT/refs/lenzhang_UniXNU-xiaomipad8pro/data/usb-xhci/abi-26C5035r-mac17j.json" "pinned lenzhang xHCI ABI JSON"
if [ -f "$ROOT/refs/lenzhang_UniXNU-xiaomipad8pro/.git/HEAD" ] || [ -d "$ROOT/refs/lenzhang_UniXNU-xiaomipad8pro/.git" ]; then
  ref=$(git -C "$ROOT/refs/lenzhang_UniXNU-xiaomipad8pro" rev-parse HEAD 2>/dev/null)
  [ "$ref" = "223b22cc92e5acff648c715b906cb41df5c450a1" ] && ok "lenzhang ref pinned at ${ref:0:7}" || bad "lenzhang ref at ${ref:-unknown}, expected 223b22cc"
else
  bad "lenzhang ref git metadata missing"
fi
if [ -f "$ROOT/build/ath12k/src/.ref-revision" ]; then
  rev=$(cat "$ROOT/build/ath12k/src/.ref-revision")
  [ "$rev" = "61c3fac122ccfdc54c4adc70eae93c545918928c" ] && ok "ath12k src base ${rev:0:7}" || bad "ath12k src base $rev != 61c3fac"
else
  bad "build/ath12k/src not prepared"
fi
chk_dir "$ROOT/build/ath12k/src/deps/linux" "ath12k locked Linux sources"
chk_dir "$ROOT/build/ath12k/src/deps/freebsd" "ath12k locked FreeBSD sources"
chk_file "$ROOT/build/ath12k/src/deps/wpa_supplicant-2.12/wpa_supplicant/wpa_supplicant.c" "ath12k locked wpa_supplicant sources"
chk_file "$ROOT/build/ath12k/src/out/source-identity.json" "ath12k source-lock verification output"
nobj=$(find "$ROOT/build/ath12k/obj" -maxdepth 1 -name '*.o' 2>/dev/null | wc -l | tr -d ' ')
if [ "$nobj" -ge 100 ]; then ok "ath12k objects built ($nobj .o)"; else bad "ath12k objects not built (found ${nobj:-0})"; fi
if [ -e "$ROOT/build/stage5-wifi/join.txt" ]; then bad "build/stage5-wifi/join.txt must not exist for V2 bundle"; else ok "no build/stage5-wifi/join.txt"; fi

# DVM / toolchain
if [ -f "$DVM_DIR/out/k27/xnu/osfmk/kern/task.c" ] && [ -d "$DVM_DIR/out/k27/xnu/.git" ]; then
  head=$(git -C "$DVM_DIR/out/k27/xnu" rev-parse --short HEAD 2>/dev/null)
  if [ "$head" = "2681bf7" ]; then
    ok "DVM out/k27/xnu baseline tree (2681bf7)"
  else
    bad "DVM xnu HEAD $head != 2681bf7"
  fi
else
  bad "DVM out/k27/xnu baseline tree requires source + .git HEAD=2681bf7"
fi
chk_file "$DVM_DIR/out/x12377/un/build/platform-12377-arm64e/ArmCpu/ArmCpu.cpp" "DVM platform ArmCpu source"
chk_file "$DVM_DIR/out/x12377/un/build/platform-12377-arm64e/ArmDTPlatform/ArmDTPlatform.cpp" "DVM platform ArmDTPlatform source"
chk_file "$DVM_DIR/out/x12377/fakeroot/usr/local/lib/kernel-arm64e/libfirehose_kernel.a" "DVM fakeroot/libfirehose_kernel"
chk_file "$DVM_DIR/out/x12377/gunyah-linux.mk" "DVM gunyah-linux.mk"
[ -d "$DVM_DIR/k27/iig" ] && ok "DVM k27/iig present" || bad "DVM k27/iig missing"
chk_dir "$DVM_DIR/out/x12377/kdk" "DVM KDK headers"
chk_file "$DVM_DIR/toolchains/linux/bin/linux-toolchain.json" "DVM Linux toolchain config"
chk_file "$DVM_DIR/toolchains/linux/bin26/linux-toolchain.json" "DVM bin26 kernel compiler adapters"
chk_dir "$DVM_DIR/toolchains/linux/appleclang/apple-tools" "DVM AppleClang tools"
chk_file "$DVM_DIR/toolchains/sdks/MacOSX26.1.sdk/SDKSettings.json" "DVM MacOSX26.1.sdk"
chk_file "$DVM_DIR/toolchains/sdks/ios-sdks/iPhoneOS26.5.sdk/SDKSettings.json" "iPhoneOS26.5 SDK (kernel adapter)"
chk_file "$DVM_DIR/out/kc/kc27.bin" "DVM out/kc/kc27.bin"
if [ -n "${MACOS_SDK:-}" ] && [ "$MACOS_SDK" = "$DVM_DIR/toolchains/sdks/MacOSX26.1.sdk" ]; then ok "MACOS_SDK points at DVM SDK"; else bad "MACOS_SDK is not DVM SDK (${MACOS_SDK:-unset})"; fi

# Camera offline Linux source
chk_sha "$X1E_CAMERA_LINUX/drivers/media/i2c/ov02c10.c" dad178adde33b0c5f5e179830187e2a42bddb7fa40686ce1a7b906caf14346d3 "Linux v7.3.8 ov02c10.c"
chk_sha "$X1E_CAMERA_LINUX/drivers/media/platform/qcom/camss/camss-csiphy-3ph-1-0.c" 7b1fc8f45d02bd861455ab90ca509e3a688e1714290121e6f7319c8a10091d71 "Linux v7.3.8 camss-csiphy-3ph-1-0.c"
if grep -qx 'VERSION = 7' "$X1E_CAMERA_LINUX/Makefile" 2>/dev/null && grep -qx 'PATCHLEVEL = 3' "$X1E_CAMERA_LINUX/Makefile" && grep -qx 'SUBLEVEL = 8' "$X1E_CAMERA_LINUX/Makefile"; then ok "Linux source root identifies as 7.3.8"; else bad "Linux source root is not 7.3.8"; fi

# Firmware on the build VM
FIRMWARE_ROOT="${FIRMWARE_ROOT:-/lib/firmware}"
chk_file "$FIRMWARE_ROOT/ath12k/WCN7850/hw2.0/amss.bin" "WCN7850 amss.bin"
chk_file "$FIRMWARE_ROOT/ath12k/WCN7850/hw2.0/m3.bin" "WCN7850 m3.bin"
chk_file "$FIRMWARE_ROOT/ath12k/WCN7850/hw2.0/board-2.bin" "WCN7850 board-2.bin"
chk_dir "$FIRMWARE_ROOT/qca" "QCA BT firmware dir"
chk_file "$FIRMWARE_ROOT/qca/hmtbtfw20.tlv" "QCA hmtbtfw20.tlv"
chk_file "$FIRMWARE_ROOT/qcom/x1e80100/LENOVO/83ED/qcdxkmsuc8380.mbn" "83ED GPU zap firmware"
chk_file "$FIRMWARE_ROOT/qcom/gen70500_gmu.bin" "GPU GMU firmware"
chk_file "$FIRMWARE_ROOT/qcom/gen70500_sqe.fw" "GPU SQE firmware"

# Repo state (informational unless missing)
if [ -d "$ROOT/.git" ]; then
  echo "INFO     repo HEAD=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown) dirty_lines=$(git -C "$ROOT" status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
fi
echo "RESULT: $pass passed, $blocked blocked"
[ "$blocked" -eq 0 ]
