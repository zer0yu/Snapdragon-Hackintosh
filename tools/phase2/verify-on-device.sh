#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Read-only Phase-2 on-device verifier (no writes/sudo/sleep/reboot).
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd "$(dirname "$0")" && pwd)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "verify-on-device: python3 is required on the target host" >&2
  exit 2
fi
exec python3 "$DIR/verify_on_device.py" "$@"
