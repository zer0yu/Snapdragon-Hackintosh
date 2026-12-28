#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Phase-2 one-shot installer wrapper. Default APPLY=0 (read-only preflight).
# Apply requires APPLY=1 SET_BOOTNEXT=1 PACKET_MANIFEST_SHA256=<outer digest>.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$DIR/install_phase2_live.py" "$@"
