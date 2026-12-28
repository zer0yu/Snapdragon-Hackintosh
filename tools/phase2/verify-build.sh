#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Phase-2 offline verifier wrapper (V2 artifacts; add --mode sealed for packet).
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd "$(dirname "$0")" && pwd)"
PACKET="${PHASE2_PACKET:-$DIR/..}"
exec python3 "$DIR/verify_packet.py" --packet "$PACKET" "$@"
