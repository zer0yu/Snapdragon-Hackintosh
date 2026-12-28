#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Phase-2 rollback wrapper. Default APPLY=0 (dry-run); supports partial payload sets.
# BootNext is never cleared unless --clear-bootnext <expected> is explicit.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 "$DIR/rollback_phase2_live.py" "$@"
