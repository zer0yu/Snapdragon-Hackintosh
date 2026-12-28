# Phase-2 Stage-A verification and one-shot deployment tooling (P2-00)

All files in this directory are authored, committed, and Codex-reviewed by
P2-00. Wave 3 copies these exact bytes into the candidate packet
(`x1e-artifacts-phase2-<release-id>/stage-deploy/`) and verifies their
SHA-256; Wave 4 only re-verifies the copies. The frozen Phase-1 package
`x1e-artifacts-20261228/` and its `stage-b/` scripts are never modified or
reused.

## Files

- `phase2_common.py` — shared fail-closed validators: layered sha256
  manifests, exact frozen trustcache policy (`e005bbf6...`, 4 modules,
  18,810 entries, both custom CDHashes), Mach-O/Objective-C selector
  implementation verification, KC prelink/dependency/personality checks,
  secret/join.txt scans.
- `verify_packet.py` / `verify-build.sh` — read-only offline V2 artifact and
  sealed-packet verifier. `verify-build.sh --packet <dir> --repo
  <Snapdragon-Hackintosh> [--mode v2|sealed] [--dvm-dir <macOS-DroidVM>]
  [--apple-kc <27.3 vma2 KC>] --menubar-app <patched 27.3 26C62 MenuBarAgent.app>
  [--tooling-commit <reviewed P2-00 SHA>] [--run-fixtures]`. The
  `trustcache-executable-mapping` gate is BLOCKED without `--menubar-app`; it
  verifies signed code pages/resources for both architectures
  (`codesign --verify --strict --all-architectures` and per-arch `--verify`),
  computes both architecture CDHashes via `codesign -d` and compares them to
  the frozen trustcache's custom module. Sealed mode additionally requires
  explicit `--repo`, `--tooling-commit` (a `[P2-00]` commit bound to the
  external `--status-file` + `--review-dir` APPROVED record, not just a
  subject/ancestor match), `--frozen-package`, `--status-file` and
  `--review-dir`, forbids `--skip-codesign`, auto-runs negative fixtures,
  requires unique boolean gate records with `verification_kind`
  (`AUTOMATED` vs `MANUAL_STAGE_B_REQUIRED`) and per-gate `evidence/` files
  bound by SHA-256, validates build-info/deployment/tooling/git/build-log/V1
  evidence coherence, and rejects runtime-stage PASS claims. Build logs must
  contain the sanitized actual command output, not only `PHASE2_EVIDENCE`
  markers: sections `PHASE2_BEGIN/END preflight`, `prepare-tree`, `build-kc`
  and `artifacts` (in that order, each `rc=0`) must show the 40 exact
  expected preflight checks/values from `preflight-v2-inputs.sh` (including
  pinned hashes/commits, XNU baseline `2681bf7`, and object count >=100) +
  `RESULT: 40 passed, 0 blocked` + clean repo HEAD,
  actual `xnu <-`/`plat <-` patches and `ready: ... (2681bf7 + N patches)`,
  actual `==> [1/5]`..`==> [5/5]` + `==> KC and ADT build complete!`, and
  actual `sha256sum` output for all four deployed kernel artifacts matching
  the package bytes. Personal `/Users/...` or `/home/...` paths must be
  sanitized to `<VM_HOME>` before logging. Provenance claims that an offline
  verifier cannot prove—fresh VM tree, same-shell context, offline routes,
  single attempt marker, one build with zero exits, VM/toolchain identity—are
  stored in `build-info.json.manual_attestations` as
  `UNVERIFIED_HUMAN_CONFIRMATION_REQUIRED` (`automated_pass=false`) and a
  non-required `manual-build-provenance` gate with status `BLOCKED` pending
  human confirmation; it is never counted as an automated PASS. The patched
  app fixture can be produced offline from a local 27.3 26C62 System volume
  using the existing `tools/macos/dynamic_island.py` patching procedure and
  ad-hoc codesign (never the target device; never committed).
- `verify_on_device.py` / `verify-on-device.sh` — read-only post-boot
   verifier. Fixes Phase-1 sliding-window subtraction (independent log windows
   are never subtracted) and requires positive ANE model compile/inference
   evidence bound to the current boot/verification window and compile→load→
   request handle association for LOG-08 PASS; service-running-without-
   inference, failures (including `compileModel/loadModel rejected by negative
   cache`), stale logs, a baseline cursor captured outside `--window`, or
  unrelated model handles return `PARTIAL`. The `first-boot` baseline cursor
  must be captured within the same `--window` as the runtime check; it also
  records a `prefix_sha256` of bytes up to the cursor offset, and runtime
  reads the log through one fd with before/after fstat stability checks so
  rename rotation or same-inode copy-truncate/rewrite during read cannot be
  mistaken for append-only evidence (missing prefix hash/changed prefix/
  unstable snapshot stays `PARTIAL`). A single read-only snapshot cannot
  distinguish a contrived rewrite that preserves the exact baseline prefix
  and replays old identical success lines; realistic copytruncate empties the
  active log, so stale events are not left after the cursor, and LOG-08
  remains `PARTIAL` unless fresh correlated compile/load/reqdone evidence
  follows within the same boot/window.
   `uname` output omits nodename and bootargs are reduced to safe allowlisted
   keys + hashes; `--strict` returns non-zero unless every selected item is
   PASS. Human read-only collection checklist: `HUMAN-DIAGNOSTICS.md`.
- `phase2_host.py` / `install_phase2_live.py` /
  `install-phase2-live.sh` — manifest-driven one-shot installer. Default
  `APPLY=0` is read-only preflight. Apply requires `APPLY=1 SET_BOOTNEXT=1`
  and `PACKET_MANIFEST_SHA256=<outer manifest-packet.sha256 digest>`.
  Writes only allowlisted payload paths whose old/new hashes differ, omits a
  byte-identical trustcache, takes/verifies a persistent full-ESP/GPT/EFI-vars/
  payload backup before the writable mount, writes a persistent transaction
  journal before the first write, rechecks preconditions on remount, verifies
  readback + exact filesystem delta + protected files, and sets one-shot
  `BootNext=0001` only after payload verification. Zero BootNext writes on any
  failed payload verification. `BootOrder` is never modified.
- `rollback_phase2_live.py` / `rollback-phase2-live.sh` — restore only
   recorded payloads whose current hash matches the new payload (skip old,
   abort unknown); supports a partially applied set; never clears BootNext
   unless `--clear-bootnext <expected>` matches. A partially truncated write
   (unknown current hash) is restorable only with explicit
   `--recover-interrupted` when the persistent transaction journal or an
   interrupted rollback journal records that path as writing/interrupted/failed
   and matches the persistent backup/packet digest; a retry preserves recovery
   authorization for still-partial paths until their restore completes.
- `test_phase2_tools.py` — host/offline negative fixtures (including mocked
   filesystem install/rollback cases). Run with `python3
   test_phase2_tools.py` or `python3 test_phase2_tools.py --json`.
 - `preflight-v2-inputs.sh` — reviewed canonical copy of the offline VM input
   preflight script (same bytes as the workspace operational copy at Wave 3;
   `FIRMWARE_ROOT` defaults to `/lib/firmware`, `ROOT` defaults to `$PWD`).
  It deterministically emits exactly 40 checks (including XNU baseline
  `2681bf7` and lenzhang ref metadata); fixture integration tests execute this
  bundled copy directly and feed its real output into the build-log verifier.
- `phase2-build-capture.sh` — reviewed single-attempt build wrapper executed
  from the frozen VM tree. It enforces offline IPv4/IPv6 routes, reviewed
  preflight script SHA (`fd65b141…`), frozen trustcache SHA (`e005bbf6…`),
  all routing tables/loopback-only interfaces/addresses, HEAD/clean/marker-once,
  then runs `prepare-tree.sh` and `build-kc-x1e.sh`
  in one shell and emits `verification-build.log` with ordered
  `PHASE2_BEGIN/END` preflight/prepare-tree/build-kc/artifacts sections,
  `sha256sum` artifact output, sanitized `<VM_HOME>` paths and all
  `PHASE2_EVIDENCE` markers. `res` paths are never logged raw.

## Human apply contract (Stage B, not executed by the worker)

1. Fresh user authorization bound to release ID, outer
   `manifest-packet.sha256` SHA-256 digest, exact changed paths/old-new
   hashes, and one-shot `BootNext=0001`.
2. Verify packet digests on Ubuntu; run one read-only preflight:

   ```bash
   bash stage-deploy/install-phase2-live.sh \
     --packet "$PWD" --esp-dev /dev/nvme0n1p1 --esp-mnt /mnt/esp-phase2 \
     --backup-dir /mnt/persistent-backup/x1e-phase2-<release-id>
   ```

3. Run one authorized apply with the same command plus
   `APPLY=1 SET_BOOTNEXT=1 PACKET_MANIFEST_SHA256=<digest>` in the
   environment (and `--confirm-packet-sha256 <digest>` if preferred).
4. Any failure stops immediately: preflight mismatches write nothing; apply or
   readback failures perform zero BootNext writes and are recovered only via a
   separate explicit rollback decision using the persistent backup and
   journal.

## Notes

- No network access, cloning, package downloads, device access, or writes to
  `BootOrder`, TOML/EFI/capsule, Windows, firmware, or the frozen Phase-1
  package are performed by this tooling.
 - `verify-on-device.sh` remains read-only (no sudo, sysctl writes, sleep,
   reboot, or ESP writes).
- `manual-build-provenance` is intentionally `BLOCKED`/required=false in a
  sealed packet's `gates.json`; `verify_packet.py --mode sealed` exits 0 when
  all required automated gates PASS while the summary still reports that one
  manual BLOCKED gate. The human must confirm it before deployment
  authorization.
