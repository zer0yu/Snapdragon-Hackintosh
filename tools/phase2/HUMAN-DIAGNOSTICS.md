# Human Stage-B read-only diagnostic collection checklist (P2-00)

**Worker never runs these commands against the target device.** This is the
offline/static collection contract for a separately authorized human Stage-B
session (one Ubuntu ESP window + macOS read-only post-boot windows). Output
must be redacted (no SSID/BSSID/IP/serial/credentials/hostnames/private paths)
and attached as sanitized evidence. Do not use `debug.x1e_sleep_max=30` for
acceptance.

## Required read-only fields / commands

- Sleep/PM counters: `sysctl machdep.x1e_sleep debug.x1e_sleep_enable debug.x1e_sleep_pd_mode debug.x1e_sleep_rpmh_mask debug.x1e_sleep_pdc_mode debug.x1e_sleep_poll_ms`.
- Wi-Fi sleep/M3 stage evidence: `sysctl debug.x1e_wifi_sleep_mode debug.x1e_wifi_sleep_stats`; `log show` for `X1EWifi`/`ath12k`/`MHI` stage lines; record per-cycle deltas for `m3_ent`, `m3_fail`, `m3_exit`, `cancel`, residency, and `boottime` (never use `sleep_max=30`).
- USB/dock/Type-C: `sysctl debug.x1e_usb_irq_stats debug.x1e_usb_idle_stats debug.x1e_typec_status debug.x1e_usb4_status debug.x1e_flip_status`; `system_profiler SPUSBDataType`; `ioreg -p IOUSB -l -w0` (redact serial numbers); compare display-first/USB-first/boot-attached and powered/unpowered dock.
- USB Audio: `system_profiler SPAudioDataType`; `ioreg -r -c AppleUSBAudioDevice`; `kmutil showloaded` filtered for `AppleUSBAudio`/`IOAudioFamily`/`AppleUSBHostDeviceSupport`; CoreAudio capture probe (30 min, non-silent, verify device UID/format/dropouts); test built-in path unchanged.
- GPU/IOSurface ownership: `sysctl debug.x1e_gpu_diag debug.x1e_gpu_slumber debug.x1e_gpu_rscc_sleep`; `ioreg` for `X1EGpuIdleUnpins`/`X1EGpuSlumberEntries`/`X1EGpuResets`; 30 min multi-app + audio + external display; record `fClientTask=0` counts and wired/BO/fence deltas.
- Hidden Wi-Fi cold join: `log show` (counts/lengths only; never SSID/BSSID) for `SCAN_REQ`/`SCAN_REQ_MULTIPLE` parsing, `missing.count`, `mayProbe`, probe issue/fresh response, `SCAN_DONE` serial, `saved-ssids` membership, current link/AWDL/flags, band (redacted).
- Trackpad timing/ownership: `sysctl debug.x1e_clickpad debug.x1e_trackpad_test debug.x1e_input_boost debug.x1e_touch_native`; aggregate timing histograms (p50/p95/p99 frame interval, max unexplained active-motion gap, dropped/fallback/confidence/clickpad counters); preserve PR #146 semantics.
- I2C HID/touch ownership: `sysctl x1e-touch-native` (read), `ioreg -r -c IOHIDEventDriver -l` (Vendor 10182/Product 291 uniqueness/displayUUID), WindowServer `Invalid event type: 11` counts with positive valid-event delivery counts.
- ANE: `/var/log/x1e-aned.log` (redacted failure counters + compileModel OK / loadModel OK handle+hash / reqdone ok=0|1 lines, bounded tail; correlate handle→model hash internally), `/var/log/x1e-npud.log`, `sysctl debug.x1e_cdsp_stats debug.x1e_ane_chipid`, `launchctl print system/com.x1e.aned`/`com.x1e.npud`. `verify-on-device.sh --phase first-boot --json > first-boot.json` records an ANE log byte-offset cursor (`ane_log_cursor`, same-boot inode/offset/bootstrap epoch/captured epoch); then `--phase runtime --baseline first-boot.json --window <W> --item LOG-08` slices ONLY post-baseline lines in the same boot and internally correlates compileModel OK model hash → loadModel OK handle/hash → reqdone ok=1. The baseline cursor must have been captured within the same `<W>` window as the runtime check (capture `first-boot.json` immediately before the acceptance window; an older cursor returns `PARTIAL`). It records `prefix_sha256` (append-only prefix proof); runtime uses one fd plus pre/post fstat stability checks, so log rename or same-inode copy-truncate/rewrite, missing prefix hash, or a changing log returns `PARTIAL`. `compileModel/loadModel rejected by negative cache` lines count as failures. Output JSON contains only aggregate counts/booleans (no model hashes/handles). Without same-boot/window cursor or positive evidence, or with failures/expired/unrelated records, LOG-08 remains `PARTIAL`.
- VT/hevc wakeups: `sysctl debug.x1e_vpu_status debug.x1e_vtpv_status`; `log show` for `x1e-vt-encoderd` wakeup-limit warnings and decoded frame delivery during WallpaperAerial HEVC; record wakeups/sec and frames without dropping.
- Battery/charging/soak: `sysctl debug.x1e_batt_raw debug.x1e_power`; `pmset -g batt` / `pmset -g log`; 8h/24h raw mWh, 2h+10 sleep/wake, 24h LOG-03/04, 24-72h mixed load (human V5 remains `BLOCKED` until separately executed).
- Boot config: `kern.bootargs` is summarized by the verifier (safe allowlisted tokens only, hashed count); never print full raw bootargs if they may contain serial/private values.
- Existing `verify-on-device.sh` (read-only) `--phase first-boot --json > first-boot.json`, then `--phase runtime --window 10m --baseline first-boot.json --json`; `--strict` exits non-zero unless every selected item is PASS.

## Ongoing item ownership

Fields not yet exposed by the YOGA kernel/userland (e.g., per-stage X1EWifi
timing breakdown, per-interrupt `X1EUsbXhci` counters beyond
`debug.x1e_usb_irq_stats`, VT wake-source attribution) remain `BLOCKED_ON_DEVICE`
for their owning P2-01/P2-02/P2-03/P2-09 items; this checklist records the
required command/fields, not a claim that they are implemented.
