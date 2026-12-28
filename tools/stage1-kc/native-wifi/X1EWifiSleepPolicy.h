// SPDX-License-Identifier: BSD-2-Clause-Patent
// X1EWifi IOPower kOff policy:
//   - the Wi-Fi worker owns radio/MHI teardown and acknowledges through a late
//     IOPM deadline, so the PM thread is never blocked on MHI;
//   - a failed MHI M3 entry after radio teardown is a lost power saving, not
//     a disk-safety condition: fall back to mode-1 radio-off + park without
//     cancelling system sleep (cancel would make powerd retry every second);
//   - an incomplete radio teardown must not be parked and mislabeled mode-1:
//     restore radio-on/no-park instead, still without cancelling sleep.
#ifndef X1E_WIFI_SLEEP_POLICY_H
#define X1E_WIFI_SLEEP_POLICY_H

#include <stdbool.h>
#include <stdint.h>

static const uint32_t kX1EWifiSleepAckTimeoutUs = 4000000u;
static const uint32_t kX1EWifiSleepBudgetMs = 3000u;
static const uint32_t kX1EWifiSleepStepMs = 2u;
static const uint32_t kX1EWifiM3DrainMs = 30u;

enum x1e_wifi_sleep_plan {
    X1E_WIFI_SLEEP_MODE1_FALLBACK = 0,
    X1E_WIFI_SLEEP_MHI_M3 = 1,
};

static inline enum x1e_wifi_sleep_plan x1eWifiSleepPlan(uint32_t mode, bool radioStopped)
{
    return (mode >= 2u && radioStopped) ? X1E_WIFI_SLEEP_MHI_M3 : X1E_WIFI_SLEEP_MODE1_FALLBACK;
}

static inline uint32_t x1eWifiSleepRemainingMs(uint64_t startMs, uint64_t nowMs,
                                               uint32_t budgetMs = kX1EWifiSleepBudgetMs)
{
    if (nowMs <= startMs) return budgetMs;
    const uint64_t elapsed = nowMs - startMs;
    return elapsed >= budgetMs ? 0u : (uint32_t)(budgetMs - elapsed);
}

static inline uint32_t x1eWifiSleepWaitMs(uint32_t remainingMs)
{
    return remainingMs > kX1EWifiSleepStepMs ? kX1EWifiSleepStepMs : remainingMs;
}

static inline uint32_t x1eWifiSleepM3DrainMs(uint32_t remainingMs)
{
    if (remainingMs == 0u) return 0u;
    if (remainingMs <= kX1EWifiM3DrainMs) return remainingMs / 3u + 1u;
    return kX1EWifiM3DrainMs;
}

#endif
