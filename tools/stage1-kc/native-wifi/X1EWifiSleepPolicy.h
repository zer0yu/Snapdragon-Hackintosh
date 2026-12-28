// SPDX-License-Identifier: BSD-2-Clause-Patent
// Bounded IOPM kOff budget for X1EWifi (LOG-07). The PM callback must not sit
// through multi-second MHI waits: all kOff phases share one 200 ms deadline,
// while cancelSystemSleep and sleep-mode 1/2 fallback stay intact.
#ifndef X1E_WIFI_SLEEP_POLICY_H
#define X1E_WIFI_SLEEP_POLICY_H

#include <stdint.h>

static const uint32_t kX1EWifiSleepBudgetMs = 200u;
static const uint32_t kX1EWifiSleepStepMs = 10u;
static const uint32_t kX1EWifiM3DrainMs = 30u;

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
