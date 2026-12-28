// SPDX-License-Identifier: MIT
#include "X1EWifiSleepPolicy.h"
#include <cstdio>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

int main()
{
    CHECK(kX1EWifiSleepAckTimeoutUs == 4000000u);
    CHECK(kX1EWifiSleepBudgetMs == 3000u);
    CHECK(kX1EWifiSleepBudgetMs * 1000u < kX1EWifiSleepAckTimeoutUs);
    CHECK(x1eWifiSleepPlan(2u, true) == X1E_WIFI_SLEEP_MHI_M3);
    CHECK(x1eWifiSleepPlan(2u, false) == X1E_WIFI_SLEEP_MODE1_FALLBACK);
    CHECK(x1eWifiSleepPlan(1u, true) == X1E_WIFI_SLEEP_MODE1_FALLBACK);
    CHECK(x1eWifiSleepRemainingMs(1000, 1000) == 3000u);
    CHECK(x1eWifiSleepRemainingMs(1000, 2500) == 1500u);
    CHECK(x1eWifiSleepRemainingMs(1000, 3999) == 1u);
    CHECK(x1eWifiSleepRemainingMs(1000, 4000) == 0u);
    CHECK(x1eWifiSleepRemainingMs(1000, 4250) == 0u);
    CHECK(x1eWifiSleepRemainingMs(1000, 900) == 3000u); // clock never makes budget grow
    CHECK(x1eWifiSleepWaitMs(0) == 0u);
    CHECK(x1eWifiSleepWaitMs(1) == 1u);
    CHECK(x1eWifiSleepWaitMs(2) == 2u);
    CHECK(x1eWifiSleepWaitMs(2999) == 2u);
    CHECK(x1eWifiSleepM3DrainMs(0) == 0u);
    CHECK(x1eWifiSleepM3DrainMs(10) > 0u && x1eWifiSleepM3DrainMs(10) < 10u);
    CHECK(x1eWifiSleepM3DrainMs(3000) == 30u);
    if (failures) return 1;
    std::printf("Wi-Fi async kOff worker budget/fallback helpers: OK\n");
    return 0;
}
