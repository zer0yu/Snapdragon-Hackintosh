// SPDX-License-Identifier: MIT
#include "X1EWifiSleepPolicy.h"
#include <cstdio>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

int main()
{
    CHECK(kX1EWifiSleepBudgetMs == 200u);
    CHECK(x1eWifiSleepRemainingMs(1000, 1000) == 200u);
    CHECK(x1eWifiSleepRemainingMs(1000, 1100) == 100u);
    CHECK(x1eWifiSleepRemainingMs(1000, 1199) == 1u);
    CHECK(x1eWifiSleepRemainingMs(1000, 1200) == 0u);
    CHECK(x1eWifiSleepRemainingMs(1000, 1250) == 0u);
    CHECK(x1eWifiSleepRemainingMs(1000, 900) == 200u); // clock never makes budget grow
    CHECK(x1eWifiSleepWaitMs(0) == 0u);
    CHECK(x1eWifiSleepWaitMs(1) == 1u);
    CHECK(x1eWifiSleepWaitMs(10) == 10u);
    CHECK(x1eWifiSleepWaitMs(199) == 10u);
    CHECK(x1eWifiSleepM3DrainMs(0) == 0u);
    CHECK(x1eWifiSleepM3DrainMs(10) > 0u && x1eWifiSleepM3DrainMs(10) < 10u);
    CHECK(x1eWifiSleepM3DrainMs(200) == 30u);
    if (failures) return 1;
    std::printf("Wi-Fi kOff 200ms budget helpers: OK\n");
    return 0;
}
