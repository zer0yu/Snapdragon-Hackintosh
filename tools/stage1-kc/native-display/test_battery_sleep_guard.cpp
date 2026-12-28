// SPDX-License-Identifier: MIT
#include "X1EBatterySleepGuard.h"
#include <cstdio>

using namespace x1e_batt;
static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

int main()
{
    SleepGuard g;
    bool ext = false, chg = false, full = false, lim = false;
    // First status establishes the last valid state.
    CHECK(!g.filterStatus(true, true, false, false, ext, chg, full, lim));
    CHECK(ext && chg && !full && !lim);
    // Full / limit-charge exception: AC remains external even when charging=false.
    CHECK(!g.filterStatus(true, false, true, true, ext, chg, full, lim));
    CHECK(ext && !chg && full && lim);
    CHECK(!g.filterStatus(true, true, false, false, ext, chg, full, lim));

    // Sleep entry, then a transient firmware disconnect notification: held.
    g.beginSleep();
    CHECK(g.sleepEntries == 1);
    CHECK(g.filterStatus(false, false, false, false, ext, chg, full, lim));
    CHECK(ext && chg && !full && !lim);
    CHECK(g.holds == 1);
    // Repeating the transient notification stays held, counters increase.
    CHECK(g.filterStatus(false, false, false, false, ext, chg, full, lim));
    CHECK(ext && chg && g.holds == 2);
    // A genuine wake-time unplug status is accepted immediately after beginWake.
    g.beginWake(10000);
    CHECK(g.wakes == 1);
    CHECK(g.wakeDeadlineExceeded(11001));
    CHECK(!g.filterStatus(false, false, false, false, ext, chg, full, lim));
    CHECK(!ext && !chg && !full && !lim);
    CHECK(g.wakeFreshStatus == 1);

    // While fully awake, a genuine unplug is never held.
    CHECK(!g.filterStatus(false, false, false, false, ext, chg, full, lim));
    CHECK(!ext && g.holds == 2);

    // Wake deadline: within 1s is not expired, over 1s is.
    g.beginWake(20000);
    CHECK(!g.wakeDeadlineExceeded(20000));
    CHECK(!g.wakeDeadlineExceeded(21000));
    CHECK(g.wakeDeadlineExceeded(21001));
    // Charging plugged during sleep (raw external true) is accepted, not held.
    g.beginSleep();
    CHECK(!g.filterStatus(true, true, false, false, ext, chg, full, lim));
    CHECK(ext && chg);

    // Sleeping with no previous valid status still accepts real state.
    SleepGuard fresh;
    fresh.beginSleep();
    CHECK(!fresh.filterStatus(false, false, false, false, ext, chg, full, lim));
    CHECK(!ext);
    CHECK(fresh.holds == 0);

    if (failures) return 1;
    std::printf("battery sleep guard state model: OK\n");
    return 0;
}
