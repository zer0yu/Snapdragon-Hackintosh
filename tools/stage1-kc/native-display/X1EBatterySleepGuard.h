// SPDX-License-Identifier: MIT
// LOG-05 battery status guard: do not publish a transient ExternalConnected=false
// from sleep-time PMIC GLINK/UCSI notifications; accept the first fresh status
// after wake (so a real unplug during sleep is reported within the wake window).
#ifndef X1E_BATTERY_SLEEP_GUARD_H
#define X1E_BATTERY_SLEEP_GUARD_H

#include <stdint.h>

namespace x1e_batt {

static const uint64_t kWakeAcReapplyDeadlineMs = 1000ULL;

struct SleepGuard {
    bool     sleeping = false;
    bool     wakePending = false;
    bool     haveValid = false;
    bool     external = false;
    bool     charging = false;
    bool     full = false;
    bool     limitHeld = false;
    uint64_t wakeStartMs = 0;
    uint32_t holds = 0;
    uint32_t sleepEntries = 0;
    uint32_t wakes = 0;
    uint32_t wakeFreshStatus = 0;

    void beginSleep()
    {
        if (!sleeping) {
            sleeping = true;
            sleepEntries++;
        }
    }

    // Called when waking from system sleep; the next valid status wins even if
    // it reports a genuine AC disconnect that happened during sleep.
    void beginWake(uint64_t nowMs)
    {
        sleeping = false;
        wakePending = true;
        wakeStartMs = nowMs;
        wakes++;
    }

    // Returns true when a sleep-time disconnect report was held back.
    bool filterStatus(bool rawExternal, bool rawCharging, bool rawFull, bool rawLimitHeld,
                      bool &outExternal, bool &outCharging, bool &outFull, bool &outLimitHeld)
    {
        if (wakePending) {
            wakePending = false;
            wakeFreshStatus++;
            outExternal = rawExternal;
            outCharging = rawCharging;
            outFull = rawFull;
            outLimitHeld = rawLimitHeld;
            remember(outExternal, outCharging, outFull, outLimitHeld);
            return false;
        }
        if (sleeping && haveValid && external && !rawExternal) {
            holds++;
            outExternal = external;
            outCharging = charging;
            outFull = full;
            outLimitHeld = limitHeld;
            return true;
        }
        outExternal = rawExternal;
        outCharging = rawCharging;
        outFull = rawFull;
        outLimitHeld = rawLimitHeld;
        remember(outExternal, outCharging, outFull, outLimitHeld);
        return false;
    }

    bool wakeDeadlineExceeded(uint64_t nowMs) const
    {
        return wakePending && nowMs > wakeStartMs &&
               (nowMs - wakeStartMs) > kWakeAcReapplyDeadlineMs;
    }

private:
    void remember(bool ext, bool chg, bool fl, bool lim)
    {
        haveValid = true;
        external = ext;
        charging = chg;
        full = fl;
        limitHeld = lim;
    }
};

} // namespace x1e_batt

#endif // X1E_BATTERY_SLEEP_GUARD_H
