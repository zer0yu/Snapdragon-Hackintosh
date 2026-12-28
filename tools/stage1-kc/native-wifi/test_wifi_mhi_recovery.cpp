// SPDX-License-Identifier: MIT
// PR120-W3-MHI model tests (no production wiring).
#include "X1EWifiM3RecoveryPolicy.h"
#include <cstdio>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

int main()
{
    // 1) Normal M3 sleep/wake.
    {
        X1EWifiM3RecoveryState s;
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepEnter);
        CHECK(s.state == kM3Entering && !s.pmFastPathBlocked());
        CHECK(x1eWifiM3EnterSucceeded(&s));
        CHECK(s.state == kM3Suspended && s.entries == 1);
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepAlreadySuspended);
        CHECK(x1eWifiM3SuspendCancelled(&s)); // resume request path
        CHECK(s.state == kM3Exiting);
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepWaitExit);
        CHECK(x1eWifiM3ExitSucceeded(&s));
        CHECK(s.state == kM3Awake && s.exits == 1 && s.cancels == 1);
    }
    // 2) Suspend cancel while entering: back to Awake, no failure/crash.
    {
        X1EWifiM3RecoveryState s;
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepEnter);
        CHECK(x1eWifiM3SuspendCancelled(&s));
        CHECK(s.state == kM3Awake && s.cancels == 1 && s.fails == 0);
        CHECK(x1eWifiM3BeginRecovery(&s) == false);
        // Next sleep is allowed again.
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepEnter);
    }
    // 3) Firmware crash while suspended; recovery success restores Awake.
    {
        X1EWifiM3RecoveryState s;
        x1eWifiM3RequestSleep(&s);
        CHECK(x1eWifiM3EnterSucceeded(&s));
        CHECK(x1eWifiM3FirmwareCrash(&s));
        CHECK(s.state == kM3Crashed && s.crashes == 1);
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepRejectedRecovery);
        CHECK(s.rejectedSleepsDuringRecovery == 1);
        CHECK(x1eWifiM3BeginRecovery(&s));
        CHECK(s.state == kM3Recovering && s.pmFastPathBlocked());
        CHECK(x1eWifiM3RecoverySucceeded(&s));
        CHECK(s.state == kM3Awake && s.recoverySuccesses == 1 && !s.pmFastPathBlocked());
    }
    // 4) Sleep request during recovery is rejected without blocking PM, and does
    //    not issue M3 or advance the recovery state machine.
    {
        X1EWifiM3RecoveryState s;
        x1eWifiM3FirmwareCrash(&s);
        x1eWifiM3BeginRecovery(&s);
        X1EWifiM3State before = s.state;
        uint32_t attempts = s.recoveryAttempts;
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepRejectedRecovery);
        CHECK(s.state == before && s.recoveryAttempts == attempts);
        CHECK(s.rejectedSleepsDuringRecovery == 1);
        CHECK(x1eWifiM3CanEnterNow(&s) == false);
        // Recovery still in progress; exit/success transitions unaffected.
        CHECK(x1eWifiM3RecoverySucceeded(&s));
        CHECK(s.state == kM3Awake && x1eWifiM3CanEnterNow(&s));
    }
    // 5) Recovery failure is retryable; sleep remains rejected until retry succeeds.
    {
        X1EWifiM3RecoveryState s;
        x1eWifiM3FirmwareCrash(&s);
        CHECK(x1eWifiM3BeginRecovery(&s));
        CHECK(x1eWifiM3RecoveryFailed(&s));
        CHECK(s.state == kM3RecoveryFailedRetryable);
        CHECK(s.recoveryFailures == 1);
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepRejectedRecovery);
        CHECK(!x1eWifiM3CanEnterNow(&s));
        CHECK(x1eWifiM3BeginRecovery(&s)); // retry allowed
        CHECK(s.recoveryAttempts == 2);
        CHECK(x1eWifiM3RecoverySucceeded(&s));
        CHECK(s.state == kM3Awake);
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepEnter);
    }
    // Enter failure returns to Awake and is retryable.
    {
        X1EWifiM3RecoveryState s;
        x1eWifiM3RequestSleep(&s);
        CHECK(x1eWifiM3EnterFailed(&s));
        CHECK(s.state == kM3Awake && s.fails == 1);
        CHECK(x1eWifiM3RequestSleep(&s) == kM3SleepEnter);
    }
    if (failures) return 1;
    std::printf("Wi-Fi MHI M3 recovery state model: OK\n");
    return 0;
}
