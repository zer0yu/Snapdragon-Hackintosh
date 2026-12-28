// SPDX-License-Identifier: BSD-2-Clause-Patent
// PR120-W3-MHI diagnostic/state model for LOG-07. This is a model-only policy
// (no production wiring): it separates normal MHI M3 sleep, suspend cancel,
// firmware crash, recovery-in-progress sleep requests (recovery waits must not
// enter the PM fast path) and retryable recovery failure.
#ifndef X1E_WIFI_M3_RECOVERY_POLICY_H
#define X1E_WIFI_M3_RECOVERY_POLICY_H

#include <stdint.h>

enum X1EWifiM3State {
    kM3Awake = 0,
    kM3Entering = 1,
    kM3Suspended = 2,
    kM3Exiting = 3,
    kM3Crashed = 4,
    kM3Recovering = 5,
    kM3RecoveryFailedRetryable = 6,
};

enum X1EWifiM3SleepDecision {
    kM3SleepEnter = 0,               // issue MHI M3 enter from Awake
    kM3SleepAlreadySuspended = 1,    // already in M3; no work
    kM3SleepWaitExit = 2,            // exiting/cancelling; caller waits briefly
    kM3SleepRejectedRecovery = 3,    // crash/recovery/recovery-failed: skip M3, never wait in PM callback
    kM3SleepRejectedTransition = 4,  // duplicate enter request
};

struct X1EWifiM3RecoveryState {
    X1EWifiM3State state = kM3Awake;
    uint32_t entries = 0;            // successful M3 enters
    uint32_t exits = 0;              // successful M3 exits
    uint32_t fails = 0;              // enter/exit failures
    uint32_t cancels = 0;            // suspend cancels
    uint32_t crashes = 0;            // firmware crashes observed
    uint32_t recoveryAttempts = 0;
    uint32_t recoverySuccesses = 0;
    uint32_t recoveryFailures = 0;
    uint32_t rejectedSleepsDuringRecovery = 0;
    bool pmFastPathBlocked() const { return state == kM3Recovering; }
};

static inline X1EWifiM3SleepDecision x1eWifiM3RequestSleep(X1EWifiM3RecoveryState *s)
{
    if (!s) return kM3SleepRejectedTransition;
    switch (s->state) {
    case kM3Awake:
        s->state = kM3Entering;
        return kM3SleepEnter;
    case kM3Suspended:
        return kM3SleepAlreadySuspended;
    case kM3Entering:
        return kM3SleepRejectedTransition;
    case kM3Exiting:
        return kM3SleepWaitExit;
    case kM3Crashed:
    case kM3Recovering:
    case kM3RecoveryFailedRetryable:
        s->rejectedSleepsDuringRecovery++;
        return kM3SleepRejectedRecovery;
    }
    return kM3SleepRejectedTransition;
}

static inline bool x1eWifiM3EnterSucceeded(X1EWifiM3RecoveryState *s)
{
    if (!s || s->state != kM3Entering) return false;
    s->state = kM3Suspended;
    s->entries++;
    return true;
}

static inline bool x1eWifiM3EnterFailed(X1EWifiM3RecoveryState *s)
{
    if (!s || s->state != kM3Entering) return false;
    // Existing m3-sleep patch re-enables CE/HIF IRQs and returns to Awake with
    // an error state, leaving the next sleep attempt retryable.
    s->state = kM3Awake;
    s->fails++;
    return true;
}

static inline bool x1eWifiM3SuspendCancelled(X1EWifiM3RecoveryState *s)
{
    if (!s) return false;
    if (s->state == kM3Entering) {
        s->state = kM3Awake;
        s->cancels++;
        return true;
    }
    if (s->state == kM3Suspended) {
        s->state = kM3Exiting;
        s->cancels++;
        return true;
    }
    return false;
}

static inline bool x1eWifiM3ExitSucceeded(X1EWifiM3RecoveryState *s)
{
    if (!s || s->state != kM3Exiting) return false;
    s->state = kM3Awake;
    s->exits++;
    return true;
}

static inline bool x1eWifiM3ExitFailed(X1EWifiM3RecoveryState *s)
{
    if (!s || s->state != kM3Exiting) return false;
    s->state = kM3Awake; // production force-resumes or logs error; retryable
    s->fails++;
    return true;
}

static inline bool x1eWifiM3FirmwareCrash(X1EWifiM3RecoveryState *s)
{
    if (!s) return false;
    if (s->state == kM3RecoveryFailedRetryable || s->state == kM3Recovering)
        return false;
    s->state = kM3Crashed;
    s->crashes++;
    return true;
}

static inline bool x1eWifiM3BeginRecovery(X1EWifiM3RecoveryState *s)
{
    if (!s) return false;
    if (s->state != kM3Crashed && s->state != kM3RecoveryFailedRetryable)
        return false;
    s->state = kM3Recovering;
    s->recoveryAttempts++;
    return true;
}

static inline bool x1eWifiM3RecoverySucceeded(X1EWifiM3RecoveryState *s)
{
    if (!s || s->state != kM3Recovering) return false;
    s->state = kM3Awake;
    s->recoverySuccesses++;
    return true;
}

static inline bool x1eWifiM3RecoveryFailed(X1EWifiM3RecoveryState *s)
{
    if (!s || s->state != kM3Recovering) return false;
    s->state = kM3RecoveryFailedRetryable;
    s->recoveryFailures++;
    return true;
}

static inline bool x1eWifiM3CanEnterNow(const X1EWifiM3RecoveryState *s)
{
    return s && s->state == kM3Awake;
}

#endif // X1E_WIFI_M3_RECOVERY_POLICY_H
