// SPDX-License-Identifier: MIT
// Pure lid/clamshell transition model matching the current main lid poll and
// wake handling (#93): debounce changes while awake, allow open-lid
// notifications during sleep transitions, suppress closed-lid changes while
// sleeping, and always publish on wake. This model is not wired into
// X1EGopDisplay.cpp yet.
#pragma once
#include <stdint.h>

namespace x1e_lid_policy {

enum Notification : uint32_t {
    kEnableClamshell = 1u << 0,
    kClamshellOpened = 1u << 1,
    kClamshellClosed = 1u << 2,
    kSetValue = 1u << 3,
};

struct State {
    bool published = false;
    int reportedOpen = 0;
    int candidateOpen = 0;
    uint32_t candidateStreak = 0;
};

static constexpr uint32_t kDebounceStreak = 3u;

static inline uint32_t poll(State &s, int rawOpen, bool sleeping)
{
    const int open = rawOpen != 0 ? 1 : 0;
    // Closed-lid sampling is ignored while the system is transitioning to
    // sleep; open-lid sampling remains eligible to notify IOPMrootDomain.
    if (sleeping && !open)
        return 0u;
    if (!s.published) {
        if (sleeping)
            return 0u;
        s.published = true;
        s.reportedOpen = open;
        s.candidateOpen = open;
        s.candidateStreak = 0u;
        return kEnableClamshell | (open ? kClamshellOpened : kClamshellClosed);
    }
    if (open == s.reportedOpen) {
        s.candidateOpen = open;
        s.candidateStreak = 0u;
        return 0u;
    }
    if (open == s.candidateOpen) {
        if (s.candidateStreak < 0xFFFFFFFFu)
            ++s.candidateStreak;
    } else {
        s.candidateOpen = open;
        s.candidateStreak = 1u;
    }
    if (s.candidateStreak < kDebounceStreak)
        return 0u;
    s.reportedOpen = open;
    s.candidateStreak = 0u;
    return open ? (kEnableClamshell | kClamshellOpened | kSetValue)
                : (kEnableClamshell | kClamshellClosed);
}

static inline uint32_t wake(State &s, int rawOpen)
{
    const int open = rawOpen != 0 ? 1 : 0;
    s.published = true;
    s.reportedOpen = open;
    s.candidateOpen = open;
    s.candidateStreak = 0u;
    return open ? (kEnableClamshell | kClamshellOpened | kSetValue)
                : (kEnableClamshell | kClamshellClosed);
}

} // namespace x1e_lid_policy
