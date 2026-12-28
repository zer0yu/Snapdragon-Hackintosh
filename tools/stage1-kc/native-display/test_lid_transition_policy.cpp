// SPDX-License-Identifier: MIT
// Host tests (ASan/UBSan) for X1ELidTransitionPolicy.h.
#include "X1ELidTransitionPolicy.h"
#include <cstdio>

using namespace x1e_lid_policy;

static int gFailures = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        ++gFailures; \
    } \
} while (0)

int main()
{
    // Initial publish only when awake; sleeping with closed lid waits for wake.
    State s{};
    CHECK(poll(s, 0, true) == 0u && !s.published);
    CHECK(poll(s, 1, true) == 0u && !s.published);
    CHECK(wake(s, 0) == (kEnableClamshell | kClamshellClosed));
    CHECK(s.published && s.reportedOpen == 0);
    CHECK(poll(s, 0, false) == 0u); // no duplicate after wake

    // Sleeping with lid still closed does not publish until wake; wake repeats
    // the notification even when the reported state did not change.
    CHECK(wake(s, 0) == (kEnableClamshell | kClamshellClosed));
    CHECK(poll(s, 0, true) == 0u && s.reportedOpen == 0);

    // First awake publication.
    State open{};
    CHECK(poll(open, 1, false) == (kEnableClamshell | kClamshellOpened));
    CHECK(open.published && open.reportedOpen == 1);

    // Closed-lid debounce suppresses jitter; three consecutive samples report.
    CHECK(poll(open, 0, false) == 0u);
    CHECK(poll(open, 0, false) == 0u);
    CHECK(poll(open, 1, false) == 0u); // jitter resets streak
    CHECK(poll(open, 0, false) == 0u);
    CHECK(poll(open, 0, false) == 0u);
    CHECK(poll(open, 0, false) == (kEnableClamshell | kClamshellClosed));
    CHECK(open.reportedOpen == 0);
    CHECK(poll(open, 0, false) == 0u); // repeated sample suppressed

    // Open transition during a sleep transition is allowed and needs debounce.
    CHECK(poll(open, 1, true) == 0u);
    CHECK(poll(open, 1, true) == 0u);
    CHECK(poll(open, 1, true) == (kEnableClamshell | kClamshellOpened | kSetValue));
    CHECK(open.reportedOpen == 1);

    // Closed transition while sleeping is suppressed; wake with closed lid
    // publishes the wake notification and synchronizes reported state.
    CHECK(poll(open, 0, true) == 0u);
    CHECK(poll(open, 0, true) == 0u);
    CHECK(open.reportedOpen == 1);
    CHECK(wake(open, 0) == (kEnableClamshell | kClamshellClosed));
    CHECK(open.reportedOpen == 0);

    // Wake with open lid publishes with kIOPMSetValue even if already open.
    CHECK(wake(open, 1) == (kEnableClamshell | kClamshellOpened | kSetValue));
    CHECK(wake(open, 1) == (kEnableClamshell | kClamshellOpened | kSetValue));

    if (gFailures) {
        std::fprintf(stderr, "%d failure(s)\n", gFailures);
        return 1;
    }
    std::puts("PASS lid transition policy");
    return 0;
}
