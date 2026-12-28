// SPDX-License-Identifier: MIT
// Host tests (ASan/UBSan) for X1ESpeakerRecovery.h.
#include "X1ESpeakerRecovery.h"
#include <cassert>
#include <cstdio>

using namespace x1e_audio;

int main()
{
    SpeakerRecovery r;
    assert(!r.retryDue(0));

    // One reset per playback request, with exponential 200/400/800 ms backoff.
    r.failed(1000);
    assert(r.tries == 1 && r.retryAt == 1200 && !r.retryDue(1199) && r.retryDue(1200));
    r.failed(1200);
    assert(r.tries == 2 && r.retryAt == 1600 && !r.retryDue(1599) && r.retryDue(1600));
    r.failed(1600);
    assert(r.tries == 3 && r.retryAt == 2400 && !r.retryDue(2399) && r.retryDue(2400));
    r.failed(2400);
    assert(r.tries == 4 && !r.retryDue(999999)); // reset budget exhausted

    // Successful start arms 2 s checks; two consecutive bad checks request restart.
    r.started(10000);
    assert(!r.checkDue(11999) && r.checkDue(12000));
    assert(!r.checkDue(12001) && r.checkDue(14000));
    assert(!r.checked(14000, true));     // first bad check: confirm after 100 ms
    assert(r.checkAt == 14100);
    assert(!r.checkDue(14099) && r.checkDue(14100));
    assert(r.checked(14100, true));      // second consecutive bad check: restart
    assert(r.badRun == 2u);

    SpeakerRecovery bad;
    bad.started(0);
    assert(bad.checkDue(2000) && !bad.checked(2000, true));
    assert(bad.checkDue(10000) && bad.checked(10000, true));
    // A good check clears the streak and arms the next regular period.
    bad.started(0);
    assert(bad.checkDue(2000) && !bad.checked(2000, true));
    assert(bad.checkDue(10000) && !bad.checked(10000, false));
    assert(bad.badRun == 0);

    // 30 s steady playback clears the retry budget; good health check resets badRun.
    SpeakerRecovery steady;
    steady.failed(0);
    steady.failed(200);
    assert(steady.tries == 2);
    steady.started(1000);
    assert(steady.checkDue(3000) && !steady.checked(3000, false)); // 2 s uptime, tries kept
    assert(steady.tries == 2);
    assert(steady.checkDue(31000) && !steady.checked(31000, false)); // 30 s uptime, clears
    assert(steady.tries == 0);

    // Stopping playback must disable automatic retries (idle clears budget).
    SpeakerRecovery idle;
    idle.failed(0);
    assert(idle.retryDue(200));
    idle.idle();
    assert(idle.tries == 0 && !idle.retryDue(1000000));
    assert(!idle.checkDue(1000000));
    assert(!idle.checked(1000000, true));
    // Health checks armed while playing must also be disabled by idle().
    SpeakerRecovery stopped;
    stopped.started(0);
    assert(stopped.checkDue(2000));
    stopped.idle();
    assert(!stopped.checkDue(10000));
    assert(!stopped.checked(10000, true));

    // Check due is edge-triggered and advances by the 2 s period.
    SpeakerRecovery cadence;
    cadence.started(500);
    assert(!cadence.checkDue(2499));
    assert(cadence.checkDue(2500));
    assert(!cadence.checkDue(2501));
    assert(cadence.checkDue(4500));

    std::puts("PASS speaker recovery policy");
    return 0;
}
