// SPDX-License-Identifier: MIT
// LOG-01 WP2 host invariant tests for GPU BO ownership (model mirrors
// X1EAdrenoService.cpp pin/map/free/idle-sweep/teardown semantics).
#include <cstdio>
#include <cstdlib>

#include "X1EGpuBoLifecycle.h"

using namespace x1e_gpu::lifecycle;

static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static void test_pin_map_failure_releases_everything()
{
    Registry reg;
    GlobalAccounting acct;
    Client c(reg, acct);
    const uint64_t h = c.importShared(reg.createShared(1, 4096));
    CHECK(h != 0);
    CHECK(c.map(h, 1000, true));
    CHECK(acct.mappedBos == 1 && acct.mappedBytes == 4096);
    CHECK(accountingConsistent(c, acct));
    // Failure path: drop old mapping, attempt map, fail -> pin/prepare/accounting released.
    CHECK(!c.map(h, 2000, false));
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    CHECK(acct.mapFails == 1);
    CHECK(c.lookup(h) != nullptr);
    const ClientBo *bo = c.lookup(h);
    CHECK(bo && !bo->pinned && !bo->mapped);
    CHECK(bo->pinCount == 0 && bo->submitPins == 0);
    CHECK(accountingConsistent(c, acct));
    // Failed re-pin after idle unmap must leave accounting and counts clean.
    CHECK(c.map(h, 3000, true));
    CHECK(c.idleUnpin(h, 6000, false));
    CHECK(acct.mappedBos == 0);
    CHECK(!c.pinForSubmit(h, false));
    CHECK(accountingConsistent(c, acct));
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    bo = c.lookup(h);
    CHECK(bo && bo->pinCount == 0 && bo->submitPins == 0 && !bo->pinned);
    // Normal cleanup.
    c.close();
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    CHECK(accountingConsistent(c, acct));
}

static void test_duplicate_close_and_free_do_not_double_release()
{
    Registry reg;
    GlobalAccounting acct;
    Client c(reg, acct);
    const uint64_t h = c.allocOwned(8192);
    CHECK(h != 0);
    CHECK(c.map(h, 1000, true));
    CHECK(acct.liveOwnedBytes == 8192);
    CHECK(c.freeBo(h));
    CHECK(!c.freeBo(h)); // second BoFree returns not found, no double release
    CHECK(acct.liveOwnedBytes == 0);
    CHECK(acct.mappedBos == 0);
    CHECK(c.close() == 0); // already detached, no duplicate release
    CHECK(c.close() == 0);
    CHECK(acct.liveOwnedBytes == 0);
    CHECK(accountingConsistent(c, acct));
}

static void test_shared_bo_releases_after_last_ref_and_fence()
{
    Registry reg;
    GlobalAccounting acct;
    SharedBo *shared = reg.createShared(7, 1 << 20);
    Client a(reg, acct);
    Client b(reg, acct);
    const uint64_t ha = a.importShared(shared);
    const uint64_t hb = b.importShared(shared);
    CHECK(shared->refs == 2);
    CHECK(a.map(ha, 1000, true));
    CHECK(b.map(hb, 1000, true));
    CHECK(acct.mappedBos == 2 && acct.mappedBytes == 2 * (1 << 20));
    CHECK(a.pinForSubmit(ha));
    CHECK(a.finishSubmit(ha, 42, true, false)); // fence not complete yet
    CHECK(shared->refs == 2 && !shared->destroyed);
    // First client exits with fence 42 pending: its reference is held until
    // the fence completes, then refcount drops to 1 without destroying.
    CHECK(a.close() == 0);
    CHECK(shared->refs == 2);
    a.completeFence(42);
    CHECK(shared->refs == 1);
    CHECK(!shared->destroyed);
    // Second client pins a submit and frees while the fence is still pending:
    // detach waits for fence completion, then the last ref is released.
    CHECK(b.pinForSubmit(hb));
    CHECK(b.freeBo(hb)); // pendingFree while submitPins > 0
    CHECK(b.finishSubmit(hb, 43, true, false));
    CHECK(shared->refs == 1); // wait for valid fence
    b.completeFence(43);
    CHECK(shared->refs == 0);
    CHECK(shared->destroyed);
    CHECK(shared->fenceComplete);
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    CHECK(accountingConsistent(a, acct) && accountingConsistent(b, acct));
    b.close();
    CHECK(acct.sharedReleased == 1);
}

static void test_reset_and_sleep_ownership_consistency()
{
    Registry reg;
    GlobalAccounting acct;
    SharedBo *shared = reg.createShared(9, 4096);
    Client c(reg, acct);
    const uint64_t h = c.importShared(shared);
    CHECK(c.map(h, 1000, true));
    // Sleep blocks idle-unpin of a mapped import.
    const uint64_t far = 1000 + 60000;
    CHECK(!c.idleUnpin(h, far, true));
    CHECK(acct.idleUnpins == 0);
    CHECK(acct.mappedBos == 1);
    // Reset with an abandoned in-flight fence: same ownership sweep releases.
    CHECK(c.pinForSubmit(h));
    CHECK(c.finishSubmit(h, 77, true, false));
    CHECK(c.freeBo(h));
    CHECK(shared->refs == 1); // waiting on fence 77
    c.resetAbandonedFences();
    CHECK(shared->refs == 0 && shared->destroyed);
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    CHECK(accountingConsistent(c, acct));
}

static void test_quota_reject_preserves_counters()
{
    Registry reg;
    GlobalAccounting acct;
    Options opts;
    opts.maxClientBos = 2;
    Client c(reg, acct, opts);
    CHECK(c.allocOwned(4096) != 0);
    CHECK(c.allocOwned(4096) != 0);
    const uint64_t beforeLive = acct.liveOwnedBytes;
    const uint64_t beforeRejects = acct.boRejects;
    CHECK(c.allocOwned(4096) == 0);
    CHECK(acct.boRejects == beforeRejects + 1);
    CHECK(acct.liveOwnedBytes == beforeLive);
    CHECK(c.live() == 2);
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    CHECK(accountingConsistent(c, acct));
}

static void test_idle_unpin_and_resubmit_remap()
{
    Registry reg;
    GlobalAccounting acct;
    Client c(reg, acct);
    const uint64_t h = c.importShared(reg.createShared(11, 8192));
    CHECK(c.map(h, 1000, true));
    CHECK(accountingConsistent(c, acct));
    // Active submit or pending fence blocks idle-unpin.
    CHECK(c.pinForSubmit(h));
    CHECK(!c.idleUnpin(h, 1000000, false));
    CHECK(c.finishSubmit(h, 5, true, false));
    CHECK(!c.idleUnpin(h, 1000000, false)); // pending fence 5
    c.completeFence(5);
    // Age < 2000 ms: not eligible yet.
    CHECK(!c.idleUnpin(h, 2999, false));
    CHECK(c.idleUnpin(h, 3000, false));
    CHECK(acct.idleUnpins == 1 && acct.idleUnpinBytes == 8192);
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    const ClientBo *bo = c.lookup(h);
    CHECK(bo && bo->mapped && !bo->pinned); // iova remains valid, pages unpinned
    // Re-submit must re-pin before use; no stale mapping is consumed.
    CHECK(c.pinForSubmit(h));
    CHECK(acct.mappedBos == 1 && acct.mappedBytes == 8192);
    CHECK(c.finishSubmit(h, 6, true, true));
    CHECK(accountingConsistent(c, acct));
    // Idle-unpin restricted when configured disabled.
    Options off;
    off.idleUnpinMs = 0;
    Client c2(reg, acct, off);
    const uint64_t h2 = c2.importShared(reg.createShared(12, 4096));
    CHECK(c2.map(h2, 1000, true));
    CHECK(!c2.idleUnpin(h2, 1000000, false));
    c2.close();
    c.close();
    CHECK(acct.mappedBos == 0 && acct.mappedBytes == 0);
    CHECK(accountingConsistent(c, acct) && accountingConsistent(c2, acct));
}

int main()
{
    test_pin_map_failure_releases_everything();
    test_duplicate_close_and_free_do_not_double_release();
    test_shared_bo_releases_after_last_ref_and_fence();
    test_reset_and_sleep_ownership_consistency();
    test_quota_reject_preserves_counters();
    test_idle_unpin_and_resubmit_remap();
    if (failures) {
        std::fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    std::printf("GPU BO lifecycle invariants: OK\n");
    return 0;
}
