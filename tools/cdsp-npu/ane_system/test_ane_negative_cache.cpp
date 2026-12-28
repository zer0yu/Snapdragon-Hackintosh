// SPDX-License-Identifier: MIT
#include "X1EAneNegativeCache.h"
#include <cstdio>
#include <string>

using namespace x1e_ane;
static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

static MilFingerprint fp(uint64_t mil, uint64_t bytes, uint32_t files, uint64_t seg = 0)
{
    return MilFingerprint{true, mil, bytes, files, seg};
}

int main()
{
    CHECK(fnv1a64("abc", 3) == fnv1a64("abc", 3));
    CHECK(fnv1a64("abc", 3) != fnv1a64("abd", 3));

    NegativeCache cache(3, 1000);
    std::string reason;
    const MilFingerprint a = fp(0x1111, 82u << 20, 1, 7);
    CHECK(!cache.lookup(a, 100, &reason));
    cache.insert(a, 100, "unsupported op: constexpr_lut_to_dense");
    CHECK(cache.lookup(a, 200, &reason));
    CHECK(reason == "unsupported op: constexpr_lut_to_dense");
    CHECK(cache.size() == 1);
    // TTL expiration: exact boundary expires.
    CHECK(!cache.lookup(a, 1100));
    CHECK(cache.size() == 0);

    // Content fingerprint changes invalidate old failure entries.
    NegativeCache c2(8, 5000);
    c2.insert(fp(0xAAAA, 100, 1, 1), 0, "bad op");
    CHECK(!c2.lookup(fp(0xBBBB, 100, 1, 1), 1)); // different MIL bytes
    CHECK(!c2.lookup(fp(0xAAAA, 101, 1, 1), 1)); // weight size changed
    CHECK(!c2.lookup(fp(0xAAAA, 100, 2, 1), 1)); // weight count changed
    CHECK(!c2.lookup(fp(0xAAAA, 100, 1, 2), 1)); // segment changed
    CHECK(c2.lookup(fp(0xAAAA, 100, 1, 1), 1));

    // Capacity bound: at most 3 entries; oldest lastHit evicted.
    NegativeCache c3(3, 100000);
    c3.insert(fp(1, 1, 1), 10, "a");
    c3.insert(fp(2, 1, 1), 20, "b");
    c3.insert(fp(3, 1, 1), 30, "c");
    CHECK(c3.lookup(fp(1, 1, 1), 40)); // touch key 1 (lastHit=40)
    c3.insert(fp(4, 1, 1), 50, "d");   // evicts key 2 (lastHit=20)
    CHECK(c3.size() == 3);
    CHECK(c3.lookup(fp(1, 1, 1), 60));
    CHECK(!c3.lookup(fp(2, 1, 1), 60));
    CHECK(c3.stats().evictions == 1);
    CHECK(c3.stats().hits >= 2);

    // Invalid fingerprints never cache.
    MilFingerprint invalid{};
    cache.insert(invalid, 0, "x");
    CHECK(!cache.lookup(invalid, 0));
    CHECK(cache.size() == 0);

    // Log limiter: per-key interval and bounded key count.
    FailureLogLimiter limiter(1000, 2);
    CHECK(limiter.allow(1, 0));
    CHECK(!limiter.allow(1, 500));
    CHECK(limiter.allow(1, 1000));
    CHECK(limiter.allow(2, 0));
    CHECK(!limiter.allow(3, 0)); // maxKeys exceeded

    // Ordering contract: cache hit must be checked before temp weight staging.
    NegativeCache c4(4, 10000);
    uint64_t stagedCalls = 0, stagedBytes = 0;
    const MilFingerprint f = fp(0x5555, 82u * 1024u * 1024u, 1, 9);
    auto stageWeights = [&]() {};
    std::string r;
    bool hit = check_cache_before_stage(c4, f, 100, stageWeights, &stagedCalls, &stagedBytes, f.weightBytes, &r);
    CHECK(!hit);
    CHECK(stagedCalls == 1);
    CHECK(stagedBytes == (82u * 1024u * 1024u));
    // Simulate a compile failure after staging; fill negative cache.
    c4.insert(f, 110, "compile failed: unsupported op");
    hit = check_cache_before_stage(c4, f, 120, stageWeights, &stagedCalls, &stagedBytes, f.weightBytes, &r);
    CHECK(hit);
    CHECK(stagedCalls == 1); // no second temp weight write on cache hit
    CHECK(stagedBytes == (82u * 1024u * 1024u));
    CHECK(r == "compile failed: unsupported op");

    if (failures) return 1;
    std::printf("ANE negative cache fingerprint/TTL/capacity/stage-order: OK\n");
    return 0;
}
