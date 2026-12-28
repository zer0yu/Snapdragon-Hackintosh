// SPDX-License-Identifier: MIT
// Bounded, expirable negative cache for LOG-08 (ANE MIL compile failures).
// Fingerprints the synthetic/MIL content (MIL bytes + weight file count/sizes +
// optional segment key) so repeated requests fail fast before compile or any
// temp bundle/weight copying. Host-testable; no Apple frameworks.
#ifndef X1E_ANE_NEGATIVE_CACHE_H
#define X1E_ANE_NEGATIVE_CACHE_H

#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>

namespace x1e_ane {

static const uint64_t kDefaultNegCacheTtlMs = 10u * 60u * 1000u;
static const size_t kDefaultNegCacheCapacity = 64u;

inline uint64_t fnv1a64(const void *data, size_t length, uint64_t seed = 1469598103934665603ULL)
{
    const auto *p = static_cast<const uint8_t *>(data);
    uint64_t h = seed;
    for (size_t i = 0; i < length; ++i) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

struct MilFingerprint {
    bool valid = false;
    uint64_t milHash = 0;
    uint64_t weightBytes = 0;
    uint32_t weightFiles = 0;
    uint64_t segHash = 0;

    bool operator==(const MilFingerprint &o) const
    {
        return valid == o.valid && milHash == o.milHash && weightBytes == o.weightBytes &&
               weightFiles == o.weightFiles && segHash == o.segHash;
    }
};

inline uint64_t fingerprint_key(const MilFingerprint &fp)
{
    uint64_t h = fp.milHash ^ (fp.segHash * 0x9E3779B97F4A7C15ULL);
    h ^= fp.weightBytes + 0x9E3779B97F4A7C15ULL + (h << 6) + (h >> 2);
    h ^= (uint64_t)fp.weightFiles * 0xBF58476D1CE4E5B9ULL;
    return h;
}

struct NegCacheStats {
    uint64_t hits = 0;
    uint64_t misses = 0;
    uint64_t inserts = 0;
    uint64_t evictions = 0;
    uint64_t expired = 0;
};

class NegativeCache {
public:
    NegativeCache(size_t capacity = kDefaultNegCacheCapacity, uint64_t ttlMs = kDefaultNegCacheTtlMs)
        : capacity_(capacity ? capacity : 1u), ttlMs_(ttlMs) {}

    bool lookup(const MilFingerprint &fp, uint64_t nowMs, std::string *reasonOut = nullptr)
    {
        if (!fp.valid) return false;
        const uint64_t key = fingerprint_key(fp);
        auto it = entries_.find(key);
        if (it == entries_.end()) {
            stats_.misses++;
            return false;
        }
        if (nowMs >= it->second.createdMs && nowMs - it->second.createdMs >= ttlMs_) {
            entries_.erase(it);
            stats_.misses++;
            stats_.expired++;
            return false;
        }
        it->second.lastHitMs = nowMs;
        stats_.hits++;
        if (reasonOut) *reasonOut = it->second.reason;
        return true;
    }

    void insert(const MilFingerprint &fp, uint64_t nowMs, const std::string &reason)
    {
        if (!fp.valid) return;
        const uint64_t key = fingerprint_key(fp);
        auto existing = entries_.find(key);
        if (existing != entries_.end()) {
            existing->second.createdMs = nowMs;
            existing->second.lastHitMs = nowMs;
            existing->second.reason = reason;
            stats_.inserts++;
            return;
        }
        if (entries_.size() >= capacity_) evictOldest();
        Entry entry;
        entry.fp = fp;
        entry.createdMs = nowMs;
        entry.lastHitMs = nowMs;
        entry.reason = reason;
        entries_.emplace(key, std::move(entry));
        stats_.inserts++;
    }

    void clear()
    {
        entries_.clear();
    }

    size_t size() const { return entries_.size(); }
    const NegCacheStats &stats() const { return stats_; }
    uint64_t ttlMs() const { return ttlMs_; }
    size_t capacity() const { return capacity_; }

private:
    struct Entry {
        MilFingerprint fp;
        uint64_t createdMs = 0;
        uint64_t lastHitMs = 0;
        std::string reason;
    };

    void evictOldest()
    {
        if (entries_.empty()) return;
        auto oldest = entries_.begin();
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (it->second.lastHitMs < oldest->second.lastHitMs) oldest = it;
        }
        entries_.erase(oldest);
        stats_.evictions++;
    }

    size_t capacity_;
    uint64_t ttlMs_;
    std::unordered_map<uint64_t, Entry> entries_;
    NegCacheStats stats_;
};

// Rate limiter for failure logs keyed by URL/content fingerprint. It keeps at
// most maxKeys keys and allows one log per key per intervalMs.
class FailureLogLimiter {
public:
    FailureLogLimiter(uint64_t intervalMs = 60000u, size_t maxKeys = 64u)
        : intervalMs_(intervalMs), maxKeys_(maxKeys ? maxKeys : 1u) {}

    bool allow(uint64_t key, uint64_t nowMs)
    {
        auto it = last_.find(key);
        if (it != last_.end()) {
            if (nowMs >= it->second && nowMs - it->second < intervalMs_) return false;
            it->second = nowMs;
            return true;
        }
        if (last_.size() >= maxKeys_) return false;
        last_.emplace(key, nowMs);
        return true;
    }

private:
    uint64_t intervalMs_;
    size_t maxKeys_;
    std::unordered_map<uint64_t, uint64_t> last_;
};

// Ordered staging contract: consult the negative cache before any temporary
// weight/bundle staging callback runs. A cache hit must never invoke stageWeights.
template <typename StageFn>
bool check_cache_before_stage(NegativeCache &cache, const MilFingerprint &fp, uint64_t nowMs,
                              StageFn &&stageWeights, uint64_t *stagedCalls, uint64_t *stagedBytes,
                              uint64_t bytesToStage, std::string *reasonOut = nullptr)
{
    if (cache.lookup(fp, nowMs, reasonOut)) return true;
    stageWeights();
    if (stagedCalls) (*stagedCalls)++;
    if (stagedBytes) (*stagedBytes) += bytesToStage;
    return false;
}

} // namespace x1e_ane

#endif // X1E_ANE_NEGATIVE_CACHE_H
