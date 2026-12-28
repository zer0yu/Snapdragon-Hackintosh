// SPDX-License-Identifier: BSD-2-Clause-Patent
// Host-testable BO lifetime/accounting model for LOG-01 (X1EAdrenoService).
// Mirrors the production invariants:
//  - pin-after-map failure releases the pin/prepare/accounting,
//  - duplicate close/destroy is a no-op,
//  - shared BOs release only after the last client reference and fence completion,
//  - reset/sleep/normal completion use the same ownership state,
//  - quota rejection leaves counters unchanged,
//  - idle-unpin is suppressed while a submit/fence is pending, and re-map re-pins.
#ifndef X1E_GPU_BO_LIFECYCLE_H
#define X1E_GPU_BO_LIFECYCLE_H

#include <cstddef>
#include <cstdint>
#include <deque>
#include <vector>

namespace x1e_gpu::lifecycle {

constexpr uint32_t kMaxClientBosDefault = 8192;
constexpr uint32_t kMaxRetainedFences = 4;

struct GlobalAccounting {
    uint64_t mappedBytes = 0;
    uint64_t mappedBos = 0;
    uint64_t mappedPeak = 0;
    uint64_t mapFails = 0;
    uint64_t boRejects = 0;
    uint64_t idleUnpins = 0;
    uint64_t idleUnpinBytes = 0;
    uint64_t liveOwnedBytes = 0;
    uint64_t sharedReleased = 0;
};

struct SharedBo {
    uint64_t id = 0;
    uint64_t bytes = 0;
    uint32_t refs = 0;             // clients holding a handle
    uint64_t lastFence = 0;
    bool fenceComplete = true;
    bool destroyRequested = false;
    bool destroyed = false;
};

class Registry {
public:
    std::deque<SharedBo> shared;

    SharedBo *createShared(uint64_t id, uint64_t bytes)
    {
        shared.push_back(SharedBo{id, bytes, 0, 0, true, false, false});
        return &shared.back();
    }
    SharedBo *find(uint64_t id)
    {
        for (auto &s : shared)
            if (s.id == id) return &s;
        return nullptr;
    }
    void completeFence(uint64_t fence)
    {
        for (auto &s : shared) {
            if (s.lastFence == fence) s.fenceComplete = true;
            if (s.destroyRequested && s.refs == 0 && !s.destroyed && s.fenceComplete) s.destroyed = true;
        }
    }
};

struct ClientBo {
    bool inUse = false;
    bool imported = false;
    bool owned = false;
    bool mapped = false;
    bool prepared = false;
    bool pinned = false;
    bool pendingFree = false;
    bool detached = false;
    uint32_t pinCount = 0;
    uint32_t submitPins = 0;
    uint32_t surfaceGen = 0;
    uint64_t handle = 0;
    uint64_t bytes = 0;
    uint64_t lastUseAbs = 0;
    SharedBo *shared = nullptr;
    uint64_t pendingFence[kMaxRetainedFences] = {};
    bool pendingOverflow = false;
};

struct Options {
    uint32_t maxClientBos = kMaxClientBosDefault;
    uint64_t idleUnpinMs = 2000;
};

class Client {
public:
    Client(Registry &registry, GlobalAccounting &acct, Options opts = {})
        : registry_(registry), acct_(acct), opts_(opts) {}

    uint64_t allocOwned(uint64_t bytes)
    {
        if (live_ + 1 > opts_.maxClientBos) {
            acct_.boRejects++;
            return 0;
        }
        ClientBo bo;
        bo.inUse = true;
        bo.handle = nextHandle_++;
        bo.bytes = bytes;
        bo.owned = true;
        bos_.push_back(bo);
        live_++;
        connected_ = true;
        acct_.liveOwnedBytes += bytes;
        return bo.handle;
    }

    uint64_t importShared(SharedBo *shared)
    {
        if (!shared || live_ + 1 > opts_.maxClientBos) {
            acct_.boRejects++;
            return 0;
        }
        ClientBo bo;
        bo.inUse = true;
        bo.handle = nextHandle_++;
        bo.bytes = shared->bytes;
        bo.imported = true;
        bo.shared = shared;
        shared->refs++;
        shared->destroyRequested = false;
        bos_.push_back(bo);
        live_++;
        connected_ = true;
        return bo.handle;
    }

    // BoMap: pins/prepares then maps; a map failure must undo all of it.
    bool map(uint64_t handle, uint64_t nowAbs, bool mapSucceeds = true)
    {
        ClientBo *bo = find(handle);
        if (!bo || bo->submitPins > 0) return false;
        bo->pinCount++;
        if (bo->mapped) {
            bo->mapped = false;
            if (bo->pinned) {
                bo->pinned = false;
                unaccountPin(bo);
            }
        }
        bo->prepared = true;
        if (!mapSucceeds) {
            bo->pinCount--;
            acct_.mapFails++;
            maybeDetach(bo);
            return false;
        }
        bo->pinCount--;
        if (bo->pendingFree) {
            maybeDetach(bo);
            return false;
        }
        bo->mapped = true;
        bo->pinned = true;
        bo->lastUseAbs = nowAbs;
        accountPin(bo);
        return true;
    }

    bool idleUnpinEligible(uint64_t handle, uint64_t nowAbs, bool systemSleeping) const
    {
        if (systemSleeping || opts_.idleUnpinMs == 0) return false;
        const ClientBo *bo = findConst(handle);
        if (!bo || !bo->imported || bo->pendingFree || !bo->mapped || !bo->prepared ||
            !bo->pinned || bo->pinCount != 0 || bo->submitPins != 0)
            return false;
        if (hasPendingFence(bo)) return false;
        return nowAbs >= bo->lastUseAbs && (nowAbs - bo->lastUseAbs) >= opts_.idleUnpinMs;
    }

    bool idleUnpin(uint64_t handle, uint64_t nowAbs, bool systemSleeping)
    {
        if (!idleUnpinEligible(handle, nowAbs, systemSleeping)) return false;
        ClientBo *bo = find(handle);
        if (!bo) return false;
        bo->pinned = false;
        bo->prepared = false;
        unaccountPin(bo);
        acct_.idleUnpins++;
        acct_.idleUnpinBytes += bo->bytes;
        return true;
    }

    // Production ensureImportsPinned: pins every import before a submit starts.
    bool pinForSubmit(uint64_t handle, bool mapSucceeds = true)
    {
        ClientBo *bo = find(handle);
        if (!bo || !bo->imported || !bo->mapped || bo->pendingFree) return false;
        if (bo->prepared && bo->pinned) {
            bo->pinCount++;
            bo->submitPins++;
            return true;
        }
        bo->pinCount++;
        if (!mapSucceeds) {
            bo->pinCount--;
            acct_.mapFails++;
            maybeDetach(bo);
            return false;
        }
        bo->prepared = true;
        if (!bo->pinned) {
            bo->pinned = true;
            accountPin(bo);
        }
        bo->submitPins++;
        return true;
    }

    bool finishSubmit(uint64_t handle, uint64_t fence, bool success, bool fenceCompleteNow)
    {
        ClientBo *bo = findForSubmit(handle);
        if (!bo) return false;
        if (bo->pinCount > 0) bo->pinCount--;
        if (bo->submitPins > 0) bo->submitPins--;
        if (success && fence != 0) {
            bool stored = false;
            for (uint64_t &slot : bo->pendingFence) {
                if (slot == 0) {
                    slot = fence;
                    stored = true;
                    break;
                }
            }
            if (!stored) bo->pendingOverflow = true;
            if (bo->shared) {
                bo->shared->lastFence = fence;
                bo->shared->fenceComplete = fenceCompleteNow;
            }
        }
        if (fenceCompleteNow) clearFences(bo, fence);
        maybeDetach(bo);
        return true;
    }

    void completeFence(uint64_t fence)
    {
        registry_.completeFence(fence);
        for (auto &bo : bos_) {
            clearFences(&bo, fence);
            maybeDetach(&bo);
        }
    }

    // BoFree: posts pendingFree and detaches once pins/submits/fence allow.
    // Duplicate free is a no-op.
    bool freeBo(uint64_t handle)
    {
        ClientBo *bo = find(handle);
        if (!bo) return false;
        bo->pendingFree = true;
        maybeDetach(bo);
        return true;
    }

    // clientClose / process exit.
    uint32_t close()
    {
        if (!connected_) return 0;
        const uint32_t before = detached_;
        connected_ = false;
        for (auto &bo : bos_) {
            if (!bo.inUse || bo.detached) continue;
            bo.pendingFree = true;
            maybeDetach(&bo);
        }
        return detached_ - before;
    }

    // GPU reset abandons in-flight fences; same ownership sweep as normal completion.
    void resetAbandonedFences()
    {
        for (auto &bo : bos_) {
            for (uint64_t &slot : bo.pendingFence) slot = 0;
            bo.pendingOverflow = false;
        }
        for (auto &s : registry_.shared) {
            if (!s.fenceComplete) {
                s.fenceComplete = true;
                if (s.destroyRequested && s.refs == 0) {
                    s.destroyed = true;
                    acct_.sharedReleased++;
                }
            }
        }
        for (auto &bo : bos_) maybeDetach(&bo);
    }

    const ClientBo *lookup(uint64_t handle) const { return findConst(handle); }
    uint32_t live() const { return live_; }
    uint32_t detachedCount() const { return detached_; }
    uint32_t countPinned() const
    {
        uint32_t n = 0;
        for (const auto &bo : bos_) if (bo.inUse && bo.pinned) n++;
        return n;
    }
    uint64_t bytesPinned() const
    {
        uint64_t n = 0;
        for (const auto &bo : bos_) if (bo.inUse && bo.pinned) n += bo.bytes;
        return n;
    }

private:
    ClientBo *findForSubmit(uint64_t handle)
    {
        for (auto &bo : bos_)
            if (bo.inUse && !bo.detached && bo.handle == handle) return &bo;
        return nullptr;
    }
    ClientBo *find(uint64_t handle)
    {
        for (auto &bo : bos_)
            if (bo.inUse && !bo.pendingFree && bo.handle == handle) return &bo;
        return nullptr;
    }
    const ClientBo *findConst(uint64_t handle) const
    {
        for (const auto &bo : bos_)
            if (bo.inUse && !bo.pendingFree && bo.handle == handle) return &bo;
        return nullptr;
    }
    static bool hasPendingFence(const ClientBo *bo)
    {
        if (bo->pendingOverflow) return true;
        for (uint64_t slot : bo->pendingFence)
            if (slot != 0) return true;
        return false;
    }
    void accountPin(ClientBo *bo)
    {
        acct_.mappedBytes += bo->bytes;
        acct_.mappedBos++;
        if (acct_.mappedBytes > acct_.mappedPeak) acct_.mappedPeak = acct_.mappedBytes;
    }
    void unaccountPin(ClientBo *bo)
    {
        acct_.mappedBytes -= acct_.mappedBytes > bo->bytes ? bo->bytes : acct_.mappedBytes;
        if (acct_.mappedBos) acct_.mappedBos--;
    }
    static void clearFences(ClientBo *bo, uint64_t fence)
    {
        for (uint64_t &slot : bo->pendingFence)
            if (slot == fence) slot = 0;
        if (bo->pendingOverflow && !bo->pendingFence[0] && !bo->pendingFence[1] &&
            !bo->pendingFence[2] && !bo->pendingFence[3])
            bo->pendingOverflow = false;
    }
    void maybeDetach(ClientBo *bo)
    {
        if (!bo || !bo->inUse || bo->detached) return;
        if (!bo->pendingFree || bo->pinCount != 0 || bo->submitPins != 0) return;
        // Shared imports wait for a valid fence completion (and overflow clearing)
        // before their last reference releases the backing store.
        if (bo->shared && hasPendingFence(bo)) return;
        if (bo->pinned) {
            bo->pinned = false;
            unaccountPin(bo);
        }
        bo->mapped = false;
        bo->prepared = false;
        if (bo->shared) {
            if (bo->shared->refs > 0) bo->shared->refs--;
            if (bo->shared->refs == 0) {
                bo->shared->destroyRequested = true;
                if (bo->shared->fenceComplete) {
                    bo->shared->destroyed = true;
                    acct_.sharedReleased++;
                }
            }
        }
        if (bo->owned) {
            acct_.liveOwnedBytes -= acct_.liveOwnedBytes > bo->bytes ? bo->bytes : acct_.liveOwnedBytes;
        }
        bo->handle = 0;
        bo->pendingFree = false;
        bo->detached = true;
        if (live_ > 0) live_--;
        detached_++;
    }

    Registry &registry_;
    GlobalAccounting &acct_;
    Options opts_;
    std::vector<ClientBo> bos_;
    uint64_t nextHandle_ = 1;
    uint32_t live_ = 0;
    uint32_t detached_ = 0;
    bool connected_ = false;
};

inline bool accountingConsistent(const Client &c, const GlobalAccounting &acct)
{
    return c.countPinned() == acct.mappedBos && c.bytesPinned() == acct.mappedBytes;
}

} // namespace x1e_gpu::lifecycle

#endif // X1E_GPU_BO_LIFECYCLE_H
