// SPDX-License-Identifier: MIT
// Host-side ABI and policy tests for LOG-03 (work_interval ops 6/7/8) and
// LOG-04 (host_statistics64 newer revision). Includes the ABI header extracted
// from patches/xnu-x1e/0052-x1e-work-interval-instance-start-update-finish.patch
// so a drift in the patch constants/offsets fails to compile.
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>

#include "abi.h"

#ifdef WORK_INTERVAL_HOST_VM_STATS_POLICY
// Included by the model section below; no extra header needed.
#endif

static_assert(WORK_INTERVAL_OPERATION_START == 6, "work_interval START op");
static_assert(WORK_INTERVAL_OPERATION_UPDATE == 7, "work_interval UPDATE op");
static_assert(WORK_INTERVAL_OPERATION_FINISH == 8, "work_interval FINISH op");
static_assert(offsetof(struct work_interval_instance_params, wiip_work_interval_id) == 0x00, "wiip id");
static_assert(offsetof(struct work_interval_instance_params, wiip_instance_id) == 0x08, "wiip instance");
static_assert(offsetof(struct work_interval_instance_params, wiip_start) == 0x10, "wiip start");
static_assert(offsetof(struct work_interval_instance_params, wiip_finish) == 0x18, "wiip finish");
static_assert(offsetof(struct work_interval_instance_params, wiip_deadline) == 0x20, "wiip deadline");
static_assert(offsetof(struct work_interval_instance_params, wiip_complexity) == 0x28, "wiip complexity");
static_assert(offsetof(struct work_interval_instance_params, wiip_create_flags) == 0x30, "wiip flags");
static_assert(sizeof(struct work_interval_instance_params) <= 0x60, "within 0x60 bytes passed by libsystem");

namespace {

constexpr uint32_t kErrNone = 0;
constexpr uint32_t kEINVAL = 22;
constexpr uint32_t kENOTSUP = 45;
constexpr uint32_t kEFAULT = 14;

struct ThreadModel {
    uint64_t joined_wi_id = 0;
    bool has_wi = false;
};

struct TaskModel {
    uint64_t uniqueid = 1;
    uint64_t pidversion = 1;
};

struct WorkIntervalModel {
    uint64_t id = 0;
    uint64_t creator_uniqueid = 1;
    uint64_t creator_pidversion = 1;
};

struct InstanceArgsModel {
    uint64_t work_interval_id;
    uint64_t instance_id;
    uint64_t start;
    uint64_t finish;
    uint64_t deadline;
    uint64_t complexity;
    uint32_t create_flags;
};

struct FakePerfController {
    bool present = false;
    uint64_t next_instance_id = 0x1000;
    uint32_t calls = 0;
    uint32_t last_ctl = 0;
    uint64_t call(uint32_t operation, InstanceArgsModel *args)
    {
        calls++;
        last_ctl = operation;
        if (operation == WORK_INTERVAL_OPERATION_START) {
            args->instance_id = next_instance_id++;
        }
        return kErrNone;
    }
};

// Mirrors bsd/kern/sys_work_interval.c (0052), osfmk/kern/work_interval.c and
// osfmk/arm/machine_routines_common.c after the 0052 patch.
int model_work_interval_ctl(ThreadModel &thread, TaskModel &task, WorkIntervalModel *wi,
                            FakePerfController &perf, uint32_t operation, uint64_t work_interval_id,
                            uint64_t user_arg, size_t user_len, void *user_buf, bool copyin_ok)
{
    if (operation < WORK_INTERVAL_OPERATION_START || operation > WORK_INTERVAL_OPERATION_FINISH)
        return kENOTSUP;
    if (user_arg == 0 || work_interval_id == 0)
        return kEINVAL;
    if (user_len < sizeof(struct work_interval_instance_params))
        return kEINVAL;
    if (!copyin_ok || user_buf == nullptr)
        return kEFAULT;

    auto *params = static_cast<struct work_interval_instance_params *>(user_buf);
    InstanceArgsModel args = {
        .work_interval_id = work_interval_id,
        .instance_id = params->wiip_instance_id,
        .start = params->wiip_start,
        .finish = params->wiip_finish,
        .deadline = params->wiip_deadline,
        .complexity = params->wiip_complexity,
        .create_flags = params->wiip_create_flags,
    };

    // kern_work_interval_instance_ctl()
    if (!thread.has_wi || wi == nullptr || wi->id != work_interval_id ||
        thread.joined_wi_id != work_interval_id)
        return kEINVAL;
    if (wi->creator_uniqueid != task.uniqueid || wi->creator_pidversion != task.pidversion)
        return kEINVAL;
    if (operation == WORK_INTERVAL_OPERATION_START)
        args.instance_id = 0;
    if (perf.present)
        (void)perf.call(operation, &args);
    if (operation == WORK_INTERVAL_OPERATION_START) {
        // copyout(&instance_id, arg + offsetof(wiip_instance_id), sizeof(instance_id))
        params->wiip_instance_id = args.instance_id;
    }
    return kErrNone;
}

int errors = 0;
void check(bool ok, const char *what)
{
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", what);
        errors++;
    }
}

void test_work_interval()
{
    WorkIntervalModel wi{.id = 7, .creator_uniqueid = 11, .creator_pidversion = 3};
    ThreadModel thread{.joined_wi_id = 7, .has_wi = true};
    TaskModel task{.uniqueid = 11, .pidversion = 3};
    FakePerfController perf;
    struct work_interval_instance_params p{};
    p.wiip_work_interval_id = 7;
    p.wiip_instance_id = 0xdeadbeefULL;
    p.wiip_start = 0x10;
    p.wiip_finish = 0x20;
    p.wiip_deadline = 0x30;
    p.wiip_complexity = 0x40;
    p.wiip_create_flags = 0x2;

    // Invalid pointer and zero id.
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_START, 7, 0, sizeof(p), &p, true) == kEINVAL,
          "null arg -> EINVAL");
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_START, 0, 0x1000, sizeof(p), &p, true) == kEINVAL,
          "zero id -> EINVAL");
    // Short length (all three ops).
    for (uint32_t op : {WORK_INTERVAL_OPERATION_START, WORK_INTERVAL_OPERATION_UPDATE, WORK_INTERVAL_OPERATION_FINISH}) {
        check(model_work_interval_ctl(thread, task, &wi, perf, op, 7, 0x1000, sizeof(p) - 1, &p, true) == kEINVAL,
              "short length -> EINVAL");
    }
    // copyin failure.
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_START, 7, 0x1000, sizeof(p), &p, false) == kEFAULT,
          "copyin fault -> EFAULT");

    // START with default (no-op) callout: write back instance_id=0, preserve other fields.
    p.wiip_instance_id = 0xdeadbeefULL;
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_START, 7, 0x1000, sizeof(p), &p, true) == kErrNone,
          "START accepted");
    check(p.wiip_instance_id == 0, "START default callout returns instance_id 0");
    check(p.wiip_work_interval_id == 7 && p.wiip_start == 0x10 && p.wiip_finish == 0x20 &&
              p.wiip_deadline == 0x30 && p.wiip_complexity == 0x40 && p.wiip_create_flags == 0x2,
          "START preserves remaining instance fields");
    check(perf.calls == 0, "default callout is a no-op");

    // UPDATE/FINISH with matching id/creator/thread.
    p.wiip_instance_id = 0x55;
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_UPDATE, 7, 0x1000, sizeof(p), &p, true) == kErrNone,
          "UPDATE accepted");
    check(p.wiip_instance_id == 0x55, "UPDATE does not copy out instance id");
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_FINISH, 7, 0x1000, sizeof(p), &p, true) == kErrNone,
          "FINISH accepted");
    check(p.wiip_instance_id == 0x55, "FINISH does not copy out instance id");

    // Wrong thread (not joined / different interval), wrong creator task.
    ThreadModel unjoined{};
    check(model_work_interval_ctl(unjoined, task, &wi, perf, WORK_INTERVAL_OPERATION_START, 7, 0x1000, sizeof(p), &p, true) == kEINVAL,
          "thread not joined -> EINVAL");
    TaskModel other_task{.uniqueid = 12, .pidversion = 3};
    check(model_work_interval_ctl(thread, other_task, &wi, perf, WORK_INTERVAL_OPERATION_UPDATE, 7, 0x1000, sizeof(p), &p, true) == kEINVAL,
          "creator task mismatch -> EINVAL");
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_UPDATE, 8, 0x1000, sizeof(p), &p, true) == kEINVAL,
          "work interval id mismatch -> EINVAL");

    // START with a performance controller: assigned ID is copied out.
    perf.present = true;
    perf.next_instance_id = 0x1234;
    p.wiip_instance_id = 0xdeadbeefULL;
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_START, 7, 0x1000, sizeof(p), &p, true) == kErrNone,
          "START with controller accepted");
    check(p.wiip_instance_id == 0x1234, "START callout instance id copied back");
    check(perf.calls == 1 && perf.last_ctl == WORK_INTERVAL_OPERATION_START, "controller called with START");
    p.wiip_instance_id = 0x1234;
    check(model_work_interval_ctl(thread, task, &wi, perf, WORK_INTERVAL_OPERATION_FINISH, 7, 0x1000, sizeof(p), &p, true) == kErrNone,
          "FINISH with controller accepted");
    check(p.wiip_instance_id == 0x1234, "FINISH keeps caller instance id");

    // Illegal operations still return ENOTSUP.
    check(model_work_interval_ctl(thread, task, &wi, perf, 0x63, 7, 0x1000, sizeof(p), &p, true) == kENOTSUP,
          "illegal op -> ENOTSUP");
    check(model_work_interval_ctl(thread, task, &wi, perf, 0, 7, 0x1000, sizeof(p), &p, true) == kENOTSUP,
          "CREATE op not served by instance switch -> ENOTSUP");
}

// LOG-04: vm_stats() count policy from patch 0051. The kernel accepts up to
// 104 integer_t from macOS 27.3 userspace, logs/DTraces only above that, and
// still returns its own revision count (never invents 104 fields).
struct HostStatsResult {
    bool warned;
    bool failed;
    uint32_t out_count;
};

constexpr uint32_t kHostVmInfo64Count = 62;   // sizeof(vm_statistics64_data_t)/4 on 26C62 XNU
constexpr uint32_t kHostVmInfo64Rev0 = 1;     // less than REV0 is rejected by host.c
constexpr uint32_t kHostVmInfo64Rev3 = kHostVmInfo64Count;
constexpr uint32_t kNewestUserCount = 104;    // HOST_VM_INFO64 count requested by macOS 27.3 libsyscall

HostStatsResult vm_stats_count_policy(uint32_t requested)
{
    HostStatsResult r{};
    r.out_count = requested;
    if (requested > kNewestUserCount)
        r.warned = true;
    if (requested < kHostVmInfo64Rev0) {
        r.failed = true;
        return r;
    }
    // The kernel fills its own fields and writes back the count it produced.
    r.out_count = kHostVmInfo64Rev3;
    return r;
}

void test_host_stats()
{
    auto r62 = vm_stats_count_policy(kHostVmInfo64Count);
    check(!r62.warned && !r62.failed && r62.out_count == 62, "62 accepted, count unchanged");
    auto r104 = vm_stats_count_policy(104);
    check(!r104.warned && !r104.failed, "104 accepted without warning");
    check(r104.out_count == kHostVmInfo64Count, "kernel returns its own count, not 104");
    auto r63 = vm_stats_count_policy(63);
    check(!r63.warned && !r63.failed && r63.out_count == 62, "between revisions accepted, returns kernel count");
    auto r105 = vm_stats_count_policy(105);
    check(r105.warned && !r105.failed && r105.out_count == 62, ">104 still warns and fills kernel count");
    auto r0 = vm_stats_count_policy(0);
    check(r0.failed, "<REV0 fails as before");
}

} // namespace

int main()
{
    test_work_interval();
    test_host_stats();
    if (errors != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", errors);
        return 1;
    }
    std::printf("work_interval ABI/ops 6-8 and host_statistics64 count policy: OK\n");
    return 0;
}
