// SPDX-License-Identifier: MIT
// Host tests (ASan/UBSan) for battery capacity conversion, AC debounce and
// PLD-aware publish deduplication models. No production wiring is exercised.
#include "X1EBatteryPolicy.h"
#include <cstdint>
#include <cstdio>

using namespace x1e_batt_policy;

static int gFailures = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        ++gFailures; \
    } \
} while (0)

static void testCapacityConversion()
{
    CHECK(effectiveNominalMv(7720u) == 7720u);
    CHECK(effectiveNominalMv(15440u) == 15440u);
    CHECK(effectiveNominalMv(0u) == kNominalVoltageMv);
    CHECK(effectiveNominalMv(4999u) == kNominalVoltageMv);
    CHECK(effectiveNominalMv(5000u) == 5000u);
    CHECK(effectiveNominalMv(25000u) == 25000u);
    CHECK(effectiveNominalMv(25001u) == kNominalVoltageMv);

    CHECK(capacityToMah(70000u, 0u, 7720u) == 9067u);
    CHECK(capacityToMah(70000u, 0u, 15440u) == 4533u);
    CHECK(capacityToMah(70000u, 0u, 0u) == 9067u);
    CHECK(capacityToMah(70000u, 0u, 4999u) == 9067u);
    CHECK(capacityToMah(70000u, 0u, 25001u) == 9067u);
    CHECK(capacityToMah(6500u, 1u, 15440u) == 6500u);
    CHECK(capacityToMah(6500u, 2u, 15440u) == 6500u); // unknown unit passes through like powerUnit==1
    CHECK(capacityToMah(UINT32_MAX, 0u, 5000u) == 858993459u);
    CHECK(capacityToMah(0u, 0u, 7720u) == 0u);

    // The API only accepts a design voltage, never live pack voltage (which
    // may sag under load), so identical raw mWh always yields identical mAh.
    CHECK(capacityToMah(24000u, 0u, 15440u) == 1554u);
    CHECK(capacityToMah(24000u, 0u, 0u) == 3108u);
}

static void testExternalDebounce()
{
    ExternalDebounce db{};
    bool recheck = false;

    // First sample establishes baseline immediately.
    CHECK(db.observe(true, 1000000000ULL, &recheck) == true);
    CHECK(!recheck && db.absorbedGlitches == 0u);

    // 1499 ms dropout stays AC; exact 1500 ms transitions; 1501 ms also transitions.
    CHECK(db.observe(false, 2000000000ULL, &recheck) == true);
    CHECK(recheck && db.disconnectPending);
    CHECK(db.observe(false, 3499000000ULL, &recheck) == true);
    CHECK(recheck && db.disconnectPending);
    CHECK(db.observe(false, 3500000000ULL, &recheck) == false);
    CHECK(!recheck && !db.disconnectPending);

    // 1501 ms and rapid repeated plug/unplug count glitches without leaking AC.
    CHECK(db.observe(true, 4000000000ULL, &recheck) == true);
    CHECK(db.observe(false, 5000000000ULL, &recheck) == true);
    CHECK(db.observe(true, 5100000000ULL, &recheck) == true);
    CHECK(db.absorbedGlitches == 1u && !db.disconnectPending);
    CHECK(db.observe(false, 6000000000ULL, &recheck) == true);
    CHECK(db.observe(false, 7501000000ULL, &recheck) == false);
    CHECK(!recheck && !db.disconnectPending);

    // Sleep cancellation/reset must clear pending state; wake resamples fresh.
    CHECK(db.observe(true, 8000000000ULL, &recheck) == true);
    CHECK(db.observe(false, 9000000000ULL, &recheck) == true);
    db.reset();
    CHECK(db.observe(false, 9999999999ULL, &recheck) == false);
    CHECK(!recheck);
    CHECK(db.observe(true, 10000000000ULL, &recheck) == true);
    CHECK(!recheck);

    // Initial sample on battery is reflected immediately too.
    ExternalDebounce battery{};
    CHECK(battery.observe(false, 1ULL, &recheck) == false);
    CHECK(!recheck && !battery.disconnectPending);
}

static PublishDigest baseDigest()
{
    PublishDigest d{};
    d.external = true;
    d.full = true;
    d.percent = 100;
    d.amperageMa = 0;
    d.voltageMv = 8691;
    d.curCap = 50790;
    d.fullCap = 51030;
    d.designCap = 70000;
    d.effectiveNominalMv = 7720;
    d.cycleCount = 52;
    d.tempCentiC = 2940;
    d.tteMin = kUnknownMinutes;
    d.ttfMin = 0;
    d.chgSource = 2;
    d.pldValid = true;
    d.pldUsbInMw = 29090;
    d.systemPowerInMw = 29090;
    d.batteryPowerMw = 0;
    d.systemLoadMw = 29090;
    return d;
}

static void testPublishDigest()
{
    const PublishDigest a = baseDigest();

    CHECK(shouldPublishUpdate(false, PublishDigest{}, a));
    CHECK(shouldPublishUpdate(true, a, a, true));   // forced refresh always publishes
    CHECK(!shouldPublishUpdate(true, a, a));

    PublishDigest jitter = a;
    jitter.voltageMv = 8681;
    jitter.curCap = 50770;
    jitter.tempCentiC = 2943;
    CHECK(!shouldPublishUpdate(true, a, jitter));

    PublishDigest vDelta = a;
    vDelta.voltageMv = 8666;
    CHECK(shouldPublishUpdate(true, a, vDelta));
    PublishDigest tDelta = a;
    tDelta.tempCentiC = 2945;
    CHECK(shouldPublishUpdate(true, a, tDelta));
    PublishDigest cDelta = a;
    cDelta.curCap = 50740;
    CHECK(shouldPublishUpdate(true, a, cDelta));

    // PLD validity and input power changes must never be suppressed.
    PublishDigest pldOff = a;
    pldOff.pldValid = false;
    pldOff.pldUsbInMw = 0;
    pldOff.systemPowerInMw = 0;
    pldOff.systemLoadMw = 0;
    CHECK(shouldPublishUpdate(true, a, pldOff));
    CHECK(shouldPublishUpdate(true, pldOff, a));

    PublishDigest pldPower = a;
    pldPower.pldUsbInMw = 31000;
    pldPower.systemPowerInMw = 31000;
    pldPower.systemLoadMw = 31000;
    CHECK(shouldPublishUpdate(true, a, pldPower));

    // Changing only the input-power field must publish when PLD is valid.
    PublishDigest pldInputOnly = a;
    pldInputOnly.pldUsbInMw = 30000;
    CHECK(shouldPublishUpdate(true, a, pldInputOnly));

    // BAT_INFO design voltage changing from invalid/fixed nominal to a valid
    // design voltage changes derived mAh even when raw capacities stay fixed.
    PublishDigest designVoltage = a;
    designVoltage.effectiveNominalMv = 15440u;
    CHECK(shouldPublishUpdate(true, a, designVoltage));

    PublishDigest load = a;
    load.systemLoadMw = 29990;
    CHECK(shouldPublishUpdate(true, a, load));
    PublishDigest battPower = a;
    battPower.batteryPowerMw = 1500;
    CHECK(shouldPublishUpdate(true, a, battPower));

    // Invalid PLD with same derived zero telemetry is stable despite stale input field.
    PublishDigest invalidStale = pldOff;
    invalidStale.pldUsbInMw = 12345;
    CHECK(!shouldPublishUpdate(true, pldOff, invalidStale));

    // AC endpoint transitions, charging flags and sign/zero crossing publish now.
    PublishDigest acOff = a;
    acOff.external = false;
    CHECK(shouldPublishUpdate(true, a, acOff));
    PublishDigest charging = a;
    charging.charging = true;
    CHECK(shouldPublishUpdate(true, a, charging));
    PublishDigest iZero = a;
    iZero.amperageMa = -10;
    CHECK(shouldPublishUpdate(true, a, iZero));
    PublishDigest iPos = iZero;
    iPos.amperageMa = 10;
    CHECK(shouldPublishUpdate(true, iZero, iPos));
    PublishDigest iSmall = iZero;
    iSmall.amperageMa = -30;
    CHECK(!shouldPublishUpdate(true, iZero, iSmall));
    iSmall.amperageMa = -35;
    CHECK(shouldPublishUpdate(true, iZero, iSmall));
}

int main()
{
    testCapacityConversion();
    testExternalDebounce();
    testPublishDigest();
    if (gFailures) {
        std::fprintf(stderr, "%d failure(s)\n", gFailures);
        return 1;
    }
    std::puts("PASS battery capacity conversion, AC debounce, PLD-aware publish digest");
    return 0;
}
