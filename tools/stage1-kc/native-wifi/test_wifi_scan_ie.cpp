// SPDX-License-Identifier: MIT
#include "WifiScanResult.h"
#include <cstdio>
#include <cstring>

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "FAIL %d: %s\n", __LINE__, #c); failures++; } } while (0)

int main()
{
    // Valid IE stream: SSID (1, 3, "abc") + DS params (3, 1, 6) + vendor (221, 2, 0x11, 0x22).
    const uint8_t ie[] = {1, 3, 'a', 'b', 'c', 3, 1, 6, 221, 2, 0x11, 0x22};
    CHECK(sheng_wifi_ie_complete_length(ie, sizeof ie) == sizeof ie);
    // Truncated TLV tail is excluded, valid prefix kept.
    CHECK(sheng_wifi_ie_complete_length(ie, sizeof ie - 1) == 8);
    CHECK(sheng_wifi_ie_complete_length(ie, 7) == 5);
    CHECK(sheng_wifi_ie_complete_length(ie, 3) == 0);
    // NULL/zero safe.
    CHECK(sheng_wifi_ie_complete_length(nullptr, 10) == 0);
    CHECK(sheng_wifi_ie_complete_length(ie, 0) == 0);

    struct sheng_wifi_scan_result r;
    std::memset(&r, 0xA5, sizeof r);
    // Caller normally zeroes r; emulate stamp's contract on fresh memory.
    std::memset(&r, 0, sizeof r);
    const uint32_t request = SHENG_WIFI_SCAN_ELEMENTS + 100;
    sheng_wifi_scan_result_stamp(&r, ie, sizeof ie, 123, 1000000000ULL, request);
    CHECK(r.elements_length == sizeof ie);
    CHECK(std::memcmp(r.elements, ie, sizeof ie) == 0);
    const uint8_t zero[sizeof ie] = {};
    CHECK(std::memcmp(r.elements + sizeof ie, zero, sizeof zero) == 0);
    CHECK(r.age_ms == 123);
    CHECK(r.timestamp == 1000000000ULL - 123ULL * 1000000ULL);

    // Request room smaller than validated IE: prefix clipped to room, still TLV may be partial? room=10 -> first 7 complete bytes.
    std::memset(&r, 0, sizeof r);
    sheng_wifi_scan_result_stamp(&r, ie, sizeof ie, 1, 5000, SHENG_WIFI_SCAN_ELEMENTS + 10);
    CHECK(r.elements_length == 10); // complete prefix is 12, room is 10
    CHECK(std::memcmp(r.elements, ie, 10) == 0);

    // Malformed payload: stamp copies only complete TLVs.
    const uint8_t malformed[] = {1, 3, 'x', 'y', 'z', 3, 5, 1, 2}; // second IE length 5 but only 3 bytes present
    std::memset(&r, 0, sizeof r);
    sheng_wifi_scan_result_stamp(&r, malformed, sizeof malformed, 0, 1000, 4096);
    CHECK(r.elements_length == 5);
    CHECK(std::memcmp(r.elements, malformed, 5) == 0);
    CHECK(sheng_wifi_ie_complete_length(malformed, sizeof malformed) == 5);
    // NULL elements and oversized length: clamp at 2048 and no NULL deref.
    std::memset(&r, 0, sizeof r);
    sheng_wifi_scan_result_stamp(&r, nullptr, 4096, 0, 1000, 4096);
    CHECK(r.elements_length == 0);
    static uint8_t big_ie[SHENG_WIFI_SCAN_ELEMENTS_BYTES];
    big_ie[0] = 1;
    big_ie[1] = 2;
    big_ie[2] = 0x41;
    big_ie[3] = 0x42;
    CHECK(sheng_wifi_ie_complete_length(big_ie, SIZE_MAX) == SHENG_WIFI_SCAN_ELEMENTS_BYTES);

    if (failures) return 1;
    std::printf("Wi-Fi scan IE complete-TLV bounds: OK\n");
    return 0;
}
