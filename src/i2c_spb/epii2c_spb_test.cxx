// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cwchar>
#include "../epii2c_ioctl.h"
#include "diag.h"
#include "../core/pep_print.hxx"

int wmain(int argc, wchar_t **argv) {
    bool info = argc == 2 && !wcscmp(argv[1], L"info");
    bool test = argc == 3 && !wcscmp(argv[1], L"selftest") &&
                (!wcscmp(argv[2], L"0.1") || !wcscmp(argv[2], L"1.1"));
    if (!info && !test) {
        puts("epii2c-spb-test info | selftest 0.1 | selftest 1.1");
        return 2;
    }
    HANDLE h = CreateFileW(L"\\\\.\\EpiI2cSpbDiag", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        printf("Open failed %lu\n", GetLastError());
        return 1;
    }
    SpbInfo state = {};
    SpbTest results = {};
    uint32_t slot = test && argv[2][0] == L'1' ? 2u : 0u;
    DWORD bytes = 0, size = info ? sizeof(state) : sizeof(results);
    BOOL ok = DeviceIoControl(h, info ? SPB_INFO : SPB_TEST, info ? nullptr : &slot,
                              info ? 0 : sizeof(slot), info ? (void *)&state : (void *)&results,
                              size, &bytes, nullptr);
    if (info && ok) printPower(h);
    DWORD error = GetLastError();
    CloseHandle(h);
    if (!ok || bytes != size) {
        printf("Diagnostic failed %lu (%lu bytes)\n", error, bytes);
        return 1;
    }
    if (info) {
        printf("EpiI2cSpb %u.0.0.%u\n", state.version[0], state.version[3]);
        for (unsigned i = 0; i < 2; ++i) {
            auto &s = state.bus[i];
            if (!s.present) {
                printf("%u.1 absent\n", i);
                continue;
            }
            printf("%u.1 slot=%u GSI=%u online=%u irq_count=%llu ok=%llu nack=%llu err=%llu "
                   "timeout=%llu avg_us=%u max_us=%u vote2=%08X cbcr=%08X cmd=%08X dfs=%08X "
                   "targets=%u quarantined=%u\n", i, s.slot, s.gsi, s.online, s.irq_count,
                   s.ok, s.nack, s.err, s.timeout, s.avg_us, s.max_us, s.vote2, s.cbcr, s.cmd,
                   s.dfs, s.targets, s.quarantined);
        }
        return 0;
    }
    bool pass = results.slot == slot && results.count == (slot ? 1u : 2u);
    for (unsigned i = 0; i < results.count && i < 2; ++i) {
        auto &p = results.probe[i];
        printf("%u.1 addr=%02X rc=%u data=%02X irq=%llu->%llu%s\n", slot / 2, p.address,
               p.result, p.value, p.before, p.after, p.result == EPII2C_NACK ? " NACK" : "");
        pass = pass && p.after > p.before &&
               (slot ? (p.address == 0x28 && (p.result == EPII2C_OK || p.result == EPII2C_NACK))
                     : (!p.result && p.address == (i ? 0x42u : 0x20u) && p.value == (i ? 0xf1u : 2u)));
    }
    puts(pass ? "PASS" : "FAIL");
    return pass ? 0 : 1;
}
