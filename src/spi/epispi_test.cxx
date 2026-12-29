#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cwchar>
#include "../core/epigpi_if.h"
int wmain(int argc, wchar_t **argv) {
    bool watch = argc == 3 && !wcscmp(argv[1], L"watch");
    int n = watch ? _wtoi(argv[2]) : 1;
    if ((!watch && (argc != 2 || wcscmp(argv[1], L"info"))) || n < 1 || n > 86400) {
        puts("epispi-test 1.0.0.6: info | watch <seconds>");
        return 2;
    }
    HANDLE h = CreateFileW(L"\\\\.\\EpiSpiDiag", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        printf("open %lu\n", GetLastError());
        return 1;
    }
    do {
        SpiStats s{};
        DWORD got;
        if (!DeviceIoControl(h, SPI_INFO, nullptr, 0, &s, sizeof(s), &got, nullptr) || got != sizeof(s)) {
            printf("info %lu\n", GetLastError());
            CloseHandle(h);
            return 1;
        }
        printf("EpiSpi 1.0.0.6 pep_found=%u pep_registered=%u pep_status=%08X aeob_bytes=%u "
               "pofx_registered=%u pofx_status=%08X perf_status=%08X perf_count=%u perf_idx=%u perf_hz=%u "
               "online=%u fail_stage=%u admit_flags=%x\n"
               "rates=[%u,%u,%u,%u,%u,%u,%u,%u]\n"
               "vote2=%08x cbcr=%08x cmd=%08x cfg=%08x m=%08x n=%08x d=%08x dfs=%08x resolved_hz=%u\n"
               "slot=%u gsi=%u gpi_bound=%u targets=%u quarantined=%u gpi_irq=%llu se_irq=%llu "
               "duplex_ok=%llu seq_ok=%llu write_ok=%llu read_ok=%llu errors=%llu timeouts=%llu "
               "avg_us=%u max_us=%u\n",
               s.pep_found, s.pep_registered, s.pep_status, s.aeob_bytes, s.pofx_registered, s.pofx_status,
               s.perf_status, s.perf_count, s.perf_idx, s.perf_hz, s.online, s.fail_stage, s.admit_flags,
               s.perf_rates[0], s.perf_rates[1], s.perf_rates[2], s.perf_rates[3],
               s.perf_rates[4], s.perf_rates[5], s.perf_rates[6], s.perf_rates[7],
               s.vote2, s.cbcr, s.cmd, s.cfg, s.m, s.n, s.d, s.dfs, s.resolved_hz, s.slot, s.gsi,
               s.gpi_bound, s.targets, s.quarantined, s.gpi_irq, s.se_irq, s.duplex_ok, s.seq_ok,
               s.write_ok, s.read_ok, s.errors, s.timeouts, s.avg_us, s.max_us);
        fflush(stdout);
        if (watch)
            Sleep(1000);
    } while (--n);
    CloseHandle(h);
    return 0;
}
