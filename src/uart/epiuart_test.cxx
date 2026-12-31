#include "../core/pep_diag.h"
// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winioctl.h>
#include <ntddser.h>
#include <cstdio>
#include <cstdarg>
#include <cwchar>
#include <vector>
#include "../epiuart_ioctl.h"
#include "../core/uart_stage.hxx"
// Preserve the pending I/O error across console or redirected logging.
void trace(const wchar_t *format, ...) {
    DWORD error = GetLastError();
    va_list args;
    va_start(args, format);
    vwprintf(format, args);
    va_end(args);
    fflush(stdout);
    SetLastError(error);
}
struct Operation {
    OVERLAPPED ov = {};
    Operation() { ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr); }
    ~Operation() {
        if (ov.hEvent)
            CloseHandle(ov.hEvent);
    }
    bool finish(HANDLE h, BOOL issued, DWORD ms, DWORD expected) {
        if (!issued && GetLastError() != ERROR_IO_PENDING)
            return false;
        DWORD n = 0;
        if (!GetOverlappedResultEx(h, &ov, &n, ms, FALSE)) {
            DWORD error = GetLastError();
            CancelIoEx(h, &ov);
            GetOverlappedResult(h, &ov, &n, TRUE);
            SetLastError(error);
            return false;
        }
        if (n != expected) {
            trace(L"short transfer %lu/%lu\n", n, expected);
            SetLastError(ERROR_INVALID_DATA);
            return false;
        }
        return true;
    }
};
bool ctl(HANDLE h, DWORD code, void *input = nullptr, DWORD len = 0, void *out = nullptr,
         DWORD bytes = 0) {
    Operation op;
    if (!op.ov.hEvent)
        return false;
    trace(L"BEGIN ioctl %08lx\n", code);
    BOOL sent = DeviceIoControl(h, code, input, len, out, bytes, nullptr, &op.ov);
    if (op.finish(h, sent, 5000, bytes)) {
        trace(L"OK ioctl %08lx\n", code);
        return true;
    }
    trace(L"IOCTL %08lx failed %lu\n", code, GetLastError());
    return false;
}
bool info(HANDLE h, EPIUART_DIAG &d, bool verify = false) {
    PowerInfo s{};
    if (ctl(h,QUP_POWER_INFO,nullptr,0,&s,sizeof(s)))
        trace(L"pep_found=%u pep_registered=%u pep_status=%08X aeob_bytes=%u pofx_registered=%u pofx_status=%08X f0_active=%u pstate_idx=%u pstate_status=%08X\n",
              s.pep_found,s.pep_registered,s.pep_status,s.aeob_bytes,s.pofx_registered,s.pofx_status,s.f0_active,s.pstate_idx,s.pstate_status);
    if (!ctl(h, IOCTL_EPIUART_DIAG, nullptr, 0, &d, sizeof(d)) || d.version != 1)
        return false;
    trace(L"0.%u baud=%u root_hz=%u clock=%u vote=%08X loop=%u TX=%llu RX=%llu irq=%llu overrun=%u "
            L"framing=%u parity=%u off=%u on=%u wake=%u queued=%u errors=%X\n",
            d.se, d.baud, d.root, d.clock, d.vote, d.loopback, d.tx, d.rx, d.irq, d.overrun, d.framing,
            d.parity, d.off, d.on, d.wakes, d.queued, d.errors);
    EPIUART_REGS r{};
    if (!ctl(h, IOCTL_EPIUART_REGS, nullptr, 0, &r, sizeof(r))) return !verify;
    trace(L"cmd_rcgr=%08X cfg_rcgr=%08X m=%08X n=%08X d=%08X cbcr=%08X valid=%u "
          L"ser_m_clk=%08X ser_s_clk=%08X m_irq_en=%08X s_irq_en=%08X rx_fifo_status=%08X\n"
          L"trips=%u empty=%u lost=%u last_m=%08X last_s=%08X last_fifo=%08X\n",
          r.cmd_rcgr,r.cfg_rcgr,r.m,r.n,r.d,r.cbcr,r.valid,r.ser_m_clk,r.ser_s_clk,r.m_irq_en,
          r.s_irq_en,r.rx_fifo_status,r.trips,r.empty,r.lost,r.last_m,r.last_s,r.last_fifo);
    EPIUART_IDLE_DIAG id{};
    if (ctl(h, IOCTL_EPIUART_IDLE_DIAG, nullptr, 0, &id, sizeof(id)))
        trace(L"wakeConnected=%u autoParked=%u autoParkCount=%u wakeCount=%u wakeTxCount=%u "
              L"optionalWhileActive=%u idleTimeoutMs=%u\n",
              id.wake_connected, id.auto_parked, id.auto_park_count, id.wake_count,
              id.wake_tx_count, id.optional_while_active, id.idle_timeout_ms);
    if (!verify) return true;
    const auto idx = d.baud == 115200 ? 0u : d.baud == 3000000 ? 4u : ~0u;
    return s.f0_active && !s.pstate_status && s.pstate_idx == idx && epiUartRateMatches(r,d);
}
bool loop(HANDLE h, DWORD baud, DWORD bytes, bool program = true) {
    EPIUART_DIAG before = {}, after = {};
    DWORD ms = DWORD(5000 + uint64_t(bytes) * 12000 / baud);
    SERIAL_TIMEOUTS t = {0, 0, ms, 0, ms};
    SERIAL_LINE_CONTROL line = {0, 0, 8};
    DWORD purge = 15;
    if ((program && (!ctl(h, IOCTL_SERIAL_SET_BAUD_RATE, &baud, 4) ||
                     !ctl(h, IOCTL_SERIAL_SET_LINE_CONTROL, &line, sizeof(line)))) ||
        !ctl(h, IOCTL_SERIAL_SET_TIMEOUTS, &t, sizeof(t)) ||
        (program && !ctl(h, IOCTL_SERIAL_PURGE, &purge, 4)) || !info(h, before) || before.loopback != 1 ||
        before.clock != 1 || before.baud != baud)
        return false;
    std::vector<unsigned char> tx(bytes), rx(bytes);
    DWORD seed = 12345;
    for (auto &b : tx) {
        seed = 1664525 * seed + 1013904223;
        b = static_cast<unsigned char>(seed >> 24);
    }
    Operation rd, wr;
    if (!rd.ov.hEvent || !wr.ov.hEvent)
        return false;
    LARGE_INTEGER freq, start, end;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    trace(L"BEGIN ReadFile %lu\n", bytes);
    BOOL reading = ReadFile(h, rx.data(), bytes, nullptr, &rd.ov);
    if (!reading && GetLastError() != ERROR_IO_PENDING)
        return false;
    trace(L"ReadFile submitted, BEGIN WriteFile %lu\n", bytes);
    BOOL writing = WriteFile(h, tx.data(), bytes, nullptr, &wr.ov);
    trace(L"WriteFile issued, waiting for TX\n");
    bool ok = wr.finish(h, writing, ms + 2000, bytes);
    if (!ok) {
        CancelIoEx(h, &rd.ov);
        DWORD ignored;
        GetOverlappedResult(h, &rd.ov, &ignored, TRUE);
    } else {
        trace(L"TX completed, waiting for RX\n");
        ok = rd.finish(h, TRUE, ms + 2000, bytes);
    }
    trace(L"TX/RX %ls\n", ok ? L"complete" : L"failed");
    QueryPerformanceCounter(&end);
    if (!info(h, after))
        return false;
    DWORD i = 0;
    while (i < bytes && tx[i] == rx[i])
        ++i;
    ok = ok && i == bytes && after.irq > before.irq && after.overrun == before.overrun &&
         after.parity == before.parity && after.framing == before.framing &&
         after.rx - before.rx == bytes && after.tx - before.tx == bytes;
    auto ticks = end.QuadPart - start.QuadPart;
    trace(L"%ls baud=%lu matched=%lu/%lu throughput=%llu B/s IRQ=%llu\n", ok ? L"PASS" : L"FAIL", baud,
            i, bytes, uint64_t(bytes) * freq.QuadPart / (ticks ? ticks : 1), after.irq - before.irq);
    return ok;
}
HANDLE openPort(const wchar_t *path, unsigned attempt) {
    // Resolve before CreateFileW so lookup cannot replace the failure status.
    using LastStatus = LONG (NTAPI *)();
    auto proc = GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetLastNtStatus");
    LastStatus last = nullptr;
    static_assert(sizeof(last) == sizeof(proc));
    memcpy(&last, &proc, sizeof(last));
    trace(L"BEGIN open %u %ls\n", attempt, path);
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        DWORD status = last ? DWORD(last()) : error;
        if ((error >> 16) == 0xe0e1)
            status = error;
        trace(L"Open %u failed win32=%lu NTSTATUS=%08lX stage=%ls\n", attempt, error, status,
              uart::stageName(status));
    } else
        trace(L"Open %u OK\n", attempt);
    return h;
}
bool printCtrlDiag(int filterSe = -1) {
    HANDLE h = CreateFileW(L"\\\\.\\EpiUartDiag", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        trace(L"Open \\\\.\\EpiUartDiag failed win32=%lu\n", GetLastError());
        return false;
    }
    EPIUART_CTRL_DIAG cd{};
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_EPIUART_CTRL_DIAG, nullptr, 0, &cd, sizeof(cd), &bytes, nullptr);
    DWORD err = GetLastError();
    CloseHandle(h);
    if (!ok || bytes != sizeof(cd)) {
        trace(L"IOCTL_EPIUART_CTRL_DIAG failed win32=%lu bytes=%lu/%zu\n", err, bytes, sizeof(cd));
        return false;
    }
    trace(L"EpiUart %u.%u.%u.%u\n", cd.version[0], cd.version[1], cd.version[2], cd.version[3]);
    bool shown = false;
    for (unsigned i = 0; i < 2; ++i) {
        const auto &p = cd.port[i];
        if (!p.present) {
            if (filterSe < 0 || (i == 0 ? 5 : 7) == filterSe)
                trace(L"%s: absent\n", i ? L"UAR8(COM2)" : L"UARD(COM1)");
            continue;
        }
        if (filterSe >= 0 && int(p.se) != filterSe)
            continue;
        shown = true;
        trace(L"%s (0.%u): online=%u clock=%u state=%u opened=%u failed=%u f0_active=%u pofx=%u "
              L"pstate_idx=%u pstate_status=%08X baud=%u root=%u vote=%08X\n",
              i ? L"UAR8(COM2)" : L"UARD(COM1)", p.se, p.online, p.clock, p.state, p.opened, p.failed,
              p.f0_active, p.pofx_registered, p.pstate_idx, p.pstate_status, p.baud, p.root, p.vote);
        trace(L"  wakeConnected=%u wakeCreateStatus=%08X wakeRetryStatus=%08X wakeFallbackStatus=%08X "
              L"wakeRawFlags=%04X wakeTrFlags=%04X wakeVec=%u wakeLvl=%u wakePassive=%u "
              L"wakeArmed=%u wakeReportedActive=%u\n",
              p.wake_connected, p.wake_create_status, p.wake_retry_status, p.wake_fallback_status,
              p.wake_raw_flags, p.wake_tr_flags, p.wake_vector, p.wake_level, p.wake_passive,
              p.wake_armed, p.wake_reported_active);
        trace(L"  autoParked=%u autoParkCount=%u wakeCount=%u wakeTxCount=%u optionalWhileActive=%u "
              L"idleTimeoutMs=%u\n",
              p.auto_parked, p.auto_park_count, p.wake_count, p.wake_tx_count,
              p.optional_while_active, p.idle_timeout_ms);
        trace(L"  pendingRead=%u pendingWrite=%u pendingWait=%u waitMask=%08X waitEvents=%08X "
              L"lastUnhandledIoctl=%08X unhandledIoctlCount=%u lastOffStatus=%08X offFailCount=%u "
              L"lastStage=%08X\n",
              p.pending_read, p.pending_write, p.pending_wait, p.wait_mask, p.wait_events,
              p.last_unhandled_ioctl, p.unhandled_ioctl_count, p.last_off_status, p.off_fail_count,
              p.last_stage);
        trace(L"  tx=%llu rx=%llu irq=%llu off=%u on=%u queued=%u errors=%X overrun=%u framing=%u "
              L"parity=%u trips=%u empty=%u lost=%u\n",
              p.tx, p.rx, p.irq, p.off, p.on, p.queued, p.errors, p.overrun, p.framing, p.parity,
              p.trips, p.empty, p.lost);
    }
    return filterSe < 0 || shown;
}
int wmain(int argc, wchar_t **argv) {
    if (argc == 2 && !wcscmp(argv[1], L"diag")) {
        bool ok = printCtrlDiag(-1);
        trace(L"diag %ls\n", ok ? L"PASS" : L"FAIL");
        return ok ? 0 : 1;
    }
    if (argc < 3) {
        trace(L"epiuart-test diag | info|rate-check|clock-cycle|loopback COM1 [--baud 115200|3000000] [--bytes "
                L"65536]\nstep-reopen COM1 | step-loopback COM1 | step-baud COM1 115200 | step-purge COM1 | step-txrx COM1 64\n");
        return 2;
    }
    bool cycle = !wcscmp(argv[1], L"clock-cycle"), show = !wcscmp(argv[1], L"info");
    const bool toggle = !wcscmp(argv[1], L"step-loopback"), speedOnly = !wcscmp(argv[1], L"step-baud");
    const bool purgeOnly = !wcscmp(argv[1], L"step-purge"), dataOnly = !wcscmp(argv[1], L"step-txrx");
    const bool reopen = !wcscmp(argv[1], L"step-reopen");
    const bool rates = !wcscmp(argv[1], L"rate-check");
    const bool step = rates || reopen || toggle || speedOnly || purgeOnly || dataOnly;
    if (!step && !cycle && !show && wcscmp(argv[1], L"loopback"))
        return 2;
    DWORD baud = 0, bytes = 65536;
    if (step) {
        if (argc != (speedOnly || dataOnly ? 4 : 3))
            return 2;
        if (argc == 4) {
            wchar_t *end = nullptr;
            DWORD n = wcstoul(argv[3], &end, 10);
            if (*end || !n || n > 0xffffff || (speedOnly && (n < 110 || n > 3000000)))
                return 2;
            if (speedOnly)
                baud = n;
            else
                bytes = n;
        }
    }
    for (int i = 3; !step && i < argc; i += 2) {
        if (i + 1 >= argc || show || cycle)
            return 2;
        wchar_t *tail = nullptr;
        DWORD v = wcstoul(argv[i + 1], &tail, 10);
        if (*tail || !v)
            return 2;
        if (!wcscmp(argv[i], L"--baud") && (v == 115200 || v == 3000000))
            baud = v;
        else if (!wcscmp(argv[i], L"--bytes") && v <= 0xffffff)
            bytes = v;
        else
            return 2;
    }
    wchar_t path[1024];
    if ((reopen || rates) && _wcsicmp(argv[2], L"COM1"))
        return 2;
    if (swprintf_s(path, L"%ls%ls", !_wcsnicmp(argv[2], L"COM", 3) ? L"\\\\.\\" : L"", argv[2]) < 0)
        return 2;
    HANDLE h = openPort(path, 1);
    if (h == INVALID_HANDLE_VALUE) {
        if (show && GetLastError() == ERROR_ACCESS_DENIED) {
            int filterSe = !_wcsicmp(argv[2], L"COM1") ? 5 : !_wcsicmp(argv[2], L"COM2") ? 7 : -1;
            trace(L"Falling back to \\\\.\\EpiUartDiag (read-only)\n");
            bool ok = printCtrlDiag(filterSe);
            trace(L"info %ls\n", ok ? L"PASS" : L"FAIL");
            return ok ? 0 : 1;
        }
        return 1;
    }
    EPIUART_DIAG d = {};
    bool ok = info(h, d);
    if (reopen) {
        trace(L"BEGIN close 1\n");
        if (!CloseHandle(h) || !ok || d.se != 5 || !d.clock || d.loopback) {
            trace(L"FAIL first close or unexpected port state\n");
            return 1;
        }
        trace(L"Close 1 OK\n");
        h = openPort(path, 2);
        if (h == INVALID_HANDLE_VALUE)
            return 1;
        EPIUART_DIAG again = {};
        ok = info(h, again) && again.se == 5 && again.clock && !again.loopback &&
             again.baud == d.baud && again.root == d.root && again.on > d.on && again.off > d.off;
    } else if (ok && !show) {
        if (d.se != 5) {
            trace(L"Refusing diagnostics on the Bluetooth UART\n");
            CloseHandle(h);
            return 2;
        }
        DWORD enable = 1, disable = 0;
        if (rates) {
            for (DWORD speed : {115200ul, 3000000ul, 115200ul}) {
                trace(L"BEGIN rate-check %lu\n",speed);
                if (!ctl(h, IOCTL_SERIAL_SET_BAUD_RATE, &speed, 4) ||
                    !info(h, d, true) || d.baud != speed) {
                    ok = false;
                    break;
                }
            }
        } else if (speedOnly || purgeOnly) {
            DWORD purge = 15;
            trace(L"BEGIN %ls\n", argv[1]);
            ok = speedOnly ? ctl(h, IOCTL_SERIAL_SET_BAUD_RATE, &baud, 4)
                           : ctl(h, IOCTL_SERIAL_PURGE, &purge, 4);
            ok = ok && info(h, d) && d.clock && (!speedOnly || d.baud == baud);
        } else {
            trace(L"BEGIN loopback ON\n");
            ok = ctl(h, IOCTL_EPIUART_SET_LOOPBACK, &enable, 4);
            if (ok && step) {
                ok = info(h, d) && d.loopback && d.clock && d.baud;
                if (ok && dataOnly)
                    ok = loop(h, d.baud, bytes, false);
            }
            if (ok && cycle) {
                if (!info(h, d))
                    ok = false;
                auto off = d.off, on = d.on, prior = d.baud;
                ok = ok && ctl(h, EPIUART_OFF) && info(h, d) && !d.clock && d.off > off; // qcpep may own an independent vote
                bool restored = ctl(h, EPIUART_ON) && info(h, d) && d.clock && d.on > on && d.loopback;
                ok = ok && restored && d.baud == prior && loop(h, prior, bytes, false);
            }
            for (DWORD speed : {115200ul, 3000000ul})
                if (ok && !step && !cycle && (!baud || baud == speed))
                    ok = loop(h, speed, bytes);
            trace(L"BEGIN loopback OFF\n");
            if (!ctl(h, IOCTL_EPIUART_SET_LOOPBACK, &disable, 4) || !info(h, d) || d.loopback)
                ok = false;
        }
    }
    trace(L"BEGIN close\n");
    if (!CloseHandle(h))
        ok = false;
    trace(L"%ls %ls\n", argv[1], ok ? L"PASS" : L"FAIL");
    return ok ? 0 : 1;
}
