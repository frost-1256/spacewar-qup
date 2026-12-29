// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#define IOCTL_EPIUART_DIAG CTL_CODE(FILE_DEVICE_SERIAL_PORT, 0x860, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_EPIUART_SET_LOOPBACK                                                                       \
    CTL_CODE(FILE_DEVICE_SERIAL_PORT, 0x861, METHOD_BUFFERED, FILE_WRITE_ACCESS)
// Separate read-only snapshot preserves the original diagnostic ABI.
#define IOCTL_EPIUART_REGS CTL_CODE(FILE_DEVICE_SERIAL_PORT, 0x862, METHOD_BUFFERED, FILE_READ_ACCESS)
struct EPIUART_REGS {
    uint32_t cmd_rcgr, cfg_rcgr, m, n, d, cbcr;
    uint32_t ser_m_clk, ser_s_clk, m_irq_en, s_irq_en, rx_fifo_status;
    uint32_t valid, trips, empty, lost, last_m, last_s, last_fifo;
};
#define EPIUART_PARK 0x001b00c8u
#define EPIUART_OFF 0x001b00ccu
#define EPIUART_ON 0x001b00d0u
struct EPIUART_DIAG {
    uint64_t tx, rx, irq;
    uint32_t se, baud, root, clock, loopback, overrun, framing, parity, off, on, queued, errors, version,
        vote, cts, wakes;
};

#ifdef __cplusplus
inline bool epiUartRateMatches(const EPIUART_REGS &r, const EPIUART_DIAG &d) {
    const auto m = r.m & 65535u, n = (~r.d) & 65535u;
    // Only certify the measured GPLL0-even parent, HID=1, dual-edge M/N.
    return r.valid &&
           !(r.cmd_rcgr & 0x80000001u) && !(r.cbcr >> 31) && (r.cfg_rcgr & 0x371fu) == 0x2601 &&
           m && n > m && ((~r.n) & 65535u) == n - m && 300000000ull*m == uint64_t(d.root)*n &&
           r.ser_m_clk == r.ser_s_clk && (r.ser_m_clk & 15) == 1 &&
           uint64_t(d.baud)*16*(r.ser_m_clk >> 4) == d.root;
}
#endif
