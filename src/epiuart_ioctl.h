// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#define IOCTL_EPIUART_DIAG CTL_CODE(FILE_DEVICE_SERIAL_PORT, 0x860, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_EPIUART_SET_LOOPBACK                                                                       \
    CTL_CODE(FILE_DEVICE_SERIAL_PORT, 0x861, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#define EPIUART_PARK 0x001b00c8u
#define EPIUART_OFF 0x001b00ccu
#define EPIUART_ON 0x001b00d0u
struct EPIUART_DIAG {
    uint64_t tx, rx, irq;
    uint32_t se, baud, root, clock, loopback, overrun, framing, parity, off, on, queued, errors, version,
        vote, cts, wakes;
};
