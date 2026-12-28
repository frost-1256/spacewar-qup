// SPDX-License-Identifier: MIT
// Independent open-source GENI FIFO implementation based on reverse engineering.
#pragma once
#include "../epii2c_ioctl.h"
namespace geni {
using U = uint32_t;
using Transfer = EPII2C_TRANSFER;
inline bool targetAllowed(U bus, U a) {
    switch (bus) {
    case 0:
        return a == 0x20 || a == 0x42 || a == 8 || a == 9 || a == 12 || a == 13 || a == 0x64;
    case 1:
        return a == 0x34 || a == 0x35;
    case 2:
        return a == 0x28;
    default:
        return false;
    }
}
inline bool valid(const Transfer &x) {
    if (x.abi_version != 1 || (x.flags & ~1u) || x.write_len > 256 || x.read_len > 256 ||
        !(x.write_len | x.read_len) ||
        (x.speed_khz && x.speed_khz != 100 && x.speed_khz != 400 && x.speed_khz != 1000))
        return false;
    return targetAllowed(x.bus_id, x.addr7);
}
// Caller serializes both the bookkeeping and the VOTE2 read/modify/write.
struct Votes {
    U owned, refs[32];
    U acquire(U current, U mask) {
        for (U i = 0; i < 32; i++) {
            U bit = 1u << i;
            if ((mask & bit) && !refs[i]++ && !(current & bit))
                owned |= bit; // only the first holder establishes ownership
        }
        return current | mask;
    }
    U release(U current, U mask) {
        for (U i = 0; i < 32; i++) {
            U bit = 1u << i;
            if ((mask & bit) && refs[i] && !--refs[i]) {
                current &= ~(owned & bit);
                owned &= ~bit;
            }
        }
        return current;
    }
};
constexpr U done = 1, rxEvents = 3u << 26, txEvent = 1u << 30, fifoErrors = 0x03c00000;
inline U error(U irq) {
    if (irq & 0x2000)
        return EPII2C_ARB_LOST;
    if (irq & 0x1000)
        return EPII2C_PROTOCOL;
    if (irq & 0x400)
        return EPII2C_NACK;
    if (irq & fifoErrors)
        return EPII2C_FIFO_ERR;
    return (irq & 0x7e) ? EPII2C_PROTOCOL : EPII2C_OK;
}
// Ordered 32-bit register I/O. ClockProvider holds clocks and pin lease through
// both phases. StallFn provides monotonic microseconds and bounded poll pacing.
template <class RegIo, class ClockProvider, class StallFn> struct Engine {
    RegIo &io;
    ClockProvider &clock;
    StallFn &wait;
    bool &quarantine;
    bool lost = false;
    bool powered() {
        if (!lost && !clock.ready()) {
            quarantine = true;
            lost = true;
        }
        return !lost;
    }
    U txDepth = 0, rxDepth = 0;
    U r(U off) { return io.read(off); }
    void w(U off, U val) { io.write(off, val); }
    bool idle() { return !(r(0x40) & 0x1001); }
    bool released() {
        for (U i = 0; i < 20; i++) {
            if ((r(0x908) & 3) == 3)
                return true;
            wait();
        }
        return false;
    }
    U initialize(Transfer &x) {
        if (((r(0x68) >> 8) & 255) != 3 || r(0x64) || !idle())
            return EPII2C_PROTOCOL;
        U t = r(0xe24), s = r(0xe28);
        txDepth = (t >> 16) & 63;
        rxDepth = (s >> 16) & 63;
        if (txDepth < 4 || rxDepth < txDepth || ((t >> 24) & 63) != 32 || ((s >> 24) & 63) != 32)
            return EPII2C_FIFO_ERR;
        // A polled client must not generate a GSI while sharing a controller.
        w(0xe1c, 0);
        w(0xe18, 0);
        if (r(0xe1c) & 15)
            return EPII2C_PROTOCOL;
        clock.pins();
        if (!powered())
            return EPII2C_CLOCK_FAIL;
        x.ios_before = r(0x908);
        w(0x28, r(0x28) | 127);
        w(0x24, 127);
        if ((x.ios_before & 3) != 3)
            w(0x20, 1);
        if (!released())
            return EPII2C_STUCK_LINES;
        w(0x258, r(0x258) & ~1u);
        w(0x618, ~0u);
        w(0x648, ~0u);
        w(0xc44, ~0u);
        w(0xd44, ~0u);
        w(0x80c, 0);
        w(0x810, txDepth - 1);
        w(0x814, txDepth);
        w(0x614, r(0x614) | 0x7fc0347f);
        w(0x644, r(0x644) | 0x03003e3f);
        w(0x7c, 0);
        U k = x.speed_khz;
        w(0x48, k == 100 ? 0x71 : k == 1000 ? 0x11 : 0x21);
        w(0x278, k == 100 ? 0xa02c1a : k == 1000 ? 0x302412 : 0x702818);
        w(0x260, 0x7f8fe);
        w(0x264, 0xffefe);
        w(0x284, 0x7f8fe);
        w(0x288, 0xffefe);
        if ((r(0x800) & 0xfffffff) || (r(0x804) & 0x1ffffff))
            return EPII2C_FIFO_ERR;
        return EPII2C_OK;
    }
    bool stop(U ctrl, U ack) {
        if (!powered())
            return false;
        w(0x618, ~0u);
        w(0x604, ctrl);
        auto end = wait.now() + 1000000;
        do {
            if (!powered())
                return false;
            U irq = r(0x610);
            if ((irq & ack) && idle()) {
                w(0x618, irq);
                return true;
            }
            wait();
        } while (wait.now() < end);
        return false;
    }
    U recover(U cause) {
        w(0x80c, 0);
        if (cause == EPII2C_TIMEOUT && !released()) {
            quarantine = true;
            return cause;
        }
        U enabled = r(0x614);
        w(0x614, enabled & ~done);
        bool stopped = stop(4, 16) || stop(2, 32);
        if (lost)
            return EPII2C_CLOCK_FAIL;
        w(0x614, enabled);
        if (!stopped || !released())
            quarantine = true;
        return cause;
    }
    U phase(Transfer &x, bool read) {
        if (!powered())
            return EPII2C_CLOCK_FAIL;
        U n = read ? x.read_len : x.write_len, pos = 0;
        U speed = x.speed_khz ? x.speed_khz : 400;
        auto end = wait.now() + 500000 + 10 * (n * 9000 / speed);
        w(read ? 0x270 : 0x26c, n);
        w(0x600, ((read ? 2u : 1u) << 27) | (x.addr7 << 9) | (!read && x.read_len ? 4 : 0));
        if (!read)
            w(0x80c, 1);
        U polls = 0;
        do {
            if ((++polls % 32) == 0 && !powered())
                return EPII2C_CLOCK_FAIL;
            U irq = r(0x610), rx = r(0x804);
            x.m_irq_raw |= irq;
            U fail = error(irq);
            if (fail)
                return recover(fail);
            if (!read && (irq & txEvent) && !(irq & done)) {
                U used = r(0x800) & 0xfffffff;
                if (used > txDepth)
                    return recover(EPII2C_FIFO_ERR);
                for (U count = 0; count < txDepth - 1 && count < txDepth - used && pos < n;
                     count++) {
                    U word = 0;
                    for (U j = 0; j < 4 && pos < n; j++)
                        word |= U(x.write_buf[pos++]) << (8 * j);
                    w(0x700, word);
                }
                if (pos == n)
                    w(0x80c, 0);
            }
            if (read && (irq & (rxEvents | done))) {
                U words = rx & 0x1ffffff, tail = (rx >> 28) & 7;
                if (words > rxDepth)
                    return recover(EPII2C_FIFO_ERR);
                while (words) {
                    U bytes = (words == 1 && (rx >> 31) && tail) ? tail : 4;
                    if (bytes > 4 || pos >= n)
                        return recover(EPII2C_FIFO_ERR);
                    U word = r(0x780);
                    for (U j = 0; j < bytes && pos < n; j++)
                        x.read_buf[pos++] = uint8_t(word >> (8 * j));
                    --words;
                }
            }
            if (irq)
                w(0x618, irq);
            if (irq & done)
                return pos == n ? EPII2C_OK : recover(EPII2C_FIFO_ERR);
            wait();
        } while (wait.now() < end);
        return recover(EPII2C_TIMEOUT);
    }
    U run(Transfer &x, bool reset = false) {
        if (reset ? x.bus_id >= 3 : !valid(x))
            return EPII2C_BAD_PARAM;
        if (quarantine && !reset)
            return EPII2C_QUARANTINED;
        x.ios_before = x.ios_after = x.m_irq_raw = 0;
        if (!clock.acquire())
            return EPII2C_CLOCK_FAIL;
        U result = powered() ? initialize(x) : EPII2C_CLOCK_FAIL;
        if (!result && !reset) {
            if (x.write_len)
                result = phase(x, false);
            if (!result && x.read_len)
                result = phase(x, true);
            if (!result && !powered())
                result = EPII2C_CLOCK_FAIL;
            if (!result && (!idle() || !released())) {
                quarantine = true;
                result = EPII2C_STUCK_LINES;
            }
        }
        if (clock.switched) {
            if (powered())
                x.ios_after = r(0x908); // final read also flushes posted SE writes
            else
                result = EPII2C_CLOCK_FAIL;
        }
        if (reset)
            quarantine = result != 0;
        if (result == EPII2C_STUCK_LINES)
            quarantine = true;
        clock.release(reset || result || (x.flags & 1));
        return result;
    }
};
} // namespace geni
