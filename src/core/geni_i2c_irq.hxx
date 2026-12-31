// SPDX-License-Identifier: MIT
// Independent open-source SM7325 GENI FIFO engine based on reverse engineering.
#pragma once
#include "geni_i2c.hxx"
#include "qup_soc_profile.hxx"
namespace spbfifo {
using namespace geni;
constexpr U pending = 0xffffffff, cancelled = 0xfffffffe, maxTransfer = 560;
inline int slot(uint64_t base, U gsi) {
    const auto &soc = qup::kActiveQupSocProfile;
    const auto &shared = soc.ses[soc.sharedI2cSeSlot];
    const auto &nfc = soc.ses[soc.nfcI2cSeSlot];
    return base == shared.se_phys && gsi == shared.gsi ? int(shared.slot)
         : base == nfc.se_phys && gsi == nfc.gsi       ? int(nfc.slot)
                                                       : -1;
}
struct Target { U bus, address, khz; };
inline bool allowed(Target t) {
    return (t.bus == 0 || t.bus == 2) && targetAllowed(t.bus, t.address) &&
           (t.khz == 100 || t.khz == 400 || t.khz == 1000);
}
// Packed ACPI large I2C serial bus descriptor. Decode unaligned fields bytewise.
inline bool parse(const uint8_t *p, size_t n, U bus, Target &t) {
    if (!p || n < 18 || p[0] != 0x8e || p[5] != 1 || (p[6] & 1) || (p[7] & 1))
        return false;
    U len = p[1] | U(p[2]) << 8, typeLen = p[10] | U(p[11]) << 8;
    if (len + 3 > n || typeLen < 6 || typeLen + 9 > len)
        return false;
    U hz = p[12] | U(p[13]) << 8 | U(p[14]) << 16 | U(p[15]) << 24;
    t = {bus, p[16] | U(p[17]) << 8, hz / 1000};
    return hz % 1000 == 0 && allowed(t);
}
struct Segment { uint8_t *data; U length; bool read; };
struct Engine {
    U tx, rx, pos, latched, result;
    Segment seg;
    bool accept, stretched;
    static uint64_t deadline(uint64_t now, U n, U khz) {
        return now + 100000 + (n + 1) * 18000 / khz;
    }
    template<class Io> static bool mask(Io &io) {
        io.write(0xe1c, 0);
        return !(io.read(0xe1c) & 15);
    }
    template<class Io> static bool silence(Io &io) {
        io.write(0xe1c, 0);
        io.write(0xe18, 0);
        io.write(0x614, 0);
        io.write(0x644, 0);
        return !(io.read(0xe1c) & 15) && !io.read(0xe18) && !io.read(0x614) && !io.read(0x644);
    }
    template<class Io> static void clear(Io &io) {
        io.write(0x648, ~0u);
        io.write(0x618, ~0u);
        io.write(0xc44, ~0u);
        io.write(0xd44, ~0u);
        (void)io.read(0xe1c);
    }
    template<class Io, class Clock> static bool stop(Io &io, Clock &c, bool secondary) {
        U bit = secondary ? 4096 : 1, ctl = secondary ? 0x634 : 0x604;
        if (!c.ready()) return false;
        if (!(io.read(0x40) & bit)) return true;
        for (U step = 0; step < 2; ++step) {
            io.write(ctl, step ? 2 : 4);
            for (U i = 0; i < 500; ++i) {
                if (!c.ready()) return false;
                if (!(io.read(0x40) & bit)) return true;
                io.stall();
            }
        }
        return false;
    }
    template<class Io, class Clock> bool quiesce(Io &io, Clock &c) {
        accept = false;
        if (!c.ready() || ((io.read(0x68) >> 8) & 255) != 3 || io.read(0x64) || !silence(io))
            return false;
        U a = io.read(0xe24), b = io.read(0xe28);
        tx = (a >> 16) & 63;
        rx = (b >> 16) & 63;
        if (tx < 4 || rx < 4 || ((a >> 24) & 63) != 32 || ((b >> 24) & 63) != 32)
            return false;
        bool idle = stop(io, c, true);
        idle = stop(io, c, false) && idle;
        if (!c.ready()) return false;
        U words = io.read(0x804) & 0x1ffffff;
        if (idle && words <= rx)
            for (U i = 0; i < words; ++i) (void)io.read(0x780);
        io.write(0x80c, 0);
        clear(io);
        return idle && words <= rx && !(io.read(0x40) & 0x1001) &&
               !(io.read(0x804) & 0x1ffffff) && !(io.read(0x800) & 0xfffffff) && mask(io);
    }
    template<class Io> U configure(Io &io, Target t) {
        if (!allowed(t) || tx < 4 || rx < 4) return EPII2C_BAD_PARAM;
        if ((io.read(0x908) & 3) != 3) return EPII2C_STUCK_LINES;
        io.write(0x28, io.read(0x28) | 127);
        io.write(0x24, 127);
        io.write(0x258, io.read(0x258) & ~1u);
        io.write(0x7c, 0);
        io.write(0x48, t.khz == 100 ? 0x71 : t.khz == 400 ? 0x21 : 0x11);
        io.write(0x278, t.khz == 100 ? 0xa02c1a : t.khz == 400 ? 0x702818 : 0x302412);
        io.write(0x260, 0x7f8fe);
        io.write(0x264, 0xffefe);
        io.write(0x284, 0x7f8fe);
        io.write(0x288, 0xffefe);
        io.write(0x810, rx / 2);
        io.write(0x814, rx);
        return EPII2C_OK;
    }
    template<class Io> U start(Io &io, Target t, Segment s, bool more) {
        if (!allowed(t) || !s.data || !s.length || s.length > maxTransfer || accept || !tx || !rx)
            return EPII2C_BAD_PARAM;
        if (!mask(io) || (io.read(0x40) & 0x1001)) return EPII2C_PROTOCOL;
        seg = s;
        pos = latched = 0;
        result = pending;
        stretched = more;
        io.write(0x618, ~0u);
        io.write(0x614, 0x3300347fu | (s.read ? rxEvents : txEvent));
        io.write(s.read ? 0x270 : 0x26c, s.length);
        io.write(0x600, ((s.read ? 2u : 1u) << 27) | (t.address << 9) | (more ? 4u : 0u));
        if (!s.read) io.write(0x80c, 1);
        accept = true;
        io.write(0xe1c, 4);
        return pending;
    }
    // DIRQL, caller has verified live clocks and exclusive ownership.
    template<class Io> bool interrupt(Io &io) {
        mask(io);
        U raw = io.read(0x610);
        if (!accept) {
            io.write(0x648, io.read(0x640));
            io.write(0x618, raw);
            (void)io.read(0xe1c);
            return false;
        }
        latched |= raw;
        io.write(0x618, raw);
        return true;
    }
    // One bounded FIFO batch per DPC. DONE may coincide with RX_LAST.
    template<class Io> U service(Io &io) {
        U irq = latched;
        latched = 0;
        U failure = error(irq);
        if (irq & 0x30000000u) failure = EPII2C_FIFO_ERR;
        if (failure) return failure;
        if (!seg.read && (irq & txEvent) && !(irq & done)) {
            U used = io.read(0x800) & 0xfffffff;
            if (used > tx) return EPII2C_FIFO_ERR;
            for (U i = 0; i < tx - used && i < tx - 1 && pos < seg.length; ++i) {
                U word = 0;
                for (U j = 0; j < 4 && pos < seg.length; ++j)
                    word |= U(seg.data[pos++]) << (8 * j);
                io.write(0x700, word);
            }
            if (pos == seg.length) {
                io.write(0x80c, 0);
                io.write(0x614, io.read(0x614) & ~txEvent);
            }
        }
        if (seg.read && (irq & (rxEvents | done))) {
            U status = io.read(0x804), words = status & 0x1ffffff, tail = (status >> 28) & 7;
            if (words > rx) return EPII2C_FIFO_ERR;
            while (words) {
                U n = words == 1 && (status >> 31) && tail ? tail : 4;
                if (n > 4 || pos >= seg.length) return EPII2C_FIFO_ERR;
                if (n > seg.length - pos) {
                    if (words != 1 || tail) return EPII2C_FIFO_ERR;
                    n = seg.length - pos; // final zero-padded FIFO word
                }
                U word = io.read(0x780);
                for (U i = 0; i < n; ++i) seg.data[pos++] = uint8_t(word >> (8 * i));
                --words;
            }
        }
        if (irq & done) return pos == seg.length ? EPII2C_OK : EPII2C_FIFO_ERR;
        return pending;
    }
    template<class Io> bool dpc(Io &io) {
        if (!accept) return false;
        result = service(io);
        if (result == pending) {
            io.write(0xe1c, 4);
            return false;
        }
        accept = false;
        return true;
    }
    template<class Io, class Clock> bool recover(Io &io, Clock &c, U cause) {
        accept = false;
        if (!c.ready() || !silence(io)) return false;
        io.write(0x80c, 0);
        if (!stop(io, c, false) || !c.ready()) return false;
        // Release a held repeated START only if we still own the bus.
        if (stretched && cause != EPII2C_ARB_LOST && cause != EPII2C_NACK &&
            (io.read(0x908) & 3) != 3) {
            io.write(0x618, ~0u);
            io.write(0x600, 7u << 27);
            for (U i = 0; i < 500; ++i) {
                if (!c.ready()) return false;
                if (io.read(0x610) & done) break;
                io.stall();
            }
        }
        stretched = false;
        if (!quiesce(io, c)) return false;
        return cause == EPII2C_ARB_LOST || (io.read(0x908) & 3) == 3;
    }
};
} // namespace spbfifo
