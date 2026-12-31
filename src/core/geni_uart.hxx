// SPDX-License-Identifier: MIT
// Independent open-source GENI UART PIO implementation based on reverse engineering.
// Caller serializes register and ring access. No shared mutable state.
#pragma once
#include "../epiuart_ioctl.h"
#include "uart_stage.hxx"
#include "pep_aeob.hxx"
namespace uart {
using U = uint32_t;
using Byte = uint8_t;
// Route only the M and S sequencers. TX FIFO faults are bits 28/29.
// Arm TX watermark only while the caller still has data to supply.
constexpr U pioIrqs = 12, masterIrqs = 0xb3c0180f, secondaryIrqs = 0x0f007e0f;
constexpr U txFaults = 0x3000000e, txWatermark = 1u << 30;
constexpr U capacity = 32768, rxchar = 1, txempty = 4, ctsChange = 8, err = 128, rxEvent1 = 0x800;
// UAR8 pulls are the measured active/sleep values. UARD uses TX no pull, RX up.
constexpr U pinCtl(bool bt, U index, bool active) {
    U pull = bt ? (index == 0 || index == 3 ? 1u : 0u) : (index ? 3u : 0u);
    return (active ? 4u : 0u) | pull;
}
// 300 MHz GPLL0-even, HID 1. Keep the 16x sample clock exact.
struct Rate {
    U root, serial, m, n, d;
};
inline bool rate(U baud, Rate &out) {
    if (baud < 110 || baud > 3000000)
        return false;
    U div = 1;
    if (baud <= 460800 && 460800 % baud == 0)
        div = 460800 / baud;
    else if (baud < 460800)
        div = (460800 + baud - 1) / baud;
    if (div > 4095)
        div = 4000;
    U root = baud * 16 * div;
    for (; div <= 4095 && root <= 96000000; ++div, root = baud * 16 * div) {
        if (pep::uartIndex(root) == ~0u) continue;
        U a = U(qup::kActiveQupSocProfile.parentGpll0EvenHz), b = root;
        while (b) {
            U t = a % b;
            a = b;
            b = t;
        }
        U m = root / a, n = U(qup::kActiveQupSocProfile.parentGpll0EvenHz) / a;
        if (n <= 65535 && m && 2 * m <= n) {
            out = {root, (div << 4) | 1, m, ~(n - m) & 65535u, ~n & 65535u};
            return true;
        }
    }
    return false;
}
template <class Io> bool program(Io &gcc, U cmd, const Rate &a) {
    if ((gcc.read(cmd) & 0x80000001) || (gcc.read(cmd + 20) & 1))
        return false;
    const U cfg = (gcc.read(cmd + 4) & ~0x371fu) | 0x2601;
    if (gcc.read(cmd + 4) == cfg && (gcc.read(cmd + 8) & 65535) == a.m &&
        (gcc.read(cmd + 12) & 65535) == a.n && (gcc.read(cmd + 16) & 65535) == a.d)
        return true;
    gcc.write(cmd + 8, a.m);
    gcc.write(cmd + 12, a.n);
    gcc.write(cmd + 16, a.d);
    gcc.write(cmd + 4, cfg);
    gcc.write(cmd, gcc.read(cmd) | 1);
    for (U i = 0; i < 200; i++) {
        if (!(gcc.read(cmd) & 0x80000001))
            return gcc.read(cmd + 4) == cfg && (gcc.read(cmd + 8) & 65535) == a.m &&
                   (gcc.read(cmd + 12) & 65535) == a.n && (gcc.read(cmd + 16) & 65535) == a.d;
        gcc.stall();
    }
    return false;
}
// The ISR masks before snapshotting. A stuck level must not produce an
// unbounded ISR/DPC chain when no FIFO data can be consumed.
struct IrqBudget {
    U consecutive, trips;
    uint64_t last;
    bool allow(uint64_t ms, bool progress, bool valid) {
        if (progress || ms - last > 2) consecutive = 0;
        last = ms;
        if (valid && (progress || ++consecutive < 32)) return true;
        ++trips;
        return false;
    }
};
template<class Io> void snapshotSerial(Io &se, bool safe, EPIUART_REGS &r) {
    r.valid = safe ? 1u : 0u;
    if (!safe) return;
    r.ser_m_clk = se.read(0x48);
    r.ser_s_clk = se.read(0x4c);
    r.m_irq_en = se.read(0x614);
    r.s_irq_en = se.read(0x644);
    r.rx_fifo_status = se.read(0x804);
}
struct Line {
    U baud, bits, stop, parity;
    bool flow;
};
struct Port {
    EPIUART_DIAG stats;
    Stage stage;
    bool fail(Stage reason) {
        stage = reason;
        return false;
    }
    Line line;
    U depth, mask, events, head, count, manual, state, watermark;
    Byte escape, eventChar;
    bool throttled;
    Byte ring[capacity];
    void init(bool bt) {
        const auto &soc = qup::kActiveQupSocProfile;
        stats.se = soc.ses[bt ? soc.btUartSeSlot : soc.debugUartSeSlot].local_se;
        stats.version = 1;
        line = {115200, 8, 0, 0, bt};
    }
    void signal(U flags) { events |= flags & mask; }
    U take() {
        U v = events & mask;
        events = 0;
        return v;
    }
    void setMask(U v) {
        mask = v;
        events = 0;
    }
    void fault(U code) {
        stats.errors |= code;
        signal(err);
    }
    template <class Io> void flow(Io &se) {
        if (stats.se != 7)
            return;
        if (count >= capacity - 512)
            throttled = true;
        else if (count <= capacity - 2048)
            throttled = false;
        se.write(0x2ac, throttled ? 0x80000002u : manual);
    }
    template <class Io> void rts(Io &se, bool ready) {
        manual = ready ? 0x80000001u : 0x80000002u;
        flow(se);
    }
    void put(Byte b) {
        if (count == capacity) {
            ++stats.overrun;
            fault(8);
            return;
        }
        ring[(head + count++) & (capacity - 1)] = b;
        stats.queued = count;
        signal(rxchar);
        signal(rxEvent1);
        if (count == capacity * 4 / 5)
            signal(1024);
    }
    void record(Byte type, Byte value) {
        if (!escape)
            return;
        if (capacity - count < 3) {
            ++stats.overrun;
            fault(8);
            return;
        }
        put(escape);
        put(type);
        put(value);
    }
    template <class Io> void cts(Io &se) {
        U level = (se.read(0x908) & 2) ? 0u : 1u;
        if (level != stats.cts) {
            signal(ctsChange);
            record(3, level ? 0x11 : 1);
        }
        stats.cts = level;
    }
    template <class Io> bool check(Io &se) {
        if (((se.read(0x68) >> 8) & 255) != 2)
            return fail(Stage::Protocol);
        if (se.read(0x64))
            return fail(Stage::FifoDisabled);
        stage = Stage::FifoGeometry;
        depth = stats.se == 7 ? 32 : 16;
        return (se.read(0xe24) & 0x3f3f0000) == 0x20100000 &&
               (se.read(0xe28) & 0x3f3f0000) == (0x20000000 | (depth << 16));
    }
    template <class Io> bool stop(Io &se, bool secondary) {
        U off = secondary ? 0x30 : 0, active = secondary ? 4096 : 1;
        if (!(se.read(0x40) & active))
            return true;
        for (U step = 0; step < 2; step++) {
            se.write(0x618 + off, 0x30);
            se.write(0x604 + off, step ? 2 : 4);
            for (U i = 0; i < 200; i++) {
                if (!(se.read(0x40) & active)) {
                    se.write(0x618 + off, ~0u);
                    return true;
                }
                se.stall();
            }
        }
        return false;
    }
    // Constant-time path for an unexpected level interrupt. Never wait at DIRQL.
    template <class Io> static void ackIdle(Io &se) {
        se.write(0xe1c, 0);
        se.write(0xe18, 0);
        se.write(0x648, se.read(0x640));
        se.write(0x618, se.read(0x610));
        se.write(0xc44, ~0u);
        se.write(0xd44, ~0u);
        (void)se.read(0xe1c);
    }
    template <class Io> static void silence(Io &se) {
        se.write(0xe1c, 0);
        se.write(0xe18, 0);
        se.write(0x614, 0);
        se.write(0x644, 0);
        (void)se.read(0xe1c);
    }
    // Called with validated firmware, FIFO geometry and live clocks, before
    // connecting the GIC or arming a new RX generation. Discard inherited bytes.
    template <class Io> bool quiesce(Io &se) {
        silence(se);
        bool rxIdle = stop(se, true);
        bool txIdle = stop(se, false);
        U words = se.read(0x804) & 0x1ffffff;
        if (rxIdle && words <= depth)
            for (U i = 0; i < words; ++i)
                (void)se.read(0x780);
        se.write(0x648, ~0u);
        se.write(0x618, ~0u);
        se.write(0xc44, ~0u);
        se.write(0xd44, ~0u);
        U routing = se.read(0xe1c); // flush posted clears before dropping the vote
        if ((routing & 15) || se.read(0xe18) || se.read(0x614) || se.read(0x644))
            return fail(Stage::MaskReadback);
        U status = se.read(0x40);
        if (!rxIdle || (status & 4096))
            return fail(Stage::StopRx);
        if (!txIdle || (status & 1))
            return fail(Stage::StopTx);
        if (words > depth || (se.read(0x804) & 0x1ffffff))
            return fail(Stage::StaleRx);
        return true;
    }
    template <class Io, class Clock> bool prepareSilent(Io &se, Clock &clock) {
        if (!clock.acquire())
            return false;
        bool ok = check(se) && quiesce(se);
        return clock.release() && ok;
    }
    template <class Io> bool rxStart(Io &se) {
        se.write(0x648, ~0u);
        // START_READ | RFR_OPEN. The vendor PIO helper uses START_READ alone.
        se.write(0x630, 0x08000080);
        for (U i = 0; i < 100; i++) {
            if (se.read(0x40) & 4096)
                return true;
            se.stall();
        }
        return false;
    }
    template <class Io> bool setup(Io &se, const Rate &a) {
        if (line.bits < 5 || line.bits > 8 || line.stop > 2 || line.parity > 2)
            return fail(Stage::LineFormat);
        // Keep both serial clocks enabled. Never pulse FORCE_DEFAULT during
        // normal UART setup. DMA clock gates are left to the platform.
        se.write(0xe1c, 0);
        se.write(0x7c, 0);
        if (se.read(0x48) != a.serial)
            se.write(0x48, a.serial);
        if (se.read(0x4c) != a.serial)
            se.write(0x4c, a.serial);
        if (se.read(0x48) != a.serial)
            return fail(Stage::DividerM);
        if (se.read(0x4c) != a.serial)
            return fail(Stage::DividerS);
        se.write(0x28, se.read(0x28) | 127);
        se.write(0x24, 127);
        se.write(0xe18, 0);
        se.write(0x258, se.read(0x258) & ~1u);
        se.write(0x618, ~0u);
        se.write(0x648, ~0u);
        se.write(0x268, line.bits);
        se.write(0x28c, line.bits);
        se.write(0x26c, line.stop);
        U parity = line.parity == 1 ? 3 : line.parity == 2 ? 1 : 0;
        se.write(0x2a4, parity);
        se.write(0x2a8, parity);
        se.write(0x25c, (parity ? 1u : 0u) | ((stats.se == 7 && line.flow) ? 0u : 2u));
        se.write(0x280, parity ? 16 : 0);
        // Four least-significant-bit-first bytes per FIFO word.
        se.write(0x260, 0x4380e);
        se.write(0x264, 0xc3e0e);
        se.write(0x284, 0x4380e);
        se.write(0x288, 0xc3e0e);
        se.write(0x22c, stats.loopback ? 3 : 0);
        se.write(0x294, 160);
        se.write(0x80c, 0);
        se.write(0x810, watermark ? watermark : depth / 2);
        se.write(0x814, depth - 2);
        se.write(0x614, masterIrqs);
        se.write(0x644, secondaryIrqs);
        flow(se);
        cts(se);
        if (!rxStart(se))
            return fail(Stage::RxStart);
        stats.baud = line.baud;
        stats.root = a.root;
        stats.clock = 1;
        state = 1;
        return true; // ISR routing is enabled by the caller after publishing state.
    }
    // Keep the mux and wrapper vote stable across ordinary baud/line changes.
    template <class Io, class Clock> bool reconfigure(Io &se, Clock &clock, Line next, U loop) {
        stage = Stage::Reconfigure;
        Rate a = {};
        if (!stats.clock || !clock.alive() || !rate(next.baud, a) ||
            (se.read(0x40) & 1) || (se.read(0x800) & 0xfffffff))
            return false;
        // The vendor loopback helper writes only LOOPBACK_CFG. No RX restart,
        // divider gating, RCG UPDATE or global SE initialization for this case.
        if (line.baud == next.baud && line.bits == next.bits && line.stop == next.stop &&
            line.parity == next.parity && line.flow == next.flow && (se.read(0x40) & 4096)) {
            if (loop != stats.loopback) {
                se.write(0x22c, loop ? 3 : 0);
                if (se.read(0x22c) != (loop ? 3u : 0u))
                    return false;
                stats.loopback = loop;
            }
            return true;
        }
        if (!clock.alive())
            return fail(Stage::ClockLost);
        if (stats.se == 7)
            se.write(0x2ac, 0x80000002);
        if (!stop(se, true))
            return fail(Stage::StopRx);
        if (!clock.alive())
            return fail(Stage::ClockLost);
        drain(se, 0);
        if (stats.se == 7)
            se.write(0x2ac, 0x80000002);
        bool retune = a.root != stats.root;
        // Retune while RX is idle. Keep the old enabled divider until
        // the RCG handshake completes and setup applies the new divider.
        Line prior = line;
        U oldLoop = stats.loopback;
        line = next;
        stats.loopback = loop;
        if (retune && !clock.set(a))
            stage = Stage::RootProgram;
        else if (!clock.alive())
            stage = Stage::RootLost;
        else if (setup(se, a))
            return true;
        if (clock.alive()) {
            silence(se);
            stop(se, true);
            (void)se.read(0xe1c);
        }
        clock.pins(false);
        clock.release();
        line = prior;
        stats.loopback = oldLoop;
        stats.clock = 0;
        state = 16;
        return false;
    }
    template <class Io, class Clock> bool power(Io &se, Clock &clock, U requested) {
        if (stats.clock && !clock.alive())
            return fail(Stage::ClockLost);
        if (requested == state) {
            stage = Stage::Revalidate;
            if (state != 1)
                return true;
            Rate actual = {};
            return stats.clock && rate(line.baud, actual) && (se.read(0x40) & 4096) &&
                   se.read(0x48) == actual.serial && se.read(0x4c) == actual.serial;
        }
        if (requested != 1) {
            if (stats.clock) {
                if ((se.read(0x40) & 1) || (se.read(0x800) & 0xfffffff))
                    return fail(Stage::TxBusy);
                if (stats.se == 7)
                    se.write(0x2ac, 0x80000002);
                silence(se);
                if (!stop(se, true))
                    return fail(Stage::StopRx);
                if (!clock.alive())
                    return fail(Stage::ClockLost);
                drain(se, 0);
                if (stats.se == 7)
                    se.write(0x2ac, 0x80000002);
                // Flush all posted SE writes while the wrapper vote is live.
                // Parking uses TLMM and the external vote, never zero dividers.
                se.write(0x648, ~0u);
                se.write(0x618, ~0u);
                if (se.read(0xe1c) & 15)
                    return fail(Stage::MaskReadback);
                bool parked = clock.pins(false);
                bool released = clock.release();
                stats.clock = 0;
                ++stats.off;
                if (!parked || !released) {
                    state = 0;
                    return fail(!parked ? Stage::PinPark : Stage::VoteRelease);
                }
            }
            state = requested;
            return true;
        }
        Rate a = {};
        if (!rate(line.baud, a))
            return fail(Stage::BadRate);
        if (!clock.acquire())
            return fail(clock.failure);
        bool touchedPins = false;
        if (!clock.alive())
            stage = Stage::ClockLost;
        else if (check(se) && quiesce(se)) {
            if (!clock.set(a))
                stage = Stage::RootProgram;
            else if (!clock.alive())
                stage = Stage::RootLost;
            else {
                touchedPins = true;
                if (!clock.pins(true))
                    stage = Stage::PinActivate;
                else if (!clock.alive())
                    stage = Stage::PinClockLost;
                else if (setup(se, a)) {
                    ++stats.on;
                    return true;
                }
            }
        }
        if (touchedPins) {
            if (clock.alive()) {
                silence(se);
                stop(se, true);
                (void)se.read(0xe1c);
            }
            clock.pins(false);
        }
        clock.release(); // retain the first failure, even if unwind also fails
        return false;
    }
    template <class Io> bool drain(Io &se, U irq) {
        Byte lsr = Byte(((irq & 0x3000000) ? 2 : 0) | ((irq & 0x200) ? 4 : 0) | ((irq & 0x400) ? 8 : 0) |
                        ((irq & 0x800) ? 16 : 0));
        if (lsr)
            record(2, lsr);
        if (irq & 0x3000000) {
            ++stats.overrun;
            fault(4);
        }
        if (irq & 0x200) {
            ++stats.parity;
            signal(512);
            fault(16);
        }
        if (irq & 0x400) {
            ++stats.framing;
            fault(2);
        }
        if (irq & 0x800) {
            signal(64);
            fault(1);
        }
        U s = se.read(0x804), words = s & 0x1ffffff, tail = (s >> 28) & 7;
        if (words > depth || ((s >> 31) && tail > 4)) {
            ++stats.overrun;
            fault(4);
            return false;
        }
        while (words) {
            U n = (words == 1 && (s >> 31) && tail) ? tail : 4;
            U v = se.read(0x780);
            for (U i = 0; i < n; ++i) {
                Byte b = Byte(v >> (i * 8));
                ++stats.rx;
                if (b == eventChar)
                    signal(2);
                if (escape && b == escape) {
                    if (capacity - count < 2) {
                        ++stats.overrun;
                        fault(8);
                        continue;
                    }
                    put(escape);
                    put(0);
                } else
                    put(b);
            }
            --words;
        }
        stats.queued = count;
        flow(se);
        return true;
    }
    template <class Io> U pop(Io &se, Byte *dst, U n) {
        if (n > count)
            n = count;
        for (U i = 0; i < n; i++)
            dst[i] = ring[(head + i) & (capacity - 1)];
        head = (head + n) & (capacity - 1);
        count -= n;
        stats.queued = count;
        if (stats.clock && throttled)
            flow(se);
        return n;
    }
    // Caller has excluded the ISR and serializes the FIFO consumer.
    template <class Io, class Clock> bool purgeChecked(Io &se, Clock &clock, bool rx) {
        if (!stats.clock)
            return finishPurge(se, rx); // software state only
        if (!clock.alive())
            return false;
        se.write(0xe1c, 0);
        if ((se.read(0xe1c) & 15) || !clock.alive() || !stop(se, rx) || !clock.alive())
            return false;
        return finishPurge(se, rx) && clock.alive();
    }
    template <class Io> bool finishPurge(Io &se, bool rx) {
        if (rx) {
            if (stats.clock)
                drain(se, 0);
            count = head = stats.queued = 0;
            events &= ~rxchar;
            if (stats.clock) {
                flow(se);
                return rxStart(se);
            }
        } else if (stats.clock) {
            se.write(0x614, masterIrqs);
            se.write(0x80c, 0);
            se.write(0x618, ~0u);
        }
        return true;
    }
    template <class Io> void start(Io &se, U n) {
        se.write(0x618, ~0u);
        se.write(0x270, n);
        se.write(0x600, 0x08000000);
    }
    template <class Io> void fill(Io &se, const Byte *data, U n, U &pos) {
        U used = se.read(0x800) & 0xfffffff;
        for (; used < 16 && pos < n; ++used) {
            U word = 0;
            for (U j = 0; j < 4 && pos < n; ++j)
                word |= U(data[pos++]) << (8 * j);
            se.write(0x700, word);
        }
        if (pos == n) {
            se.write(0x614, masterIrqs);
            se.write(0x80c, 0);
        } else {
            se.write(0x80c, 4);
            se.write(0x614, masterIrqs | txWatermark);
        }
    }
    void finished(U bytes) {
        stats.tx += bytes;
        signal(txempty);
    }
};
} // namespace uart
