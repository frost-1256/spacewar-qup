// SPDX-License-Identifier: MIT
#include "../src/core/geni_uart.hxx"
#include "../src/core/uart_idle.hxx"
#include "../src/core/geni_i2c.hxx"
#include "legacy_vote_model.hxx"
#include <cassert>
#include <cstdio>
#include <vector>
using namespace uart;
struct Model {
    U reg[1024] = {};
    bool stuck = false, abortOnly = false, deny = false, badRate = false, active = false;
    U update = 0, aborts = 0, cancels = 0, left = 0, used = 0, rxWords = 0, tail = 0, rxByte = 0;
    std::vector<Byte> bytes;
    geni::Votes votes = {};
    U initial = 0, mask = 0x203c0, vote = 0;
    Model() {
        reg[0x68 / 4] = 0x204;
        reg[0xe24 / 4] = 0x20100000;
        reg[0xe28 / 4] = 0x20200000;
        reg[1] = 0x100000;
    }
    bool blockedMask = false, loseOnRate = false, loseOnPins = false, noRx = false;
    bool requireVote = false;
    U droppedDivider = 0;
    Stage failure = Stage::ClockTimeout;
    U writes = 0, lastWrite = 0;
    U read(U off) {
        assert(!requireVote || (vote & mask) == mask);
        if (off && off == droppedDivider)
            return 0;
        if (blockedMask && off == 0xe1c)
            return 15;
        if (off == 0x800)
            return used;
        if (off == 0x804)
            return rxWords | (rxWords ? 0x80000000u | (tail << 28) : 0);
        if (off == 0x780) {
            assert(rxWords);
            U v = 0;
            for (U j = 0; j < 4; j++)
                v |= U(Byte(rxByte++)) << (8 * j);
            --rxWords;
            return v;
        }
        return reg[off / 4];
    }
    void write(U off, U val) {
        assert(!requireVote || (vote & mask) == mask);
        if (off == 0x48 || off == 0x4c)
            assert((val & 1) && (val >> 4));
        assert(off != 0x20 && off != 0xe30);
        ++writes;
        lastWrite = off;
        reg[off / 4] = val;
        if (off == 0x618 || off == 0x648)
            reg[(off - 8) / 4] &= ~val;
        if (off == 0xc44 || off == 0xd44)
            reg[(off - 4) / 4] &= ~val;
        if (!off && (val & 1)) {
            ++update;
            if (!stuck)
                reg[0] &= ~1u;
        }
        if (off == 0x630) {
            assert(val == 0x8000080);
            assert((reg[0x48 / 4] & reg[0x4c / 4] & 1) != 0);
            if (!noRx)
                reg[16] |= 4096;
        }
        if (off == 0x600) {
            assert(val == 0x8000000);
            reg[16] |= 1;
            left = reg[0x270 / 4];
        }
        if (off == 0x604 || off == 0x634) {
            assert(val == 4 || val == 2);
            if (val == 4)
                ++cancels;
            else
                ++aborts;
            if (!stuck && (val == 2 || !abortOnly))
                reg[16] &= ~(off == 0x604 ? 1u : 4096u);
        }
        if (off == 0x700) {
            assert(left && used < 16);
            ++used;
            for (U j = 0; j < 4 && left; j++, left--)
                bytes.push_back(Byte(val >> (8 * j)));
        }
    }
    void stall() {}
    bool alive() const { return !deny; }
    bool acquire() {
        if (deny)
            return false;
        vote = votes.acquire(vote, mask);
        return true;
    }
    bool release() { vote = votes.release(vote, mask); return true; }
    bool blocked = false;
    bool pins(bool on) {
        active = on;
        if (on && loseOnPins)
            deny = true;
        return !blocked;
    }
    bool set(const Rate &a) {
        bool ok = !badRate && program(*this, 0, a);
        if (loseOnRate)
            deny = true;
        return ok;
    }
};
void clocks() {
    struct R {
        U baud, hz, div, m, n, d;
    };
    for (auto c :
         {R{115200, 7372800, 65, 384, 0xc476, 0xc2f6}, R{921600, 14745600, 17, 768, 0xc5f6, 0xc2f6},
          R{1000000, 32000000, 33, 8, 0xffbc, 0xffb4}, R{2000000, 32000000, 17, 8, 0xffbc, 0xffb4},
          R{3000000, 48000000, 17, 4, 0xffea, 0xffe6}}) {
        Model f;
        Port p = {};
        p.init(true);
        p.line.baud = c.baud;
        assert(p.power(f, f, 1) && f.update == 1);
        assert(f.read(4) == 0x102601 && f.read(8) == c.m && f.read(12) == c.n && f.read(16) == c.d);
        assert(f.read(0x48) == c.div && f.read(0x4c) == c.div && p.stats.root == c.hz);
        assert(p.stats.root == c.baud * 16 * (c.div >> 4));
        EPIUART_REGS regs{};
        snapshotSerial(f,true,regs);
        regs.cfg_rcgr=f.read(4);
        regs.m=c.m; regs.n=c.n; regs.d=c.d;
        assert(epiUartRateMatches(regs,p.stats));
        regs.cmd_rcgr=1;
        assert(!epiUartRateMatches(regs,p.stats));
        regs.cmd_rcgr=0;
        ++regs.m;
        assert(!epiUartRateMatches(regs,p.stats));
        --regs.m;
        regs.ser_s_clk=0;
        assert(!epiUartRateMatches(regs,p.stats));
        assert(f.read(0x260) == 0x4380e && f.read(0x288) == 0xc3e0e && !(f.read(0x25c) & 2));
    }
    for (U b : {300, 1200, 2400, 9600, 19200, 38400, 57600, 230400, 460800, 1500000, 2500000}) {
        Rate a = {};
        assert(rate(b, a) && a.root == b * 16 * (a.serial >> 4));
    }
    Rate invalid = {};
    assert(!rate(0, invalid) && !rate(110, invalid) && !rate(3200000, invalid) &&
           !rate(3200001, invalid));
    // Even below 3M, 102.4 MHz / (16 * 4) must not slip through.
    assert(!rate(1600000, invalid));
    Model f;
    f.stuck = true;
    assert(rate(115200, invalid) && !program(f, 0, invalid));
    for (U off : {0x64, 0x68, 0xe24, 0xe28}) {
        Model bad;
        Port p = {};
        p.init(true);
        bad.reg[off / 4] = 1;
        assert(!p.power(bad, bad, 1) && !bad.vote && !bad.active);
    }
}
void transfer() {
    Port p = {};
    Model f;
    p.init(false);
    f.reg[0xe28 / 4] = 0x20100000;
    f.mask = 0x83c0;
    p.stats.loopback = 1;
    assert(p.power(f, f, 1) && f.read(0x22c) == 3 && (f.read(0x25c) & 2));
    p.setMask(rxchar | txempty | ctsChange);
    Byte src[4096] = {}, dst[4096] = {};
    for (U i = 0; i < 4096; i++)
        src[i] = Byte(i);
    for (U n = 1; n <= 4096; n++) {
        f.bytes.clear();
        p.start(f, n);
        U pos = 0;
        while (pos < n) {
            f.used = pos ? 4 : 0;
            p.fill(f, src, n, pos);
            assert(!!(f.read(0x614) & txWatermark) == (pos < n));
            assert((f.read(0x614) & txFaults) == txFaults);
        }
        assert(!f.left && !f.read(0x80c) && f.bytes.size() == n);
        for (U j = 0; j < n; j++)
            assert(f.bytes[j] == src[j]);
        p.finished(n);
        assert(p.take() == txempty);
        f.rxByte = 0;
        U have = 0;
        while (have < n) {
            U chunk = n - have;
            if (chunk > 32)
                chunk = 32;
            f.rxWords = (chunk + 3) / 4;
            f.tail = chunk % 4;
            p.drain(f, chunk == 32 ? 1u << 26 : 1u << 27);
            have += chunk;
        }
        assert(p.take() == rxchar && p.pop(f, dst, n) == n && p.count == 0);
        for (U j = 0; j < n; j++)
            assert(dst[j] == src[j]);
    }
    f.reg[0x908 / 4] = 2;
    p.cts(f);
    assert(p.take() == ctsChange && !p.stats.cts);
    assert(p.stats.tx == p.stats.rx && p.stats.tx > capacity * 100);
}
void power() {
    for (U i = 0; i < 4; i++) {
        U sleep = (i == 0 || i == 3) ? 1u : 0u;
        assert(pinCtl(true, i, false) == sleep && pinCtl(true, i, true) == (sleep | 4));
    }
    {
        Model bad;
        Port p = {};
        p.init(true);
        bad.blocked = true;
        assert(!p.power(bad, bad, 1) && !bad.active && !bad.vote && !p.stats.clock);
    }
    for (U v : {0u, 0xbc0u, 0x13c0u, 0x9bc0u}) {
        Model f;
        Port p = {};
        p.init(true);
        f.vote = v;
        assert(p.power(f, f, 1) && f.active && f.vote == (v | 0x203c0));
        for (U i = 0; i < capacity / 128; i++) {
            f.rxWords = 32;
            p.drain(f, 1u << 26);
        }
        assert(p.count == capacity && p.throttled && f.read(0x2ac) == 0x80000002);
        Byte data[2048];
        assert(p.pop(f, data, 2048) == 2048 && !p.throttled && !f.read(0x2ac));
        p.rts(f, false);
        assert(f.read(0x2ac) == 0x80000002);
        p.rts(f, true);
        assert(f.read(0x2ac) == 0x80000001);
        p.start(f, 5);
        assert(!p.power(f, f, 8));
        f.abortOnly = true;
        assert(p.purgeChecked(f, f, false) && p.purgeChecked(f, f, true) && !p.count && f.aborts == 2 && f.cancels == 2);
        assert(p.power(f, f, 8) && !f.active && f.vote == v && !p.stats.clock);
        f.deny = true;
        assert(!p.power(f, f, 1) && !p.stats.clock);
        f.deny = false;
        f.badRate = true;
        assert(!p.power(f, f, 1) && f.vote == v);
        f.badRate = false;
        assert(p.power(f, f, 1) && f.active && (f.read(0x40) & 4096));
        f.stuck = true;
        assert(!p.power(f, f, 8) && p.stats.clock);
    }
    geni::Votes bits = {};
    U v = bits.acquire(0, 0xbc0);
    v = bits.acquire(v, 0x203c0);
    v = bits.acquire(v, 0x83c0);
    v = bits.release(v, 0xbc0);
    assert(v == 0x283c0);
    v = bits.release(v, 0x203c0);
    assert(v == 0x83c0);
    assert(!bits.release(v, 0x83c0));
}
void lineControl() {
    {
        Model f;
        Port p = {};
        p.init(true);
        assert(p.power(f, f, 1));
        auto next = p.line;
        next.baud = 3000000;
        assert(p.reconfigure(f, f, next, 0) && p.stats.baud == 3000000 && f.vote == f.mask &&
               p.stats.off == 0);
        next.baud = 3200000;
        const U writes = f.writes;
        assert(!p.reconfigure(f, f, next, 0) && f.writes == writes && p.stats.clock &&
               p.stats.baud == 3000000 && f.active);
        next.baud = 115200;
        f.badRate = true;
        assert(!p.reconfigure(f, f, next, 0) && !f.vote && !f.active && !p.stats.clock);
        assert(p.line.baud == 3000000);
    }
    for (U bits = 5; bits <= 8; bits++)
        for (U stop = 0; stop <= 2; stop++)
            for (U parity = 0; parity <= 2; parity++) {
                Model f;
                Port p = {};
                p.init(true);
                p.line = {115200, bits, stop, parity, true};
                assert(p.power(f, f, 1));
                assert(f.read(0x268) == bits && f.read(0x28c) == bits && f.read(0x26c) == stop);
                assert(f.read(0x2a4) == (parity == 1 ? 3u : parity == 2 ? 1u : 0u));
                assert(p.power(f, f, 16) && p.power(f, f, 1));
                p.setMask(0x7ff);
                p.escape = 0xff;
                p.eventChar = 1;
                f.rxWords = 1;
                f.tail = 3;
                p.drain(f, 0x0c000600);
                assert(p.stats.parity == 1 && p.stats.framing == 1 && p.stats.rx == 3);
                assert((p.take() & 0x283) == 0x283);
                Byte b[8] = {};
                assert(p.pop(f, b, 8) == 6 && b[0] == 0xff && b[1] == 2 && b[2] == 12 && b[5] == 2);
            }
}
void takeover() {
    for (U test = 0; test < 9; ++test) {
        Model f;
        Port p = {};
        p.init(false);
        f.reg[0xe28 / 4] = 0x20100000;
        f.mask = 0x83c0;
        f.vote = 0x203c0;
        f.reg[16] = 0x41000;
        for (U off : {0xe1c, 0xe18, 0x614, 0x644, 0x610, 0x640, 0xc40, 0xd40})
            f.reg[off / 4] = ~0u;
        f.rxWords = 3;
        if (test == 1) {
            f.reg[16] |= 1;
            f.abortOnly = true;
        }
        if (test == 2 || test == 3) {
            f.deny = test == 2;
            if (!f.deny)
                f.reg[0x68 / 4] = 0x303;
            assert(!p.prepareSilent(f, f) && f.vote == 0x203c0 && f.read(0xe1c) == ~0u && !f.cancels);
            continue;
        }
        f.stuck = test == 4 || test == 7;
        f.blockedMask = test == 5;
        if (test == 6 || test == 7) {
            assert(p.power(f, f, 1) == !f.stuck && f.cancels == 1);
            assert(f.stuck ? (!f.update && !f.active && f.vote == 0x203c0)
                           : (f.update && f.active && !f.rxWords && (f.reg[16] & 4096)));
            continue;
        }
        if (test == 8)
            Port::ackIdle(f);
        else {
            assert(p.prepareSilent(f, f) == (!f.stuck && !f.blockedMask));
            assert(f.vote == 0x203c0 && !f.read(0x614) && !f.read(0x644));
            assert(f.cancels == (test == 1 ? 2u : 1u));
            assert(f.aborts == (test == 1 ? 2u : U(f.stuck)));
            if (!f.stuck)
                assert(f.reg[16] == 0x40000 && !f.rxWords && !p.stats.rx);
        }
        for (U off : {0xe1c, 0xe18, 0x610, 0x640, 0xc40, 0xd40})
            assert(!f.reg[off / 4]);
    }
}
struct FakeWait {
    inline static uint64_t us = 0;
    inline static U tries = 0;
    static uint64_t now() { return us; }
    static bool enter(volatile int32_t &busy) {
        ++tries;
        if (busy)
            return false;
        busy = 1;
        return true;
    }
    static void pause() { us += 100; }
    static void leave(volatile int32_t &busy) { busy = 0; }
};
void contention() {
    qup::VoteShared shared = {};
    qup::VoteOps<FakeWait> bank{&shared};
    struct Page {
        U value = 0x21bc0, writes = 0;
        bool drop = false;
        U read(U off) { assert(off == 8); return value; }
        void write(U off, U val) {
            assert(off == 8);
            ++writes;
            if (!drop)
                value = val;
        }
    } page;
    constexpr U mask = 0x83c0;
    shared.busy = 1;
    assert(!bank.change(page, mask, true) && FakeWait::tries == 500);
    assert(!bank.reassert(page, mask) && FakeWait::tries == 1000);
    assert(shared.busy && !shared.bits.refs[15] && !page.writes);
    shared.busy = 0;
    assert(bank.change(page, mask, true) && page.value == 0x29bc0);
    page.value &= ~0x8000u;
    page.drop = true;
    assert(!bank.reassert(page, mask) && !shared.busy);
    page.drop = false;
    assert(bank.reassert(page, mask) && page.value == 0x29bc0 && shared.bits.refs[15] == 1);
    shared.busy = 1;
    assert(!bank.change(page, mask, false) && shared.bits.refs[15] == 1);
    shared.busy = 0;
    assert(bank.change(page, mask, false) && page.value == 0x21bc0 && !shared.bits.refs[15]);
}
void loopbackDelta() {
    Port p = {};
    Model f;
    p.init(false);
    f.reg[0xe28 / 4] = 0x20100000;
    f.mask = 0x83c0;
    f.vote = 0x283c0;
    assert(p.power(f, f, 1));
    U before = f.writes;
    assert(p.reconfigure(f, f, p.line, 1) && f.lastWrite == 0x22c && f.read(0x22c) == 3);
    assert(p.reconfigure(f, f, p.line, 1) && p.reconfigure(f, f, p.line, 1));
    Rate a = {};
    assert(rate(115200, a) && f.set(a));
    assert(f.writes == before + 1 && !f.cancels && f.update == 1);
    assert(p.purgeChecked(f, f, false) && p.purgeChecked(f, f, true));
    assert(!f.read(0xe1c) && f.cancels == 1 && f.read(0x40) & 4096);
    assert((masterIrqs & 0x30000000) == 0x30000000 && !(txFaults & 0x03c00000));
    assert(pioIrqs == 12 && f.read(0x644) == secondaryIrqs);
    auto next = p.line;
    next.baud = 230400;
    assert(p.reconfigure(f, f, next, 1) && f.update == 1 && f.read(0x48) == 33);
    f.blockedMask = true;
    assert(!p.purgeChecked(f, f, true) && f.cancels == 2);
    f.blockedMask = false;
    f.deny = true;
    before = f.writes;
    assert(!p.purgeChecked(f, f, false) && !p.reconfigure(f, f, next, 0) && f.writes == before);
    f.deny = false;
    f.loseOnRate = true;
    next.baud = 3000000;
    assert(!p.reconfigure(f, f, next, 1) && !p.stats.clock && f.lastWrite == 0);
    assert(f.vote == 0x283c0);
}
void reopen() {
    for (U initial : {0u, 0x203c0u, 0x83c0u, 0x283c0u}) {
        Port p = {};
        Model f;
        p.init(false);
        f.mask = 0x83c0;
        f.vote = initial;
        f.requireVote = true;
        f.reg[0xe28 / 4] = 0x20100000;
        assert(p.prepareSilent(f, f));
        for (U n = 1; n <= 8; ++n) {
            assert(p.power(f, f, 1) && p.stats.clock && p.stats.on == n && f.active);
            assert(f.read(0x48) == 65 && f.read(0x4c) == 65 && (f.read(0x40) & 4096));
            assert(p.power(f, f, 16) && !p.stats.clock && p.stats.off == n && !f.active);
            assert(f.vote == initial && !f.reg[0xe1c / 4] && !(f.reg[16] & 4096));
            assert(f.reg[0x48 / 4] == 65 && f.reg[0x4c / 4] == 65);
            if (n == 4) // Simulate externally lost register context.
                f.reg[0x48 / 4] = f.reg[0x4c / 4] = 0;
        }
        assert(f.update == 1);
    }
    for (Stage reason : {Stage::ClockTimeout, Stage::Protocol, Stage::FifoDisabled, Stage::FifoGeometry,
                         Stage::StopRx, Stage::StopTx, Stage::StaleRx, Stage::MaskReadback,
                         Stage::RootProgram, Stage::RootLost, Stage::PinActivate, Stage::PinClockLost,
                         Stage::DividerM, Stage::DividerS, Stage::RxStart, Stage::LineFormat, Stage::BadRate}) {
        Port p = {};
        Model f;
        p.init(true);
        assert(p.power(f, f, 1) && p.power(f, f, 16));
        switch (reason) {
        case Stage::ClockTimeout: f.deny = true; break;
        case Stage::Protocol: f.reg[0x68 / 4] = 0; break;
        case Stage::FifoDisabled: f.reg[0x64 / 4] = 1; break;
        case Stage::FifoGeometry: f.reg[0xe24 / 4] = 0; break;
        case Stage::StopRx: f.stuck = true; f.reg[16] = 4096; break;
        case Stage::StopTx: f.stuck = true; f.reg[16] = 1; break;
        case Stage::StaleRx: f.rxWords = 33; break;
        case Stage::MaskReadback: f.blockedMask = true; break;
        case Stage::RootProgram: f.badRate = true; break;
        case Stage::RootLost: f.loseOnRate = true; break;
        case Stage::PinActivate: f.blocked = true; break;
        case Stage::PinClockLost: f.loseOnPins = true; break;
        case Stage::DividerM: f.droppedDivider = 0x48; break;
        case Stage::DividerS: f.droppedDivider = 0x4c; break;
        case Stage::RxStart: f.noRx = true; break;
        case Stage::LineFormat: p.line.bits = 0; break;
        case Stage::BadRate: p.line.baud = 0; break;
        default: assert(false);
        }
        assert(!p.power(f, f, 1) && p.stage == reason && !f.vote && !f.active && !p.stats.clock);
    }
}
static void storm() {
    IrqBudget b{};
    for (U i=0; i<31; ++i) assert(b.allow(1,false,true));
    assert(!b.allow(1,false,true) && b.trips==1);
    assert(b.allow(5,false,true));
    for(U i=0; i<65536; ++i) assert(b.allow(6,true,true));
    assert(!b.allow(6,true,false) && b.trips==2);
    Model f{};
    EPIUART_REGS r{};
    f.requireVote=true;
    snapshotSerial(f,false,r);
    assert(!r.valid);
    f.vote=f.mask;
    Port p{};
    p.depth=16;
    f.rxWords=17;
    assert(!p.drain(f,0) && f.rxWords==17);
    f.rxWords=1; f.tail=7;
    assert(!p.drain(f,0) && f.rxWords==1);
    f.reg[0x48/4]=17;
    snapshotSerial(f,true,r);
    assert(r.valid && r.ser_m_clk==17 && r.rx_fifo_status==0xf0000001 && f.rxWords==1);
}
static void idleParkTests() {
    // 1. Inactivity park 1 -> 8, wake on TX, park 1 -> 8, wake on GPIO, explicit OFF, no-wake UARD.
    Model f;
    Port p = {};
    p.init(true);
    IdlePolicy idle = {};
    idle.init(100, kIdleParkMs);
    assert(p.power(f, f, 1) && f.active && p.state == 1);
    idle.onActive(100, true);
    // Activity resets deadline; cannot park at 1099 ms.
    assert(idle.evaluate(1099, true, true, true, false, false, p.state, false, false, false, 0, false) == 1);
    idle.touch(500);
    assert(idle.evaluate(1499, true, true, true, false, false, p.state, false, false, false, 0, false) == 1);
    // Busy/RX/single/paused/failed/closed/suspended block parking.
    assert(idle.evaluate(2000, true, true, true, false, false, p.state, true, false, false, 0, false) == ~0u);
    assert(idle.evaluate(2000, true, true, true, false, false, p.state, false, true, false, 0, false) == ~0u);
    assert(idle.evaluate(2000, true, true, true, false, false, p.state, false, false, true, 0, false) == ~0u);
    assert(idle.evaluate(2000, true, true, true, false, false, p.state, false, false, false, 1, false) == ~0u);
    assert(idle.evaluate(2000, true, true, true, false, false, p.state, false, false, false, 0, true) == ~0u);
    assert(idle.evaluate(2000, true, false, true, false, false, p.state, false, false, false, 0, false) == ~0u);
    assert(idle.evaluate(2000, true, true, false, false, false, p.state, false, false, false, 0, false) == ~0u);
    assert(idle.evaluate(2000, true, true, true, true, false, p.state, false, false, false, 0, false) == ~0u);
    // Never park when wake == nullptr (UARD / COM1 or missing wake IRQ), even after 100s!
    assert(idle.evaluate(100000, false, true, true, false, false, p.state, false, false, false, 0, false) == ~0u);
    // Eligible at 1500 ms (500 + 1000).
    assert(idle.evaluate(1500, true, true, true, false, false, p.state, false, false, false, 0, false) == 0);
    // While inProgress, TX wakes and RX defers instead of failing.
    idle.inProgress = true;
    assert(idle.shouldWakeForTx(true, true, true, false, 1));
    assert(idle.shouldDeferRead(true, true, true, false));
    // Park succeeds: state 1 -> 8, pins sleep, clock off, autoParked true, autoParkCount == 1.
    assert(p.power(f, f, 8) && !f.active && !f.vote && !p.stats.clock && p.state == 8);
    idle.onParkComplete(true);
    assert(idle.autoParked && !idle.inProgress && idle.autoParkCount == 1);
    assert(!idle.shouldWakeForIoctl(false, true, true, false, p.state));
    assert(idle.shouldWakeForIoctl(true, true, true, false, p.state));
    assert(idle.shouldWakeForTx(true, true, true, false, p.state));
    // TX wakes 8 -> 1.
    assert(p.power(f, f, 1) && f.active && p.state == 1 && p.stats.clock);
    idle.onActive(1600, true);
    ++idle.wakeTxCount;
    assert(!idle.autoParked && idle.wakeTxCount == 1 && idle.lastActivityMs == 1600);
    // Second idle park 1 -> 8 -> GPIO wake 8 -> 1.
    assert(idle.evaluate(2600, true, true, true, false, false, p.state, false, false, false, 0, false) == 0);
    idle.inProgress = true;
    assert(p.power(f, f, 8) && !f.active && p.state == 8);
    idle.onParkComplete(true);
    assert(idle.autoParkCount == 2 && idle.autoParked);
    assert(p.power(f, f, 1) && f.active && p.state == 1);
    idle.onActive(3000, true);
    assert(!idle.autoParked && idle.lastActivityMs == 3000);
    // Explicit EPIUART_OFF clears autoParked so TX does NOT auto-wake.
    assert(p.power(f, f, 8) && p.state == 8);
    idle.onExplicitOff();
    assert(!idle.autoParked && !idle.shouldWakeForTx(true, true, true, false, p.state));
    assert(!idle.shouldWakeForIoctl(true, true, true, false, p.state));
    // Failed park keeps autoParked false and doesn't increment count.
    assert(p.power(f, f, 1) && p.state == 1);
    idle.onActive(4000, true);
    idle.inProgress = true;
    idle.onParkComplete(false);
    assert(!idle.autoParked && !idle.inProgress && idle.autoParkCount == 2);
    // No-wake port never parks or wakes via auto-park.
    assert(!idle.shouldWakeForTx(false, true, true, false, 8));
    assert(!idle.shouldDeferRead(false, true, true, false));
    // SET_WAIT_MASK(0) must NOT wake an auto-parked port; SET_WAIT_MASK(0x800) MUST wake it.
    assert(p.power(f, f, 8) && p.state == 8);
    idle.onActive(5000, true);
    idle.inProgress = true;
    idle.onParkComplete(true);
    assert(idle.autoParked && p.state == 8);
    assert(!idle.shouldWakeForSetWaitMask(true, true, true, false, 8, 0));
    assert(idle.shouldWakeForSetWaitMask(true, true, true, false, 8, rxEvent1));
    assert(!idle.shouldWakeForSetWaitMask(false, true, true, false, 8, rxEvent1));
    // Explicit OFF failure on transient TxBusy with live clock must NOT wedge failed=true.
    assert(!IdlePolicy::shouldFailOnOffError(false, true, true));
    assert(IdlePolicy::shouldFailOnOffError(false, true, false));
    assert(IdlePolicy::shouldFailOnOffError(false, false, true));
    assert(!IdlePolicy::shouldFailOnOffError(true, false, true));
    // Wake IRQ selection: accepts level-triggered GPIO wake IRQ on UAR8, prefers latched when multiple exist,
    // and ignores extra IRQs on UARD.
    {
        WakeIrqChoice c = {~0u, false, false};
        c = pickWakeIrq(true, c.index, c.latched, 2, false);
        assert(c.found && c.index == 2 && !c.latched);
        c = pickWakeIrq(true, c.index, c.latched, 3, true);
        assert(c.found && c.index == 3 && c.latched);
        c = pickWakeIrq(true, c.index, c.latched, 4, false);
        assert(c.found && c.index == 3 && c.latched);
        WakeIrqChoice uard = {~0u, false, false};
        uard = pickWakeIrq(false, uard.index, uard.latched, 2, true);
        assert(!uard.found && uard.index == ~0u);
    }
    // SERIAL_EV_EVENT1 (0x800) wake protocol matching QcBluetooth RxActivityThread & UartWaitWakeWorkerThread.
    {
        Model fm;
        Port pm = {};
        pm.init(true);
        assert(pm.power(fm, fm, 1));
        assert(!shouldSignalWakeEvent1(0));
        assert(!shouldSignalWakeEvent1(0x7ff));
        assert(shouldSignalWakeEvent1(0x800));
        assert(shouldSignalWakeEvent1(0x801));
        // Byte arriving between SET_WAIT_MASK(0x800) and EPIUART_OFF latches exact 0x800 for WAIT_ON_MASK.
        pm.setMask(rxEvent1);
        fm.rxWords = 1;
        fm.tail = 1;
        assert(pm.drain(fm, 1u << 27));
        assert(pm.take() == rxEvent1);
        assert(pm.take() == 0);
        // Existing 0x7ff mask never receives 0x800 leakage.
        pm.setMask(0x7ff);
        fm.rxWords = 1;
        fm.tail = 1;
        assert(pm.drain(fm, 1u << 27));
        assert((pm.take() & rxEvent1) == 0);
        // GPIO wake from state 8 -> 1 signals exact 0x800 when mask contains rxEvent1.
        pm.setMask(rxEvent1);
        assert(pm.power(fm, fm, 8) && pm.state == 8);
        assert(pm.power(fm, fm, 1) && pm.state == 1);
        if (shouldSignalWakeEvent1(pm.mask))
            pm.signal(rxEvent1);
        assert(pm.take() == rxEvent1);
    }
    // Poll timer suppression: timeout-less read/wait must NOT spin a 2 ms poll timer.
    assert(!needsPollTimer(false, false, false, 0, 0, 0, false, 0));
    assert(!needsPollTimer(false, false, true, 0, 0, 0, false, 0));
    assert(!needsPollTimer(false, false, true, 0, 0, 10, false, 0));
    assert(needsPollTimer(false, false, true, 0, 1, 10, false, 0));
    assert(needsPollTimer(false, false, true, 40, 0, 0, false, 0));
    assert(needsPollTimer(true, false, false, 0, 0, 0, false, 0));
    assert(needsPollTimer(false, true, false, 0, 0, 0, false, 0));
    assert(needsPollTimer(false, false, false, 0, 0, 0, true, 50));
    assert(!needsPollTimer(false, false, false, 0, 0, 0, true, 0));
    static_assert(sizeof(EPIUART_CTRL_DIAG) > sizeof(EPIUART_PORT_DIAG) * 2);
    puts("UART idle-park tests passed");
}
int main() {
    idleParkTests();
    storm();
    reopen();
    loopbackDelta();
    takeover();
    contention();
    lineControl();
    clocks();
    transfer();
    power();
    puts("GENI UART PIO tests passed");
}
