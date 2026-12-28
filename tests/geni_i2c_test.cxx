// SPDX-License-Identifier: MIT
#include "../src/core/geni_i2c.hxx"
#include "../src/core/vote_bank.hxx"
#include <cassert>
#include <cstdio>
#include <vector>
using namespace geni;
struct Fake {
    U regs[1024] = {}, calls = 0, irq = 0, fault = 0, left = 0, words = 0, offset = 0, forces = 0,
      txCount = 0, rxCount = 0;
    bool switched = false, quarantine = false, wake = false, clockOk = true, cancel = true,
         abortOk = true, hang = false, split = false;
    uint64_t ticks = 0;
    std::vector<U> cmds, controls;
    std::vector<uint8_t> sent;
    Fake() {
        regs[0x68 / 4] = 0x303;
        regs[0x908 / 4] = 3;
        regs[0xe24 / 4] = regs[0xe28 / 4] = 0x20040000;
    }
    uint64_t now() { return ticks; }
    void operator()() { ticks += 10000; }
    bool power = true;
    U checks = 0, failAt = 0;
    bool ready() { return ++checks != failAt && power; }
    bool acquire() {
        ++calls;
        return clockOk;
    }
    void pins() { switched = true; }
    void release(bool restore) {
        assert(restore);
        switched = false;
    }
    U read(U off) {
        ++calls;
        if (off == 0x610)
            return irq;
        if (off == 0x804)
            return words | ((irq & (1u << 27)) ? 0x80000000u | ((left % 4) << 28) : 0);
        if (off == 0x780) {
            assert(words);
            --words;
            U value = 0;
            for (U j = 0; j < 4; j++) {
                U byte = left ? (offset == 0 ? 11 : offset == 1 ? 0x73 : offset & 255) : 0xee;
                if (left) {
                    --left;
                    ++offset;
                }
                value |= byte << (8 * j);
            }
            return value;
        }
        return regs[off / 4];
    }
    void next() {
        if (!left) {
            irq = 1;
            return;
        }
        if (cmds.back() >> 27 == 1) {
            irq = txEvent;
            ++txCount;
        } else {
            ++rxCount;
            words = left > 12 ? 3 : (left + 3) / 4;
            irq = left > 12 ? 1u << 26 : (1u << 27) | (split ? 0 : 1);
        }
    }
    void write(U off, U v) {
        ++calls;
        regs[off / 4] = v;
        switch (off) {
        case 0x20:
            ++forces;
            if (wake)
                regs[0x908 / 4] = 3;
            break;
        case 0x600:
            cmds.push_back(v);
            assert((v >> 27) == 1 || (v >> 27) == 2);
            left = regs[((v >> 27) == 1 ? 0x26c : 0x270) / 4];
            if (fault)
                irq = fault | 1;
            else if (!hang)
                next();
            break;
        case 0x700:
            assert(irq & txEvent);
            for (U i = 0; i < 4 && left; i++) {
                sent.push_back(uint8_t(v >> (8 * i)));
                --left;
            }
            break;
        case 0x618: {
            U ack = irq & v;
            irq &= ~v;
            if (ack && !(ack & 1) && (ack & (txEvent | rxEvents)))
                next();
            break;
        }
        case 0x604:
            controls.push_back(v);
            irq = v == 4 ? (cancel ? 16 : 0) : (abortOk ? 32 : 0);
            break;
        }
    }
    U run(Transfer &x, bool reset = false) {
        Engine<Fake, Fake, Fake> e{*this, *this, *this, quarantine};
        return e.run(x, reset);
    }
};
Transfer request(U tx, U rx) {
    Transfer x = {};
    x.abi_version = 1;
    x.addr7 = 0x20;
    x.flags = 1;
    x.write_len = tx;
    x.read_len = rx;
    for (U i = 0; i < 256; i++) {
        x.write_buf[i] = uint8_t(i);
        x.read_buf[i] = 0xcc;
    }
    return x;
}
struct Wait {
    static uint64_t now() { return 0; }
    static bool enter(volatile int32_t &busy) { assert(!busy); busy = 1; return true; }
    static void leave(volatile int32_t &busy) { busy = 0; }
    static void pause() { assert(false); }
};
void sharedClock() {
    qup::VoteShared refs = {};
    qup::VoteOps<Wait> bank{&refs};
    struct Page {
        U value = 0, arriving = 0;
        U read(U off) { assert(off == 8); return value; }
        void write(U off, U v) {
            assert(off == 8);
            if ((value | v) & 0x3fc00)
                assert((v & 0x3c0) == 0x3c0);
            value = v | arriving;
            arriving = 0;
        }
    } page;
    assert(bank.change(page, 0xbc0, true));
    assert(bank.change(page, 0xbc0, false) && !page.value);
    assert(bank.change(page, 0xbc0, true));
    page.arriving = 0x283c0;
    assert(bank.change(page, 0xbc0, false) && page.value == 0x283c0);
    assert(bank.change(page, 0x83c0, true));
    page.value &= ~0x3c0u;
    assert(bank.change(page, 0xbc0, true) && !(refs.bits.owned & 0x3c0));
    page.value &= ~0x83c0u; // external stale RMW while both clients hold references
    assert(bank.change(page, 0xbc0, false) && page.value == 0x283c0);
    page.value &= ~0x8000u;
    assert(bank.reassert(page, 0x83c0));
    assert(bank.change(page, 0x83c0, false) && page.value == 0x283c0);
    auto x = request(38, 0);
    Fake ok;
    assert(!ok.run(x));
    for (U cut : {1u, 2u, ok.checks}) {
        Fake drop;
        drop.failAt = cut;
        assert(drop.run(x) == EPII2C_CLOCK_FAIL && drop.quarantine && !drop.switched);
        assert(!x.ios_after);
    }
}
int main() {
    sharedClock();
    for (U n : {1, 2, 3, 4, 5, 32, 33, 38, 64, 255, 256}) {
        Fake t;
        auto x = request(n, 0);
        assert(!t.run(x));
        assert(t.sent.size() == n && t.txCount == (n + 11) / 12 && t.regs[0x80c / 4] == 0);
        for (U j = 0; j < n; j++)
            assert(t.sent[j] == j);
        for (bool split : {false, true}) {
            Fake r;
            r.split = split;
            x = request(0, n);
            assert(!r.run(x));
            assert(r.rxCount == (n + 11) / 12);
            for (U j = 0; j < 256; j++)
                assert(x.read_buf[j] == (j >= n ? 0xcc : j == 0 ? 11 : j == 1 ? 0x73 : j));
        }
    }
    auto x = request(1, 2);
    x.bus_id = 1;
    x.addr7 = 0x34;
    x.write_buf[0] = 3;
    for (U k : {0, 100, 400, 1000}) {
        Fake f;
        x.speed_khz = k;
        assert(!f.run(x));
        assert(f.cmds.size() == 2 && f.cmds[0] == 0x08006804 && f.cmds[1] == 0x10006800);
        assert(f.sent[0] == 3 && x.read_buf[0] == 11 && x.read_buf[1] == 0x73);
        assert(f.regs[0x48 / 4] == U(k == 100 ? 0x71 : k == 1000 ? 0x11 : 0x21));
        assert(f.regs[0x278 / 4] == U(k == 100 ? 0xa02c1a : k == 1000 ? 0x302412 : 0x702818));
        assert(f.regs[0x260 / 4] == 0x7f8fe && f.regs[0x288 / 4] == 0xffefe);
    }
    struct Case {
        U irq, result;
    };
    for (auto c : {Case{0x408, EPII2C_NACK}, Case{0x1008, EPII2C_PROTOCOL},
                   Case{0x2008, EPII2C_ARB_LOST}, Case{1u << 22, EPII2C_FIFO_ERR}}) {
        Fake f;
        f.fault = c.irq;
        assert(f.run(x) == c.result);
        assert(f.controls.size() == 1 && f.controls[0] == 4 && f.cmds.size() == 1 && f.forces == 1);
    }
    for (bool wake : {false, true}) {
        Fake f;
        f.regs[0x908 / 4] = 1;
        f.wake = wake;
        assert(f.run(x) == U(wake ? EPII2C_OK : EPII2C_STUCK_LINES));
        assert(f.forces == 1);
    }
    for (bool abortOk : {false, true}) {
        Fake f;
        f.hang = true;
        f.cancel = false;
        f.abortOk = abortOk;
        assert(f.run(x) == EPII2C_TIMEOUT && f.quarantine == !abortOk);
        assert(f.controls.size() == 2 && f.controls[0] == 4 && f.controls[1] == 2);
        if (!abortOk) {
            U calls = f.calls;
            assert(f.run(x) == EPII2C_QUARANTINED && calls == f.calls);
            assert(!f.run(x, true) && !f.quarantine);
        }
    }
    for (U b = 0; b < 7; b++)
        for (U a = 0; a < 256; a++) {
            x.bus_id = b;
            x.addr7 = a;
            bool allowed =
                b == 0 ? (a == 32 || a == 66 || a == 8 || a == 9 || a == 12 || a == 13 || a == 100)
                : b == 1 ? (a == 52 || a == 53)
                         : b == 2 && a == 40;
            assert(valid(x) == allowed);
            if (!allowed) {
                Fake f;
                assert(f.run(x) == EPII2C_BAD_PARAM && !f.calls);
            }
        }
    x = request(1, 0);
    for (U off : {0x40, 0x64, 0x68, 0xe24, 0xe28}) {
        Fake f;
        f.regs[off / 4] = 1;
        assert(f.run(x) && !f.forces && f.cmds.empty());
    }
    Fake bad;
    bad.clockOk = false;
    assert(bad.run(x) == EPII2C_CLOCK_FAIL && bad.calls == 1);
    Fake drop;
    drop.power = false;
    assert(drop.run(x) == EPII2C_CLOCK_FAIL && drop.quarantine && drop.cmds.empty());
    for (U n : {0u, 257u, 0xffffffffu}) {
        Fake f;
        x = request(n, 0);
        assert(f.run(x) == EPII2C_BAD_PARAM && !f.calls);
    }
    Votes votes = {};
    for (U initial : {0u, 0x203c0u}) {
        U v = votes.acquire(initial, 0xbc0);
        v = votes.acquire(v, 0x13c0);
        v = votes.release(v | 0x80000000, 0xbc0);
        assert((v & 0x13c0) == 0x13c0);
        assert(votes.release(v, 0x13c0) == (initial | 0x80000000) && !votes.owned);
    }
    puts("GENI FIFO tests passed");
}
