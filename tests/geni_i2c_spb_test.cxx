// SPDX-License-Identifier: MIT
#include "../src/core/geni_i2c_irq.hxx"
#include "../src/core/bus_lock.hxx"
#include <cassert>
#include <cstdio>
#include <vector>
using namespace spbfifo;
using Fifo = spbfifo::Engine;

struct Fake {
    U reg[1024] = {}, calls = 0, stalls = 0, cancels = 0, aborts = 0;
    bool live = true, abortOnly = false, stuck = false, brokenMask = false;
    U words = 0, tail = 0, offset = 0, left = 0;
    std::vector<U> commands;
    std::vector<uint8_t> sent;
    Fake() {
        reg[0x68/4] = 0x303;
        reg[0xe24/4] = reg[0xe28/4] = 0x20100000;
        reg[0x908/4] = 7;
    }
    bool ready() { return live; }
    void stall() { ++stalls; }
    U read(U off) {
        assert(live && off < 4096 && !(off & 3));
        ++calls;
        if (off == 0xe1c && brokenMask) return 4;
        if (off == 0x804) return words | (tail ? 0x80000000u | (tail << 28) : 0);
        if (off == 0x780) {
            assert(words);
            --words;
            U word = 0;
            for (U j = 0; j < 4; ++j)
                word |= U(uint8_t(offset++)) << (8*j);
            return word;
        }
        return reg[off/4];
    }
    void write(U off, U value) {
        assert(live && off < 4096 && !(off & 3));
        assert(off != 0x20 && off != 0xe30);
        if (off == 0x48 || off == 0x4c) assert(value);
        if (off == 0xe1c) assert(!value || value == 4);
        ++calls;
        reg[off/4] = value;
        if (off == 0x618 || off == 0x648) reg[(off-8)/4] &= ~value;
        if (off == 0xc44 || off == 0xd44) reg[(off-4)/4] &= ~value;
        if (off == 0x604 || off == 0x634) {
            if (value == 4) ++cancels;
            else { assert(value == 2); ++aborts; }
            if (!stuck && (!abortOnly || value == 2))
                reg[16] &= ~(off == 0x604 ? 1u : 4096u);
        }
        if (off == 0x600) {
            commands.push_back(value);
            if (value >> 27 == 7) {
                reg[0x610/4] = done;
                reg[0x908/4] = 3;
                return;
            }
            reg[16] |= 1;
            left = reg[((value >> 27) == 2 ? 0x270 : 0x26c)/4];
            offset = 0;
            sent.clear();
        }
        if (off == 0x700) {
            assert(left);
            for (U i = 0; i < 4 && left; ++i, --left)
                sent.push_back(uint8_t(value >> (8*i)));
        }
    }
    bool irq(Fifo &e, U bits) {
        assert(read(0xe1c) == 4 && (read(0x614) & bits));
        reg[0x610/4] |= bits;
        if (bits & done) reg[16] &= ~1u;
        auto prior = stalls;
        assert(e.interrupt(*this) && !read(0xe1c) && !read(0x610));
        bool end = e.dpc(*this);
        assert(stalls == prior && read(0xe1c) == (end ? 0u : 4u));
        return end;
    }
};
constexpr Target aw{0,0x20,400};
void segment(Fake &f, Fifo &e, Target t, U n, bool read, bool more, bool split) {
    uint8_t data[spbfifo::maxTransfer + 1] = {};
    for (U i = 0; i < n; ++i) data[i] = read ? 0xff : uint8_t(i);
    data[n] = 0xcc;
    assert(e.start(f, t, {data,n,read}, more) == pending);
    assert(f.commands.back() == (((read ? 2u : 1u) << 27) | (t.address << 9) | (more ? 4u : 0u)));
    U steps = 0;
    while (f.left) {
        assert(++steps < 80);
        if (!read) {
            assert(!f.irq(e, txEvent));
        } else {
            U bytes = f.left > 32 ? 32 : f.left;
            f.left -= bytes;
            f.words = (bytes + 3) / 4;
            f.tail = bytes % 4;
            bool last = !f.left;
            assert(f.irq(e, last ? (1u << 27) | (split ? 0 : done) : 1u << 26) == (last && !split));
        }
    }
    if (!read || split) assert(f.irq(e, done));
    assert(!e.result && !e.accept && e.pos == n && data[n] == 0xcc);
    if (!read) assert(f.sent.size() == n && !f.read(0x80c));
    for (U i = 0; i < n; ++i) assert((read ? data[i] : f.sent[i]) == uint8_t(i));
}
void fifo() {
    for (U speed : {100,400,1000}) {
        Fake f;
        Fifo e = {};
        Target t{0,0x42,speed};
        assert(e.quiesce(f,f) && !e.configure(f,t));
        assert(f.read(0x48) == (speed == 100 ? 0x71u : speed == 400 ? 0x21u : 0x11u));
        assert(f.read(0x278) == (speed == 100 ? 0xa02c1au : speed == 400 ? 0x702818u : 0x302412u));
        assert(f.read(0x260) == 0x7f8fe && f.read(0x288) == 0xffefe);
        for (U n = 1; n <= 256; ++n) {
            segment(f,e,t,n,false,false,false);
            segment(f,e,t,n,true,false,n%2 == 0);
        }
        segment(f,e,t,1,false,true,false);
        segment(f,e,t,38,true,true,true);
        segment(f,e,t,256,false,true,false);
        segment(f,e,t,1,true,false,false);
        // NCI 2.0 max (258 B), NXP FW max (554 B), and hard cap (560 B)
        for (U n : {257u, 258u, 554u, spbfifo::maxTransfer}) {
            segment(f,e,t,n,false,false,false);
            segment(f,e,t,n,true,false,n%2 == 0);
        }
        assert(!e.stretched && !f.read(0xe1c));
    }
    // Verify bus 2 (IC10 1.1) NFC target 0x28 at 400 kHz and 1000 kHz for 258 B / 554 B / 560 B,
    // plus strict >560 B and 0 B rejection.
    for (U speed : {400u, 1000u}) {
        Fake f;
        Fifo e = {};
        Target nfc{2, 0x28, speed};
        assert(e.quiesce(f,f) && !e.configure(f,nfc));
        segment(f,e,nfc,258,false,false,false);
        segment(f,e,nfc,258,true,false,true);
        segment(f,e,nfc,554,false,false,false);
        segment(f,e,nfc,554,true,false,false);
        segment(f,e,nfc,560,false,false,false);
        uint8_t big[561] = {};
        U before = f.calls;
        assert(e.start(f,nfc,{big,0,false},false) == EPII2C_BAD_PARAM);
        assert(e.start(f,nfc,{big,561,false},false) == EPII2C_BAD_PARAM);
        assert(e.start(f,nfc,{big,561,true},false) == EPII2C_BAD_PARAM);
        assert(e.start(f,nfc,{big,1024,false},false) == EPII2C_BAD_PARAM);
        assert(f.calls == before);
    }
}
void takeover() {
    Fake f;
    Fifo e = {};
    f.reg[16] = 0x41001;
    f.words = 5;
    f.abortOnly = true;
    for (U off : {0xe1c,0xe18,0x614,0x644,0x610,0x640,0xc40,0xd40}) f.reg[off/4] = ~0u;
    assert(e.quiesce(f,f) && !f.words && f.cancels == 2 && f.aborts == 2);
    for (U off : {0xe1c,0xe18,0x614,0x644,0x610,0x640,0xc40,0xd40}) assert(!f.read(off));
    f.reg[0x610/4] = 3;
    f.reg[0x640/4] = 2;
    auto stalls = f.stalls;
    assert(!e.interrupt(f) && !f.read(0x610) && !f.read(0x640) && f.stalls == stalls);
    f.brokenMask = true;
    assert(!e.quiesce(f,f));
    f.brokenMask = false;
    f.stuck = true;
    f.reg[16] = 4096;
    assert(!e.quiesce(f,f));
    for (U off : {0x64,0x68,0xe24,0xe28}) {
        Fake bad;
        bad.reg[off/4] = 1;
        assert(!e.quiesce(bad,bad));
    }
    f.live = false;
    assert(!e.quiesce(f,f));
}
void faults() {
    struct Case { U irq, result; };
    for (auto c : {Case{0x400,EPII2C_NACK}, Case{0x1000,EPII2C_PROTOCOL}, Case{0x2000,EPII2C_ARB_LOST},
                   Case{1u<<29,EPII2C_FIFO_ERR}, Case{0,EPII2C_TIMEOUT}, Case{0,cancelled}}) {
        Fake f;
        Fifo e = {};
        uint8_t value = 3;
        assert(e.quiesce(f,f) && !e.configure(f,aw));
        assert(e.start(f,aw,{&value,1,false},true) == pending);
        if (c.irq) assert(f.irq(e,c.irq) && e.result == c.result);
        f.abortOnly = true;
        f.reg[0x908/4] = c.result == EPII2C_NACK ? 3u : 0u;
        assert(e.recover(f,f,c.result) && f.cancels == 1 && f.aborts == 1 && !f.read(0xe1c));
        assert(f.commands.size() == (c.result == EPII2C_ARB_LOST || c.result == EPII2C_NACK ? 1u : 2u));
    }
    Fake f;
    Fifo e = {};
    uint8_t value = 0;
    assert(e.quiesce(f,f) && !e.configure(f,aw));
    assert(e.start(f,aw,{&value,1,true},false) == pending);
    f.words = 1;
    assert(f.irq(e,done | (1u << 27)) && !e.result && e.pos == 1);
    assert(e.start(f,aw,{&value,1,true},false) == pending);
    f.words = 17;
    assert(f.irq(e,done) && e.result == EPII2C_FIFO_ERR);
    assert(Fifo::deadline(1,256,100) == 146261);
    f.words = 0;
    f.reg[16] = 1;
    f.stuck = true;
    assert(!e.recover(f,f,EPII2C_TIMEOUT) && !f.read(0xe1c));
}
struct Wait {
    inline static uint64_t us = 0;
    static uint64_t now() { return us; }
    static bool cas(volatile int32_t &p, int32_t from, int32_t to) {
        if (p != from) return false;
        p = to;
        return true;
    }
    static void pause() { us += 100; }
};
void gates() {
    qup::BusShared memory = {};
    qup::BusOps<Wait> root{&memory}, spb{&memory};
    assert(root.acquire(1,1) && spb.acquire(9,2));
    assert(!spb.acquire(1,2) && Wait::now() == 100000);
    assert(!spb.release(1,2) && root.release(1,1) && spb.acquire(1,2));
    assert(!root.acquire(1,1) && root.acquire(2,1));
    assert(spb.release(9,2) && spb.release(1,2) && root.release(2,1) && !root.acquire(16,1));
    assert(slot(0x984000,634)==0 && slot(0xa84000,386)==2);
    for (U base : {0x98c000,0xa80000,0xa88000,0x988000})
        assert(slot(base,634)<0 && slot(base,386)<0);
    assert(slot(0x984000,386)<0 && slot(0xa84000,634)<0);
    Fake f;
    Fifo e = {};
    uint8_t value = 0;
    for (Target t : {Target{1,0x34,400},Target{0,0x28,400},Target{2,0x20,400},Target{2,0x28,200}}) {
        assert(e.configure(f,t) == EPII2C_BAD_PARAM);
        assert(e.start(f,t,{&value,1,true},false) == EPII2C_BAD_PARAM && !f.calls);
    }
    for (U addr : {8,9,12,13,0x20,0x42,0x64}) assert(allowed({0,addr,400}));
    uint8_t desc[] = {0x8e,15,0,1,0,1,2,0,0,1,6,0,0x80,0x1a,6,0,0x28,0};
    Target t = {};
    assert(parse(desc,sizeof(desc),2,t) && t.khz == 400 && t.address == 0x28);
    assert(!parse(desc,sizeof(desc),0,t));
    for (U n = 0; n < sizeof(desc); ++n) assert(!parse(desc,n,2,t));
    for (U i : {0,1,5,6,7,10,12,17}) {
        desc[i] ^= 1;
        assert(!parse(desc,sizeof(desc),2,t));
        desc[i] ^= 1;
    }
}
int main() {
    gates();
    takeover();
    fifo();
    faults();
    puts("GENI SpbCx IRQ tests passed");
}
