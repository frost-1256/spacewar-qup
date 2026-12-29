// SPDX-License-Identifier: MIT
#include "../src/core/gpi_ring.hxx"
#include "legacy_vote_model.hxx"
#include <cassert>
#include <cstdio>
using namespace spi;
struct Wait {
    static A now() { return 0; }
    static bool enter(volatile int32_t &) { return true; }
    static void leave(volatile int32_t &) {}
    static void pause() {}
};
struct Model {
    U reg[4096], prev, high, barriers;
    bool timeout;
    U read(U o) { return reg[o / 4]; }
    void pause() {}
    void fence() { ++barriers; }
    void write(U o, U v) {
        if (o == 8)
            prev = read(8);
        if (o == 0x3008 || o == 0x3010) {
            if (timeout)
                return;
            U op = v >> 24, b = o == 0x3010 ? 4096 : (v & 1) * 128;
            reg[b / 4] = (op == 10 ? 0u : op == 1 ? 2u : op == 2 ? 3u : 1u) << 20;
            return;
        }
        if (o == 0 || o == 128 || o == 4096)
            v |= read(o) & 0xf00000;
        if (o >= 0x2000 && o <= 0x2104) {
            if (o & 4) {
                assert(barriers);
                high = o;
                barriers = 0;
            } else {
                assert(high == o + 4 && barriers);
                high = 0;
                barriers = 0;
            }
        }
        reg[o / 4] = v;
    }
};
void votes() {
    for (U order = 0; order < 2; order++) {
        Model m{};
        qup::VoteShared v{};
        qup::VoteOps<Wait> b{&v};
        U a = 0xbc0000, c = 0x83c0000;
        if (order) {
            U t = a;
            a = c;
            c = t;
        }
        assert(b.change(m, a, true) && b.change(m, c, true));
        m.write(8, 0);
        assert(b.reassert(m, c) && m.read(8) == (a | c));
        assert(b.change(m, a, false) && m.read(8) == c);
        assert(b.change(m, c, false) && m.prev == 0x3c0000 && !m.read(8));
        m.write(8, c);
        assert(b.change(m, a, true) && b.change(m, a, false) && m.read(8) == c);
    }
}
int main() {
    votes();
    assert(!resource(true, 0x904000, 0x50000, 311) && !resource(false, 0xa98000, 16384, 390));
    assert(resource(true, 0xa04000, 0x50000, 312) && resource(false, 0xa94000, 16384, 390));
    uint8_t desc[21] = {0x8e, 18, 0, 1, 0, 2, 0, 0, 0, 1, 9, 0, 0x80, 0x8d, 0x5b, 0, 8};
    U hz;
    assert(descriptor(desc, 21, hz) && divider(hz) == 8 && divider(hz, 2) == 4);
    desc[19] = 1;
    assert(!descriptor(desc, 21, hz));
    desc[19] = 0;
    desc[17] = 1;
    assert(!descriptor(desc, 21, hz));
    Model slots[2]{};
    assert(selectSlot(slots) == 0);
    slots[0].write(96, 0x10016);
    assert(selectSlot(slots) == 1);
    slots[1].write(96, 0x10016);
    assert(selectSlot(slots) == 2);
    Model m{};
    Engine e{};
    Entry mem[3][32] = {};
    for (U k = 0; k < 3; k++)
        (k == 2 ? e.ev : e.ch[k]) = {mem[k], 0x100000000ull + k * 512, 0};
    m.write(96, 0x16);
    assert(!available(m));
    m.write(96, 0);
    assert(e.start(m) && m.read(0x2100) == 1520);
    Plan p{};
    assert(!p.build(hz, 8193, 0, false, 0, 0));
    for (U j = 0; j < 100; j++) {
        U mode = j % 4,
          t = mode == 0   ? 71
              : mode == 1 ? 7
              : mode == 2 ? 4103
                          : 0,
          r = mode == 0   ? 71
              : mode == 1 ? 64
              : mode == 2 ? 0
                          : 8192;
        assert(p.build(hz, t, r, mode == 1, 8192, 16384));
        assert(p.tx[0].a == 0x03000004 && p.tx[0].c == 8);
        if (mode == 1)
            assert(p.tx[1].a == 0x4000001 && p.tx[3].a == 2);
        assert(e.submit(m, p) && !e.submit(m, p));
        assert(m.read(0x2000) == U(e.ch[0].at(e.ch[0].pos)) && m.read(0x2004) == 1);
        if (r)
            assert(p.rx.c == r && p.rx.addr() == 16384 && m.read(0x2008) == U(e.ch[1].at(e.ch[1].pos)));
        if (t)
            assert(p.tx[2].c == t && p.tx[2].addr() == 8192);
        m.write(0x1010, 1);
        assert(!e.drain(m));
        for (U k = 0; k < (r ? 2u : 1u); k++) {
            A a = e.expected[k];
            Entry ev{U(a), U(a >> 32), e.len[k] | (e.len[k] ? 2u : 4u) << 24, 0x220000 | (k << 24)};
            auto bad = ev;
            bad.a++;
            assert(!e.consume(bad));
            bad = ev;
            bad.c++;
            assert(!e.consume(bad));
            bad = ev;
            bad.d = 0x312000;
            assert(!e.consume(bad));
            bad.d = 0x02220000;
            assert(!e.consume(bad));
            bad.d = 0x302000;
            assert(!e.consume(bad));
            bad = ev;
            bad.c = 0x10000000;
            assert(!e.consume(bad));
            e.ev.mem[e.ev.pos] = ev;
            A rp = e.ev.at(e.ev.pos + 1);
            m.write(0x1010, U(rp));
            m.write(0x1014, U(rp >> 32));
            assert(e.drain(m) && !e.consume(ev));
            if (!k && r)
                assert(e.need == 2);
        }
        assert(!e.need);
    }
    assert(e.submit(m, p) && e.stop(m) && !e.need);
    assert(e.start(m) && e.submit(m, p));
    m.timeout = true;
    assert(!e.stop(m) && e.quarantine && e.allocated && !e.start(m));

    // ---- EpiSpi 1.0.0.4 PoFx perf-state, clock/DFS, and rendezvous tests ----
    // 1. Perf state selection against stock qcpep 11-entry table (0x1c9720) & 6-entry DFS table
    const U fullTable[] = {7372800, 14745600, 19200000, 29491200, 32000000, 48000000,
                           64000000, 75000000, 80000000, 96000000, 100000000};
    const U dfsTable[] = {19200000, 32000000, 48000000, 64000000, 96000000, 100000000};
    U idx = 0, div = 0, srcHz = 0;
    assert(selectPerfState(fullTable, 11, 48000000, 1, idx, div, srcHz) && idx == 5 && div == 1 &&
           srcHz == 48000000);
    assert(selectPerfState(fullTable, 11, 6000000, 1, idx, div, srcHz) && idx == 5 && div == 8 &&
           srcHz == 48000000);
    assert(selectPerfState(dfsTable, 6, 48000000, 1, idx, div, srcHz) && idx == 2 && div == 1 &&
           srcHz == 48000000);
    assert(selectPerfState(dfsTable, 6, 6000000, 1, idx, div, srcHz) && idx == 2 && div == 8 &&
           srcHz == 48000000);
    assert(selectPerfState(dfsTable, 6, 6000000, 2, idx, div, srcHz) && idx == 2 && div == 4 &&
           srcHz == 48000000);
    // 50 MHz matches 100 MHz / 2 exactly; 51 MHz falls back to highest rate <= 51 MHz (48 MHz, div 1)
    assert(selectPerfState(dfsTable, 6, 50000000, 1, idx, div, srcHz) && idx == 5 && div == 2 &&
           srcHz == 100000000);
    assert(selectPerfState(dfsTable, 6, 51000000, 1, idx, div, srcHz) && idx == 2 && div == 1 &&
           srcHz == 48000000);
    // Reject invalid inputs / target below all table entries without exact multiple
    assert(!selectPerfState(nullptr, 6, 6000000, 1, idx, div, srcHz));
    assert(!selectPerfState(dfsTable, 0, 6000000, 1, idx, div, srcHz));
    assert(!selectPerfState(dfsTable, 6, 0, 1, idx, div, srcHz));
    assert(!selectPerfState(dfsTable, 6, 6000000, 3, idx, div, srcHz));
    assert(!selectPerfState(dfsTable, 6, 7000000, 1, idx, div, srcHz));

    // 2. Non-DFS RCG 48 MHz (src=6 GPLL0_EVEN 300 MHz, prediv_x2=2 -> cfg=0x2601, M=4, N=~(25-4)=0xFFFFFFEA)
    ClockRegs nonDfs48{0x2601u, 4u, 0xffffffeau, 0xffffffe6u, 0u, 0u, 0u, 0u, 0u};
    U resolved = 0;
    assert(clockReady(nonDfs48, 48000000, resolved) && resolved == 48000000);
    assert(!clockReady(nonDfs48, 19200000, resolved) && resolved == 48000000);

    // 3. Active DFS 48 MHz at target DFS slot 2 (even while idle CMD_DFSR=0x21 is at level 0)
    ClockRegs dfs48{0x00100000u, 0u, 0u, 0u, 0x00000021u, 0x2601u, 4u, 0xffffffeau, 2u};
    assert(clockReady(dfs48, 48000000, resolved) && resolved == 48000000);

    // 4. Non-DFS 19.2 MHz (TCXO src=0, prediv_x2=2 -> cfg=0x0001) rejected for 48 MHz
    ClockRegs nonDfs19{0x0001u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    assert(decodeClockSample(nonDfs19, resolved) && resolved == 19200000);
    assert(!clockReady(nonDfs19, 48000000, resolved) && resolved == 19200000);
    assert(clockReady(nonDfs19, 0, resolved) && resolved == 19200000);

    // 5. Active DFS 19.2 MHz (dfs=0x21 slot 0) rejected for 48 MHz
    ClockRegs dfs19{0x2601u, 4u, 0xffffffeau, 0u, 0x00000021u, 0x0001u, 0u, 0u, 0u};
    assert(!clockReady(dfs19, 48000000, resolved) && resolved == 19200000);

    // 6. Invalid DFS slot >= 8 and unknown parent source rejected
    ClockRegs badLvl{0x2601u, 4u, 0xffffffeau, 0u, 0x00000011u, 0x2601u, 4u, 0xffffffeau, 8u};
    assert(!clockReady(badLvl, 48000000, resolved) && resolved == 0);
    ClockRegs badSrc{0x0701u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    assert(!clockReady(badSrc, 48000000, resolved) && resolved == 0);

    // 6b. CONFIG0 TRE carries dfsIdx in D2[19:16] and divider in D2[11:0] (matches qcspi7325 0xCECC..0xCEE8)
    Plan dfsPlan{};
    assert(dfsPlan.build(6000000, 71, 71, false, 0x1000, 0x2000, 2));
    assert(dfsPlan.tx[0].a == 0x03000004u && dfsPlan.tx[0].c == 0x00020008u && dfsPlan.tx[0].d == 0x220001u);
    assert(!dfsPlan.build(6000000, 71, 71, false, 0x1000, 0x2000, 8));

    // 7. KMDF D0/PoFx/SelfManagedIoInit rendezvous state machine (all callback orders)
    for (U order = 0; order < 3; ++order) {
        AdmitState a{};
        assert(!a.canAdmit() && !a.canLazyAdmit());
        if (order == 0) {
            // Order 0 (observed on live Windows 11 ARM64 KMDF):
            // D0PostInterrupts -> SelfManagedIoInit -> PostPoFxRegisterDevice -> initWork/onPoFxStarted
            a.onD0PostInterrupts();
            assert(!a.canAdmit() && !a.canLazyAdmit());
            a.onSelfManagedIoInit(); // PoFx not registered yet -> does not set pofxStarted
            assert(!a.canAdmit() && !a.pofxStarted);
            a.onPoFxRegistered(true);
            assert(!a.canAdmit() && a.canLazyAdmit());
            a.onPoFxStarted();
            assert(a.canAdmit());
        } else if (order == 1) {
            // Order 1: PostPoFxRegisterDevice -> D0PostInterrupts -> SelfManagedIoInit
            a.onPoFxRegistered(true);
            assert(!a.canAdmit() && !a.canLazyAdmit());
            a.onD0PostInterrupts();
            assert(!a.canAdmit() && a.canLazyAdmit());
            a.onSelfManagedIoInit();
            assert(a.canAdmit());
        } else {
            // Order 2: D0PostInterrupts -> PostPoFxRegisterDevice -> lazy SPB execute
            a.onD0PostInterrupts();
            a.onPoFxRegistered(true);
            assert(a.canLazyAdmit());
            a.onPoFxStarted();
            assert(a.canAdmit());
        }
        assert(a.flags(true) == 0xFu);
        a.online = true;
        assert(!a.canAdmit() && !a.canLazyAdmit());
        // D3 -> D0 cycle re-admits immediately on D0PostInterrupts (PoFx stays registered & started)
        a.onD0Exit();
        assert(!a.online && !a.canAdmit());
        a.onD0PostInterrupts();
        assert(a.canAdmit());
        a.online = true;
        // PrePoFxUnregisterDevice clears PoFx registration & online
        a.onPoFxUnregistering();
        assert(!a.online && !a.pofxRegistered && !a.pofxStarted && !a.canAdmit());
        // Quarantined blocks admission permanently
        a.onPoFxRegistered(true);
        a.onPoFxStarted();
        a.quarantined = true;
        assert(!a.canAdmit() && !a.canLazyAdmit());
    }
    puts("GPI SPI tests passed");
}
