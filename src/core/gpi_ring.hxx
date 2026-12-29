// SPDX-License-Identifier: MIT
#pragma once
#include "geni_spi_gpi.hxx"
namespace spi {
constexpr U scratch(U k) { return k ? 0x15 : 0x10015; }
template <class IO> bool available(IO &io) {
    for (U k = 0; k < 2; k++) {
        U s = io.read(k * 128 + 96);
        if ((s && s != scratch(k)) || (io.read(k * 128) & 0xf00000))
            return false;
    }
    return !(io.read(4096) & 0xf00000);
}
template <class IO> U selectSlot(IO *slots) {
    for (U k = 0; k < 2; k++)
        if (available(slots[k]))
            return k;
    return 2;
}
template <class IO> void mask(IO &io, U on = 0) {
    io.write(0x3088, 0);
    io.write(0x3098, 0);
    io.write(0x309c, 0);
    io.write(0x30b8, on);
    io.write(0x3108, on);
    io.write(0x3120, on ? 15 : 0);
    io.write(0x3088, on ? 0x4c : 0);
    (void)io.read(0x3088);
}
template <class IO> void bell(IO &i, U reg, A addr) {
    i.fence();
    i.write(reg + 4, U(addr >> 32));
    i.fence();
    i.write(reg, U(addr));
}
struct Ring {
    Entry *mem;
    A base;
    U pos;
    A at(U p) const { return base + 16 * (p & 31); }
    bool contains(A p) const { return p >= base && p - base < 512 && !(p & 15); }
    A push(Entry e) {
        A a = at(pos);
        mem[pos] = e;
        pos = (pos + 1) & 31;
        return a;
    }
};
struct Engine {
    Ring ch[2], ev;
    bool quarantine;
    U allocated, running, need, len[2];
    A expected[2];
    template <class IO> bool cmd(IO &i, U k, U op, U state) {
        i.write(k == 2 ? 0x3010 : 0x3008, (op << 24) | (k & 1));
        for (U j = 0; j < 500; j++) {
            if (((i.read(k == 2 ? 4096 : k * 128) >> 20) & 15) == state)
                return true;
            i.pause();
        }
        quarantine = true;
        return false;
    }
    template <class IO> bool init(IO &i, U k, Ring &r) {
        if (!r.mem || !r.base || (r.base & 511) || !cmd(i, k, 0, 1))
            return false;
        allocated |= 1u << k;
        r.pos = 0;
        U b = k == 2 ? 4096 : k * 128;
        i.write(b, k == 2 ? 0x10010002u : k ? 0x10000002u : 0x1000000au);
        i.write(b + 4, 512);
        i.write(b + 8, U(r.base));
        i.write(b + 12, U(r.base >> 32));
        if (k == 2) {
            i.write(b + 32, 0);
            i.write(b + 48, 0);
            i.write(b + 52, 0);
            bell(i, 0x2100, r.at(31));
        } else {
            i.write(b + 0x60, scratch(k));
            for (U j = 100; j <= 108; j += 4)
                i.write(b + j, 0);
            if (i.read(b + 96) != scratch(k))
                return false;
        }
        return true;
    }
    template <class IO> bool start(IO &i) {
        if (quarantine || allocated || !available(i))
            return false;
        mask(i);
        i.write(0x30a0, 3);
        i.write(0x30a4, 1);
        i.write(0x30c0, 1);
        if (!init(i, 2, ev) || !init(i, 0, ch[0]) || !init(i, 1, ch[1]))
            return false;
        for (U k = 0; k < 2; k++) {
            if (!cmd(i, k, 1, 2))
                return false;
            running |= 1u << k;
        }
        return true;
    }
    template <class IO> bool stop(IO &i) {
        mask(i);
        if (quarantine)
            return false;
        for (U k = 0; k < 3; k++) {
            U bit = 1u << k;
            if (!(allocated & bit))
                continue;
            if ((running & bit) && !cmd(i, k, 2, 3))
                return false;
            running &= ~bit;
            if (!cmd(i, k, 9, 1) || !cmd(i, k, 10, 0))
                return false;
            allocated &= ~bit;
        }
        need = 0;
        return true;
    }
    template <class IO> bool submit(IO &i, const Plan &p) {
        if (need || running != 3 || quarantine || !p.count || p.count > 4)
            return false;
        need = p.nr ? 3 : 1;
        len[0] = (p.tx[p.count - 1].d >> 16) == 0x10 ? p.nt : 0;
        len[1] = p.nr;
        if (p.nr) {
            expected[1] = ch[1].push(p.rx);
            bell(i, 0x2008, ch[1].at(ch[1].pos));
        }
        for (U j = 0; j < p.count; j++)
            expected[0] = ch[0].push(p.tx[j]);
        bell(i, 0x2000, ch[0].at(ch[0].pos));
        return true;
    }
    bool consume(Entry e) {
        U k = e.d >> 24, type = (e.d >> 16) & 255, code = e.c >> 24;
        // Immediate and notification events cannot complete this buffer-only policy.
        if (k > 1 || type != 0x22 || !(need & (1u << k)) || !ch[k].contains(e.addr()) ||
            e.addr() != expected[k] || (e.c & 0xffffff) != len[k] ||
            (code != 1 && code != (len[k] ? 2u : 4u)))
            return false;
        need &= ~(1u << k);
        return true;
    }
    template <class IO> bool drain(IO &i) {
        A p = A(i.read(0x1014)) << 32 | i.read(0x1010);
        if (!ev.contains(p))
            return false;
        i.fence();
        while (ev.at(ev.pos) != p) {
            if (!consume(ev.mem[ev.pos]))
                return false;
            bell(i, 0x2100, ev.at(ev.pos));
            ev.pos = (ev.pos + 1) & 31;
        }
        return true;
    }
};
} // namespace spi
