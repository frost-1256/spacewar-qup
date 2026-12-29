// SPDX-License-Identifier: MIT
#include "../src/core/power_lease.hxx"
#include <cassert>
#include "../src/core/vote_bank.hxx"
#include <cstdio>
#include <string>
#include <vector>
using namespace pep;
using Byte = uint8_t;
struct Field {
    std::string str;
    uint64_t num = 0;
    std::vector<Field> items;
};
U get(const Byte *p) { return U(p[0]) | (U(p[1]) << 8) | (U(p[2]) << 16) | (U(p[3]) << 24); }
bool parse(const Byte *p, U n, Field &root, U depth = 0) {
    if (depth > 8)
        return false;
    while (n) {
        if (n < 4)
            return false;
        U h = get(p), k = h & 65535, len = h >> 16, bytes = (len < 4 ? 4 : len) + 4;
        if (bytes > n)
            return false;
        Field f;
        if (k == 3) {
            if (!parse(p + 4, len, f, depth + 1))
                return false;
        } else if (k == 1) {
            if (!len || p[3 + len])
                return false;
            f.str.assign((const char *)p + 4, len - 1);
        } else if (!k && len == 8)
            f.num = get(p + 4) | (uint64_t(get(p + 8)) << 32);
        else
            return false;
        root.items.push_back(f);
        p += bytes;
        n -= bytes;
    }
    return true;
}
void resources(const Field &f, bool on, bool w, bool i2c, const std::string &se) {
    auto suffix = w ? "1" : "0";
    std::string first[] = {"ICBID_MASTER_QUP_" + std::string(suffix), "ICBID_MASTER_APPSS_PROC",
                           "ICBID_MASTER_QUP_CORE_" + std::string(suffix)};
    std::string last[] = {"ICBID_SLAVE_EBI1", "ICBID_SLAVE_QUP_" + std::string(suffix),
                          "ICBID_SLAVE_QUP_CORE_" + std::string(suffix)};
    U a[] = {153600000, 148000000, 5000}, b[] = {1666, 50000000, 3000};
    U routes = 0, clocks = 0;
    const bool audio = i2c && std::string(suffix) == "0";
    const bool fp_se6 = i2c && std::string(suffix) == "1";
    const bool extra = audio || fp_se6;
    assert(f.items.size() == (extra ? 11u : 10u));
    for (size_t j = 2; j < f.items.size(); ++j) {
        auto &t = f.items[j].items;
        assert(t.size() == 2);
        auto &v = t[1].items;
        if (t[0].str == "BUSARB") {
            assert(v.size() == 5 && v[0].num == 3);
            for (U i = 0; i < 3; i++)
                if (v[1].str == first[i]) {
                    assert(v[2].str == last[i] && v[3].num == (on ? a[i] : 0) && v[4].num == (on ? b[i] : 0));
                    routes |= 1u << i;
                }
        } else {
            assert(t[0].str == "CLOCK" && v.size() >= 2);
            std::string wrap = std::string("gcc_qupv3_wrap") + suffix,
                        ahb = std::string("gcc_qupv3_wrap_") + suffix;
            std::string extra_clk = audio ? "gcc_qupv3_wrap0_s2_clk" : "gcc_qupv3_wrap1_s6_clk";
            std::string names[] = {wrap + "_core_clk", wrap + "_core_2x_clk", ahb + "_m_ahb_clk",
                                   ahb + "_s_ahb_clk", se, extra_clk};
            for (U i = 0; i < (extra ? 6u : 5u); i++)
                if (v[0].str == names[i]) {
                    clocks |= 1u << i;
                    if ((i == 4 || (i == 5 && audio)) && i2c && on)
                        assert(v.size() == 4 && v[1].num == 8 && v[2].num == 19200000 && v[3].num == 4);
                    else
                        assert(v.size() == 2 && v[1].num == (on ? 1u : 2u));
                }
        }
    }
    assert(routes == 7 && clocks == (extra ? 63u : 31u));
}
void packages() {
    const char *paths[] = {"I2C2", "IC10", "UARD", "UAR8", "SP14"};
    const char *se[] = {"0_s1", "1_s1", "0_s5", "0_s7", "1_s5"};
    for (U i = 0; i < 5; i++) {
        Byte buf[4098] = {};
        auto p = buf + 1;
        U n = build(Node(i), p, 4096);
        assert(n && get(p) == 0x426f6541 && get(p + 4) == n && get(p + 8) == 1 && !buf[0] && !buf[n + 1]);
        Field root;
        assert(parse(p + 12, n - 12, root) && root.items.size() == 1);
        auto &d = root.items[0].items;
        assert(d[0].str == "DEVICE" && d[1].str == std::string("\\_SB.") + paths[i]);
        auto &c = d[2].items;
        assert(c[0].str == "COMPONENT" && !c[1].num && c[2].items[0].str == "FSTATE");
        bool uart = i == 2 || i == 3;
        auto clk = std::string("gcc_qupv3_wrap") + se[i] + "_clk";
        if (uart) {
            assert(d.size() == 4 && d[3].items[1].num == 1 && d[3].items.size() == 4 && c.size() == 16);
            for (U j = 0; j < 12; j++) {
                auto &v = c[4 + j].items;
                assert(v[0].str == "PSTATE" && v[1].num == j && v[2].items[1].items[2].num == rates[j]);
            }
        } else {
            assert(d.size() == 7 && d[4].items.size() == 2 && d[5].items.size() == 2);
            if (i == 4)
                assert(c[3].items[0].str == "DISCOVERABLE_PSTATE" && c[3].items[2].str == clk);
        }
        for (U j = 0; j < 2; j++) {
            auto &f = uart ? c[2 + j] : d[3 + j * 3];
            assert(f.items[0].str == (uart ? "FSTATE" : "DSTATE") && f.items[1].num == (uart ? j : j * 3));
            resources(f, !j, i == 1 || i == 4, i < 2, clk);
        }
        Field bad;
        assert(!parse(p + 12, n - 13, bad));
        assert(!build(Node(i), p, n - 1) && build(Node(i), p, n) == n);
        printf("%s %u bytes\n", paths[i], n);
    }
}
struct Mock {
    U missing, fail, closed;
    U find() { return missing; }
    U submit(Byte *b) {
        assert(get(b + 8) == 1);
        return fail;
    }
    void close() { ++closed; }
};
struct Atomic {
    static U load(volatile int32_t &v) { return U(v); }
    static bool cas(volatile int32_t &v, U a, U b) {
        if (U(v) != a)
            return false;
        v = int32_t(b);
        return true;
    }
    static void add(volatile int32_t &v, int n) { v += n; }
};
// This fake deliberately cannot compile a write or an RMW.
struct ReadOnly {
    U offset, value;
    U read(U off) const { assert(off == offset); return value; }
    void write(U, U) = delete;
};
static void powerPolicy() {
    for (U mask : {0xbc0u, 0x13c0u, 0x83c0u, 0x203c0u, 0xbc0000u, 0x3c0000u, 0x83c0000u}) {
        U w = mask >= 0x3c0000;
        ReadOnly v{8,mask | 0x1000003fu}, core{w ? 0x144u : 0xcu,0};
        assert(qup::wrapperReady(v,core,w,mask));
        core.value = 0x80000000;
        assert(!qup::wrapperReady(v,core,w,mask));
        core.value = 0;
        v.value = 0x1000003f;
        assert(!qup::wrapperReady(v,core,w,mask));
    }
    bool started = false;
    int refs[2] = {1,1};
    auto start = [&]{ assert(refs[0]==1 && refs[1]==1); --refs[0]; --refs[1]; };
    startOnce(started,start);
    startOnce(started,start);
    assert(!refs[0] && !refs[1]);
    PowerInfo s{};
    s.pofx_registered = 1;
    assert(activate(s,true,[&]{++refs[0];}) && refs[0]==1);
    deactivate(s,[&]{--refs[0];});
    assert(!refs[0] && !refs[1]);
}
int main() {
    powerPolicy();
    packages();
    Byte buf[4096];
    PowerInfo s{};
    Mock m{1, 2, 0};
    assert(install(Node::UARD, s, m, buf, 4096) == 1 && !s.pep_found && !m.closed);
    m.missing = 0;
    assert(install(Node::UARD, s, m, buf, 4096) == 2 && s.pep_found && !s.pep_registered && m.closed == 1);
    m.fail = 0;
    assert(!install(Node::UARD, s, m, buf, 4096) && s.pep_registered && m.closed == 2);
    assert(!install(Node::UARD, s, m, buf, 4096) && m.closed == 2);
    auto ok = [](U *in, U *out) {
        assert(!in[0]);
        out[0] = 3;
        out[2] = in[1];
        return 0u;
    };
    assert(!select(s, 48000000, ok));
    int n = 0;
    auto up = [&] { ++n; };
    auto down = [&] { --n; };
    assert(!activate(s, true, up));
    s.pofx_registered = 1;
    assert(!activate(s, false, up));
    assert(activate(s, true, up) && activate(s, true, up) && n == 1);
    deactivate(s, down);
    deactivate(s, down);
    assert(!n && !s.f0_active);
    assert(activate(s, true, up));
    // AeoB metadata is not authority to submit a clock request. A forbidden
    // call would crash before NTSTATUS can be returned on both S5 and S7.
    U calls = 0;
    auto guarded = [&](U *in, U *out) {
        assert(in[1] < 8);
        ++calls;
        return ok(in, out);
    };
    for (U j = 0; j < 12; ++j)
        assert(select(s, rates[j], guarded) == (j < 8));
    assert(calls == 8);
    assert(!select(s, 102400000, guarded) && !select(s, 51200000, guarded) && calls == 8);
    assert(select(s, 48000000, ok) && s.pstate_idx == 4);
    assert(!select(s, 51200000, ok) && !select(s, 48000000, [](U *, U *) { return 0u; }));
    Shared bank{};
    Access<Atomic> a{&bank};
    assert(!a.acquire(0));
    bank.version = 1;
    assert(!a.acquire(0));
    bank.slot[0].gate = online;
    bank.slot[0].info = s;
    assert(eligible(s));
    bank.slot[0].info.pofx_registered = 0;
    assert(!eligible(bank.slot[0].info) && !a.acquire(0) && bank.slot[0].gate == online);
    bank.slot[0].info = s;
    assert(a.acquire(0) && a.acquire(0) && !a.acquire(1) && !a.acquire(2));
    a.snapshot(0, s);
    assert(s.wrapper_d0 && s.lease_active == 2 && s.lease_count == 2);
    bank.slot[0].gate &= ~online;
    assert(!a.acquire(0));
    a.release(0);
    a.release(0);
    assert(!bank.slot[0].gate);
    bank.slot[0].gate = online;
    assert(a.acquire(0));
    a.release(0);
    puts("PEP power tests passed");
}
