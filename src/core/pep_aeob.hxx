// SPDX-License-Identifier: MIT
// Independent encoding of the Spacewar PEP resource description.
#pragma once
#include <stdint.h>
namespace pep {
using U = uint32_t;
enum class Node : U { I2C2, IC10, UARD, UAR8, SP14 };
constexpr U rates[] = {7372800,  14745600, 29491200,  32000000,  48000000,  64000000,
                       80000000, 96000000, 102400000, 112000000, 117964800, 128000000};
inline U index(U hz) {
    for (U i = 0; i < 12; i++)
        if (rates[i] == hz)
            return i;
    return ~0u;
}
// SM7325 S5 and S7 share qcpep's 11-entry RCG table (RVA 0x1c9720).
// Only these exact roots intersect the published UART PSTATE metadata.
// An unsupported CLOCK request bugchecks inside PEP before it can return.
constexpr U uartIndex(U hz) {
    switch (hz) {
    case 7372800: return 0;
    case 14745600: return 1;
    case 29491200: return 2;
    case 32000000: return 3;
    case 48000000: return 4;
    case 64000000: return 5;
    case 80000000: return 6;
    case 96000000: return 7;
    default: return ~0u;
    }
}
struct Encoder {
    uint8_t *data;
    U cap, pos;
    bool bad;
    void byte(U v) {
        if (pos >= cap) {
            bad = true;
            return;
        }
        data[pos++] = uint8_t(v);
    }
    void word(U v) {
        byte(v);
        byte(v >> 8);
    }
    void number(U v) {
        word(v);
        word(v >> 16);
    }
    void integer(U v) {
        word(0);
        word(8);
        number(v);
        number(0);
    }
    void text(const char *s) {
        U n = 1;
        while (s[n - 1])
            ++n;
        word(1);
        word(n);
        for (U i = 0; i < n; i++)
            byte(s[i]);
        while (n++ < 4)
            byte(0);
    }
    U begin(const char *tag = nullptr) {
        U at = pos;
        word(3);
        word(0);
        if (tag)
            text(tag);
        return at;
    }
    void end(U at) {
        if (bad || pos < at + 4 || pos - at - 4 > 65535) {
            bad = true;
            return;
        }
        U n = pos - at - 4;
        data[at + 2] = uint8_t(n);
        data[at + 3] = uint8_t(n >> 8);
        while (n++ < 4)
            byte(0);
    }
    void clock(const char *name, U action, U hz = 0) {
        auto a = begin("CLOCK"), b = begin();
        text(name);
        integer(action);
        if (hz) {
            integer(hz);
            integer(4);
        }
        end(b);
        end(a);
    }
    void route(const char *m, const char *s, U ab, U ib, bool on) {
        auto a = begin("BUSARB"), b = begin();
        integer(3);
        text(m);
        text(s);
        integer(on ? ab : 0);
        integer(on ? ib : 0);
        end(b);
        end(a);
    }
    void fabric(bool w, bool on) {
        auto memory = [&]() {
            route(w ? "ICBID_MASTER_QUP_1" : "ICBID_MASTER_QUP_0", "ICBID_SLAVE_EBI1", 153600000, 1666, on);
        };
        if (on)
            memory();
        route("ICBID_MASTER_APPSS_PROC", w ? "ICBID_SLAVE_QUP_1" : "ICBID_SLAVE_QUP_0", 148000000, 50000000,
              on);
        if (!on)
            memory();
        route(w ? "ICBID_MASTER_QUP_CORE_1" : "ICBID_MASTER_QUP_CORE_0",
              w ? "ICBID_SLAVE_QUP_CORE_1" : "ICBID_SLAVE_QUP_CORE_0", 5000, 3000, on);
    }
    void resources(bool w, const char *se, bool i2c, bool on) {
        const char *core = w ? "gcc_qupv3_wrap1_core_clk" : "gcc_qupv3_wrap0_core_clk";
        const char *twice = w ? "gcc_qupv3_wrap1_core_2x_clk" : "gcc_qupv3_wrap0_core_2x_clk";
        const char *m = w ? "gcc_qupv3_wrap_1_m_ahb_clk" : "gcc_qupv3_wrap_0_m_ahb_clk";
        const char *s = w ? "gcc_qupv3_wrap_1_s_ahb_clk" : "gcc_qupv3_wrap_0_s_ahb_clk";
        if (on) {
            fabric(w, true);
            clock(core, 1);
            clock(twice, 1);
            clock(m, 1);
            clock(s, 1);
            clock(se, i2c ? 8 : 1, i2c ? 19200000 : 0);
            // I2C2 owns the adjacent audio SE (0.2), which has no ACPI node.
            if (i2c && !w) clock("gcc_qupv3_wrap0_s2_clk", 8, 19200000);
            // IC10 owns the adjacent TZ Secure SPI14 SE (1.6, Goodix FP), which has no ACPI node.
            if (i2c && w) clock("gcc_qupv3_wrap1_s6_clk", 1);
        } else {
            if (i2c && w) clock("gcc_qupv3_wrap1_s6_clk", 2);
            if (i2c && !w) clock("gcc_qupv3_wrap0_s2_clk", 2);
            clock(se, 2);
            clock(s, 2);
            clock(m, 2);
            clock(core, 2);
            clock(twice, 2);
            fabric(w, false);
        }
    }
};
inline U build(Node id, uint8_t *buf, U cap) {
    constexpr const char *paths[] = {"\\_SB.I2C2", "\\_SB.IC10", "\\_SB.UARD", "\\_SB.UAR8", "\\_SB.SP14"};
    constexpr const char *se[] = {"gcc_qupv3_wrap0_s1_clk", "gcc_qupv3_wrap1_s1_clk",
                                  "gcc_qupv3_wrap0_s5_clk", "gcc_qupv3_wrap0_s7_clk",
                                  "gcc_qupv3_wrap1_s5_clk"};
    U n = U(id);
    if (n >= 5 || !buf)
        return 0;
    bool uart = n == 2 || n == 3, w = n == 1 || n == 4;
    Encoder e{buf, cap, 0, false};
    e.number(0x426f6541);
    e.number(0);
    e.number(1);
    auto dev = e.begin("DEVICE");
    e.text(paths[n]);
    for (U c = 0; c < (uart ? 2u : 1u); c++) {
        auto comp = e.begin("COMPONENT");
        e.integer(c);
        for (U j = 0; j < (uart ? 2u : 1u); j++) {
            auto f = e.begin("FSTATE");
            e.integer(j);
            if (uart && !c)
                e.resources(w, se[n], false, !j);
            e.end(f);
        }
        if (uart && !c)
            for (U i = 0; i < 12; i++) {
                auto p = e.begin("PSTATE");
                e.integer(i);
                e.clock(se[n], 3, rates[i]);
                e.end(p);
            }
        if (n == 4) {
            auto p = e.begin("DISCOVERABLE_PSTATE");
            e.text("CLOCK");
            e.text(se[n]);
            e.end(p);
        }
        e.end(comp);
    }
    if (!uart)
        for (U j = 0; j < 4; j++) {
            auto d = e.begin("DSTATE");
            e.integer(j);
            if (!j || j == 3)
                e.resources(w, se[n], n < 2, !j);
            e.end(d);
        }
    e.end(dev);
    if (e.bad)
        return 0;
    U size = e.pos;
    e.pos = 4;
    e.number(size);
    return size;
}
} // namespace pep
