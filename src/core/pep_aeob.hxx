// SPDX-License-Identifier: MIT
// Independent encoding of the Spacewar PEP resource description.
#pragma once
#include <stdint.h>
#include "qup_soc_profile.hxx"
namespace pep {
using U = uint32_t;
enum class Node : U { I2C2, IC10, UARD, UAR8, SP14 };
inline constexpr U rates[12] = {
    qup::kActiveQupSocProfile.pepRates[0],  qup::kActiveQupSocProfile.pepRates[1],
    qup::kActiveQupSocProfile.pepRates[2],  qup::kActiveQupSocProfile.pepRates[3],
    qup::kActiveQupSocProfile.pepRates[4],  qup::kActiveQupSocProfile.pepRates[5],
    qup::kActiveQupSocProfile.pepRates[6],  qup::kActiveQupSocProfile.pepRates[7],
    qup::kActiveQupSocProfile.pepRates[8],  qup::kActiveQupSocProfile.pepRates[9],
    qup::kActiveQupSocProfile.pepRates[10], qup::kActiveQupSocProfile.pepRates[11],
};
static_assert(sizeof(rates) / sizeof(rates[0]) == qup::kActiveQupSocProfile.pepRateCount);
inline U index(U hz) {
    for (U i = 0; i < qup::kActiveQupSocProfile.pepRateCount; i++)
        if (qup::kActiveQupSocProfile.pepRates[i] == hz)
            return i;
    return ~0u;
}
// SM7325 S5 and S7 share qcpep's 11-entry RCG table (RVA 0x1c9720).
// Only these exact roots intersect the published UART PSTATE metadata.
// An unsupported CLOCK request bugchecks inside PEP before it can return.
constexpr U uartIndex(U hz) {
    for (U i = 0; i < qup::kActiveQupSocProfile.pepUartSafeRateCount; ++i)
        if (qup::kActiveQupSocProfile.pepRates[i] == hz)
            return i;
    return ~0u;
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
        const auto &soc = qup::kActiveQupSocProfile;
        const auto &wrap = soc.wrappers[w ? 1U : 0U];
        auto memory = [&]() {
            route(wrap.icb_master, soc.icbMemorySlave, 153600000, 1666, on);
        };
        if (on)
            memory();
        route(soc.icbAppssMaster, wrap.icb_slave, 148000000, 50000000, on);
        if (!on)
            memory();
        route(wrap.icb_core_master, wrap.icb_core_slave, 5000, 3000, on);
    }
    void resources(const qup::PepConsumerProfile &consumer, bool on) {
        const bool w = consumer.wrapper != 0U;
        const bool i2c = consumer.is_i2c != 0U;
        const auto &wrap = qup::kActiveQupSocProfile.wrappers[w ? 1U : 0U];
        if (on) {
            fabric(w, true);
            clock(wrap.core_clk, 1);
            clock(wrap.core_2x_clk, 1);
            clock(wrap.m_ahb_clk, 1);
            clock(wrap.s_ahb_clk, 1);
            clock(consumer.se_clk_name, i2c ? 8 : 1, i2c ? uint32_t(qup::kActiveQupSocProfile.parentBiTcxoHz) : 0);
            if (consumer.companion_clk_name)
                clock(consumer.companion_clk_name, consumer.companion_clk_action, consumer.companion_clk_hz);
        } else {
            if (consumer.companion_clk_name)
                clock(consumer.companion_clk_name, 2);
            clock(consumer.se_clk_name, 2);
            clock(wrap.s_ahb_clk, 2);
            clock(wrap.m_ahb_clk, 2);
            clock(wrap.core_clk, 2);
            clock(wrap.core_2x_clk, 2);
            fabric(w, false);
        }
    }
};
inline U build(Node id, uint8_t *buf, U cap) {
    const auto &soc = qup::kActiveQupSocProfile;
    U n = U(id);
    if (n >= soc.pepConsumerCount || !buf)
        return 0;
    const auto &consumer = soc.pepConsumers[n];
    const bool uart = consumer.is_uart != 0U;
    Encoder e{buf, cap, 0, false};
    e.number(0x426f6541);
    e.number(0);
    e.number(1);
    auto dev = e.begin("DEVICE");
    e.text(consumer.acpi_path);
    for (U c = 0; c < (uart ? 2u : 1u); c++) {
        auto comp = e.begin("COMPONENT");
        e.integer(c);
        for (U j = 0; j < (uart ? 2u : 1u); j++) {
            auto f = e.begin("FSTATE");
            e.integer(j);
            if (uart && !c)
                e.resources(consumer, !j);
            e.end(f);
        }
        if (uart && !c)
            for (U i = 0; i < soc.pepRateCount; i++) {
                auto p = e.begin("PSTATE");
                e.integer(i);
                e.clock(consumer.se_clk_name, 3, soc.pepRates[i]);
                e.end(p);
            }
        if (consumer.has_discoverable_pstate) {
            auto p = e.begin("DISCOVERABLE_PSTATE");
            e.text("CLOCK");
            e.text(consumer.se_clk_name);
            e.end(p);
        }
        e.end(comp);
    }
    if (!uart)
        for (U j = 0; j < 4; j++) {
            auto d = e.begin("DSTATE");
            e.integer(j);
            if (!j || j == 3)
                e.resources(consumer, !j);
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
