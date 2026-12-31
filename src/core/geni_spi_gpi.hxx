// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#include "qup_geni_core.hxx"
namespace spi {
using U = uint32_t;
using A = uint64_t;
constexpr U kSpiClockHz = qup::kActiveQupSocProfile.spiClockHz;
constexpr U kMaxPerfStates = qup::kActiveQupSocProfile.maxPerfStates;
constexpr bool resource(bool g, A b, U size, U irq) {
    const auto &soc = qup::kActiveQupSocProfile;
    const auto &w1 = soc.wrappers[1];
    const auto &touch = soc.ses[soc.touchSpiSeSlot];
    return g ? b == w1.gpi_base_pa && size == w1.gpi_region_size &&
                   (irq == w1.gpi_irq0 || irq == w1.gpi_irq1)
             : b == touch.se_phys && size == soc.seRegionSize && irq == touch.gsi;
}
inline U divider(U hz, U os = 1) {
    return hz && hz <= 50000000 && (os == 1 || os == 2) ? (kSpiClockHz + hz * os - 1) / (hz * os) : 0;
}
inline bool descriptor(const uint8_t *p, U n, U &hz) {
    if (!p || n < 21 || p[0] != 0x8e || 3u + p[1] + 256u * p[2] > n ||
        9u + p[10] + 256u * p[11] > p[1] + 256u * p[2] || p[5] != 2 || p[6] & 1 || p[7] || p[8] ||
        (p[10] | p[11] << 8) < 9 || p[16] != 8 || p[17] || p[18] || p[19] || p[20])
        return false;
    hz = p[12] | U(p[13]) << 8 | U(p[14]) << 16 | U(p[15]) << 24;
    return divider(hz) && divider(hz) <= 4095;
}
// Mirrors stock qcspi7325 RVA 0xAA78: first exact divisor in the PEP-discovered
// discrete clock table, else highest table entry <= targetHz (divider 1).
inline bool selectPerfState(const U *rates, U count, U targetHz, U os, U &outIdx, U &outDiv, U &outSrcHz) {
    if (!rates || !count || !targetHz || (os != 1 && os != 2))
        return false;
    for (U i = 0; i < count; ++i) {
        U eff = rates[i] / os;
        if (eff >= targetHz && (eff % targetHz) == 0) {
            U div = eff / targetHz;
            if (div >= 1 && div <= 4095) {
                outIdx = i;
                outDiv = div;
                outSrcHz = rates[i];
                return true;
            }
        }
    }
    bool found = false;
    U bestIdx = 0;
    for (U i = 0; i < count; ++i) {
        U eff = rates[i] / os;
        if (eff && eff <= targetHz) {
            bestIdx = i;
            found = true;
        }
    }
    if (!found)
        return false;
    outIdx = bestIdx;
    outDiv = 1;
    outSrcHz = rates[bestIdx];
    return true;
}
struct ClockRegs {
    U cfg, m, n, d, dfs;
    U dfs_cfg, dfs_m, dfs_n;
    U dfs_slot;
};
// Supports both active DFS (dfs & 1, slot < 8) and non-DFS RCG (0x118604..0x118610).
inline bool decodeClockSample(const ClockRegs &r, U &resolvedHz) {
    if (r.dfs & 1u) {
        U lvl = r.dfs_slot;
        if (lvl >= qup::kActiveQupSocProfile.maxDfsLevels) {
            resolvedHz = 0;
            return false;
        }
        resolvedHz = U(qup::DecodeRcgConfigHz(r.dfs_cfg, r.dfs_m, r.dfs_n));
    } else {
        resolvedHz = U(qup::DecodeRcgConfigHz(r.cfg, r.m, r.n));
    }
    return resolvedHz != 0;
}
inline bool clockReady(const ClockRegs &r, U expectedHz, U &resolvedHz) {
    if (!decodeClockSample(r, resolvedHz))
        return false;
    return !expectedHz || resolvedHz == expectedHz;
}
// Tracks KMDF D0/PoFx lifecycle rendezvous so PoFxIssueComponentPerfStateChange
// never runs before PoFxStartDevicePowerManagement completes after
// EvtDeviceWdmPostPoFxRegisterDevice returns.
struct AdmitState {
    bool entered;
    bool pofxRegistered;
    bool pofxStarted;
    bool online;
    bool quarantined;
    bool canAdmit() const {
        return entered && pofxRegistered && pofxStarted && !online && !quarantined;
    }
    bool canLazyAdmit() const {
        return entered && pofxRegistered && !online && !quarantined;
    }
    U flags(bool perfActive) const {
        return (entered ? 1u : 0u) | (pofxRegistered ? 2u : 0u) |
               (pofxStarted ? 4u : 0u) | (perfActive ? 8u : 0u);
    }
    void onD0PostInterrupts() { entered = true; }
    void onD0Exit() { entered = false; online = false; }
    void onPoFxRegistered(bool ok) { pofxRegistered = ok; }
    void onSelfManagedIoInit() {
        if (pofxRegistered)
            pofxStarted = true;
    }
    void onPoFxStarted() {
        if (pofxRegistered)
            pofxStarted = true;
    }
    void onPoFxUnregistering() { pofxRegistered = false; pofxStarted = false; online = false; }
};
struct Entry {
    U a, b, c, d;
    A addr() const { return A(b) << 32 | a; }
};
static_assert(sizeof(Entry) == 16);
struct Plan {
    Entry tx[4], rx;
    U count, nt, nr;
    bool build(U hz, U t, U r, bool seq, A out, A in, U dfsIdx = 0) {
        U div = divider(hz);
        if (!div || div > 4095 || dfsIdx >= qup::kActiveQupSocProfile.maxDfsLevels || t > 8192 || r > 8192 || !(t | r) ||
            (seq ? (!t || !r) : (t && r && t != r)))
            return false;
        nt = t;
        nr = r;
        count = 0;
        tx[count++] = {0x03000004, 0, ((dfsIdx & 0xFu) << 16) | (div & 0xFFFu), 0x220001};
        tx[count++] = {seq ? 0x04000001u
                       : t ? (r ? 3u : 1u)
                           : 2u,
                       0, seq ? 0 : r, t ? (r && !seq ? 0x200801u : 0x200001u) : 0x200900u};
        if (t)
            tx[count++] = {U(out), U(out >> 32), t, seq ? 0x100001u : 0x100200u};
        if (seq)
            tx[count++] = {2, 0, r, 0x200900};
        rx = {U(in), U(in >> 32), r, 0x100200};
        return true;
    }
};
} // namespace spi
