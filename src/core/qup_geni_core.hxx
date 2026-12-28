// SPDX-License-Identifier: MIT
// Independent open-source QUPv3 GENI core definitions, GCC clock/DFS decoder,
// and Stage 0A/0B safety gate logic for Nothing Phone (1) "spacewar" (SM7325).
//
// Header-only, zero mutable globals, zero floating-point arithmetic.
// Safe for both KMDF kernel drivers and host unit tests.

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace qup {

// ---- Physical bases (SM7325 / spacewar) ------------------------------------
inline constexpr uint64_t kGccBase        = 0x00100000ULL;
inline constexpr uint64_t kTlmmBase       = 0x0F100000ULL;
inline constexpr uint64_t kQup0Wrapper    = 0x009C0000ULL;
inline constexpr uint64_t kQup1Wrapper    = 0x00AC0000ULL;
inline constexpr uint32_t kSeRegionSize   = 0x00004000U;
inline constexpr uint32_t kPageSize       = 0x00001000U;

// ---- GCC APCS branch vote bank (GCC + 0x52008 / 0x52000) -------------------
inline constexpr uint32_t kGccVote2Off    = 0x00052008U; // All 6 target SEs + wrappers
inline constexpr uint32_t kGccVote1Off    = 0x00052000U; // Goodix 1.6 only (bit 13)

// Wrapper CBCR offsets from kGccBase
struct WrapperGccInfo {
    uint32_t index;
    uint32_t vote_mask;      // m-ahb | s-ahb | core | core-2x in VOTE2
    uint32_t m_ahb_cbcr;
    uint32_t s_ahb_cbcr;
    uint32_t core_cbcr;
    uint32_t core_2x_cbcr;
};

inline constexpr WrapperGccInfo kWrappers[2] = {
    // QUP0: m-ahb b6 (0x40), s-ahb b7 (0x80), core b8 (0x100), core-2x b9 (0x200) -> 0x3C0
    { 0U, 0x000003C0U, 0x00017004U, 0x00017008U, 0x00023000U, 0x00023008U },
    // QUP1: core-2x b18 (0x40000), core b19 (0x80000), m-ahb b20 (0x100000), s-ahb b21 (0x200000) -> 0x3C0000
    { 1U, 0x003C0000U, 0x00018004U, 0x00018008U, 0x00023138U, 0x00023140U },
};

// ---- GENI SE register offsets (SE-relative) --------------------------------
inline constexpr uint32_t kGeniStatus           = 0x040U;
inline constexpr uint32_t kGeniSerMClkCfg       = 0x048U;
inline constexpr uint32_t kGeniSerSClkCfg       = 0x04CU;
inline constexpr uint32_t kGeniIfFifoDisableRo  = 0x064U;
inline constexpr uint32_t kGeniFwRevisionRo     = 0x068U;
inline constexpr uint32_t kGeniFwSRevisionRo    = 0x06CU;
inline constexpr uint32_t kGeniClkSel           = 0x07CU;
inline constexpr uint32_t kGeniDmaModeEn        = 0x258U;
inline constexpr uint32_t kGeniTxPackingCfg0    = 0x260U;
inline constexpr uint32_t kGeniTxPackingCfg1    = 0x264U;
inline constexpr uint32_t kGeniRxPackingCfg0    = 0x284U;
inline constexpr uint32_t kGeniRxPackingCfg1    = 0x288U;
inline constexpr uint32_t kGeniIos              = 0x908U;
inline constexpr uint32_t kGeniSeHwParam0       = 0xE24U;
inline constexpr uint32_t kGeniSeHwParam1       = 0xE28U;

// GENI protocol IDs in GENI_FW_REVISION_RO[15:8]
inline constexpr uint32_t kProtoNone = 0U;
inline constexpr uint32_t kProtoSpi  = 1U;
inline constexpr uint32_t kProtoUart = 2U;
inline constexpr uint32_t kProtoI2c  = 3U;

// ---- Allowlisted 6 Spacewar SEs (QUP1 SE6 Goodix explicitly excluded) ------
inline constexpr uint32_t kSeCount = 6U;

enum class SeSlot : uint32_t {
    Qup0Se1 = 0, // 0.1: Shared I2C (AW21018 Glyph, FSA4480, PM8008, RTC6226)
    Qup0Se2 = 1, // 0.2: Isolated I2C (TFA9873 stereo amps)
    Qup1Se1 = 2, // 1.1: I2C (sn-nci NFC)
    Qup1Se5 = 3, // 1.5: SPI (FT3680 Touch)
    Qup0Se5 = 4, // 0.5: Debug UART (UARD)
    Qup0Se7 = 5, // 0.7: BT HCI UART (UAR8)
};

struct SeDescriptor {
    uint32_t slot;
    uint32_t wrapper;         // 0 or 1
    uint32_t local_se;        // 0..7
    uint32_t global_se;       // wrapper * 8 + local_se
    uint64_t se_phys;         // SE MMIO base
    uint32_t gsi;             // ACPI GSI (SPI + 32)
    uint32_t gcc_clk_id;      // DT clock ID
    uint32_t vote_mask;       // Combined wrapper + SE mask at GCC+0x52008
    uint32_t se_vote_bit;     // Individual SE bit mask at GCC+0x52008
    uint32_t se_cbcr_off;     // Offset from kGccBase
    uint32_t se_cmd_rcgr_off; // Offset from kGccBase (+4 CFG, +8 M, +C N, +10 D, +14 DFS)
    uint32_t expected_proto;  // kProtoI2c / kProtoSpi / kProtoUart
    uint8_t  shared;          // 1 for 0.1 (qcom,shared + critical)
    uint8_t  pin_count;       // 2 or 4
    uint16_t pins[4];         // TLMM GPIO numbers
    const char* name;
    const char* role;
};

inline constexpr SeDescriptor kAllowlistedSes[kSeCount] = {
    { 0U, 0U, 1U,  1U, 0x00984000ULL, 634U, 0x46U, 0x00000BC0U, 0x00000800U, 0x0001713CU, 0x00017140U, kProtoI2c,  1U, 2U, { 4U,  5U,  0U,  0U }, "0.1", "I2C2 Shared (AW21018/FSA4480)" },
    { 1U, 0U, 2U,  2U, 0x00988000ULL, 635U, 0x48U, 0x000013C0U, 0x00001000U, 0x0001726CU, 0x00017270U, kProtoI2c,  0U, 2U, { 8U,  9U,  0U,  0U }, "0.2", "I2C Isolated (TFA9873)" },
    { 2U, 1U, 1U,  9U, 0x00A84000ULL, 386U, 0x58U, 0x00BC0000U, 0x00800000U, 0x0001813CU, 0x00018140U, kProtoI2c,  0U, 2U, { 36U, 37U, 0U,  0U }, "1.1", "IC10 I2C (NFC sn-nci)" },
    { 3U, 1U, 5U, 13U, 0x00A94000ULL, 390U, 0x60U, 0x083C0000U, 0x08000000U, 0x000185FCU, 0x00018600U, kProtoSpi,  0U, 4U, { 52U, 53U, 54U, 55U }, "1.5", "SP14 SPI (FT3680 Touch)" },
    { 4U, 0U, 5U,  5U, 0x00994000ULL, 638U, 0x4EU, 0x000083C0U, 0x00008000U, 0x000175FCU, 0x00017600U, kProtoUart, 0U, 2U, { 22U, 23U, 0U,  0U }, "0.5", "UARD UART (Debug)" },
    { 5U, 0U, 7U,  7U, 0x0099C000ULL, 640U, 0x52U, 0x000203C0U, 0x00020000U, 0x0001785CU, 0x00017860U, kProtoUart, 0U, 4U, { 28U, 29U, 30U, 31U }, "0.7", "UAR8 UART (BT WCN6750)" },
};

inline constexpr const SeDescriptor* FindSe(uint32_t slot) noexcept {
    return (slot < kSeCount) ? &kAllowlistedSes[slot] : nullptr;
}

inline constexpr bool IsAllowedSePhys(uint64_t phys) noexcept {
    for (uint32_t i = 0U; i < kSeCount; ++i) {
        if (kAllowlistedSes[i].se_phys == phys) {
            return true;
        }
    }
    return false;
}

// ---- Stage 0A gate bitflags ------------------------------------------------
inline constexpr uint32_t kGateOk                = 0x00000000U;
inline constexpr uint32_t kGateVoteMissing       = 0x00000001U; // (vote2 & mask) != mask
inline constexpr uint32_t kGateWrapperCoreOff    = 0x00000002U; // core or core-2x CLK_OFF=1
inline constexpr uint32_t kGateWrapperAhbOff     = 0x00000004U; // m-ahb or s-ahb CLK_OFF=1 (without HWCG)
inline constexpr uint32_t kGateWrapperAhbHwcgOff = 0x00000008U; // m-ahb or s-ahb CLK_OFF=1 WITH HWCG bit1=1
inline constexpr uint32_t kGateSeClkOff          = 0x00000010U; // SE CBCR CLK_OFF=1
inline constexpr uint32_t kGateRootOff           = 0x00000020U; // CMD_RCGR ROOT_OFF (b31)=1
inline constexpr uint32_t kGateRcgUpdatePending  = 0x00000040U; // CMD_RCGR UPDATE (b0)=1
inline constexpr uint32_t kGateUnstable          = 0x00000080U; // Sample 1 != Sample 2

// Hard gates that must NEVER be bypassed under any flag.
inline constexpr uint32_t kHardGateMask =
    kGateVoteMissing | kGateWrapperCoreOff | kGateWrapperAhbOff |
    kGateSeClkOff | kGateRootOff | kGateRcgUpdatePending | kGateUnstable;

inline constexpr bool IsCbcrClkOff(uint32_t cbcr) noexcept {
    return (cbcr & 0x80000000U) != 0U;
}

inline constexpr bool IsCbcrHwcgEnabled(uint32_t cbcr) noexcept {
    return (cbcr & 0x00000002U) != 0U;
}

struct WrapperCbcrSample {
    uint32_t m_ahb;
    uint32_t s_ahb;
    uint32_t core;
    uint32_t core_2x;
};

struct SeRcgSample {
    uint32_t se_cbcr;
    uint32_t cmd;
    uint32_t cfg;
    uint32_t m;
    uint32_t n;
    uint32_t d;
    uint32_t dfs_status; // CMD + 0x14: bit0=DFS_EN, bits[4:1]=active level
    uint32_t dfs_cfg;    // CMD + 0x1C + 4*level (valid when dfs_status & 1)
    uint32_t dfs_m;      // CMD + 0x5C + 4*level
    uint32_t dfs_n;      // CMD + 0x9C + 4*level
};

// Pure integer RCG2 + DFS frequency decoder for SM7325 parent map 0:
//   src 0 = BI_TCXO (19.2 MHz)
//   src 1 = GPLL0 main (600 MHz)
//   src 6 = GPLL0 even (300 MHz)
inline constexpr uint64_t ParentHzForSrc(uint32_t src) noexcept {
    switch (src) {
    case 0U: return 19200000ULL;
    case 1U: return 600000000ULL;
    case 6U: return 300000000ULL;
    default: return 0ULL;
    }
}

inline constexpr uint64_t DecodeRcgConfigHz(uint32_t cfg, uint32_t m_reg, uint32_t n_reg) noexcept {
    const uint32_t src = (cfg >> 8U) & 0x7U;
    const uint64_t parent_hz = ParentHzForSrc(src);
    if (parent_hz == 0ULL) {
        return 0ULL;
    }
    const uint32_t prediv_x2 = (cfg & 0x1FU) + 1U;
    const uint64_t scaled = (parent_hz * 2ULL) / prediv_x2;
    const uint32_t mode = (cfg >> 12U) & 0x3U;
    if (mode == 2U) {
        // Dual-edge MND fractional divider: M = m, N = ~(n - m) in low 16 bits.
        const uint64_t m_val = static_cast<uint64_t>(m_reg & 0xFFFFU);
        const uint64_t n_minus_m = static_cast<uint64_t>((~n_reg) & 0xFFFFU);
        const uint64_t n_val = n_minus_m + m_val;
        if (m_val == 0ULL || n_val == 0ULL) {
            return 0ULL;
        }
        return (scaled * m_val) / n_val;
    }
    return scaled;
}

inline constexpr uint64_t DecodeSeRateHz(const SeRcgSample& s) noexcept {
    if ((s.dfs_status & 1U) != 0U) {
        return DecodeRcgConfigHz(s.dfs_cfg, s.dfs_m, s.dfs_n);
    }
    return DecodeRcgConfigHz(s.cfg, s.m, s.n);
}

inline constexpr uint32_t EvaluateStage0AGates(
    const SeDescriptor& desc,
    uint32_t vote2_s1,
    uint32_t vote2_s2,
    const WrapperCbcrSample& w_s1,
    const WrapperCbcrSample& w_s2,
    const SeRcgSample& se_s1,
    const SeRcgSample& se_s2) noexcept {
    uint32_t flags = kGateOk;

    if (((vote2_s1 & desc.vote_mask) != (vote2_s2 & desc.vote_mask)) ||
        w_s1.m_ahb != w_s2.m_ahb ||
        w_s1.s_ahb != w_s2.s_ahb ||
        w_s1.core != w_s2.core ||
        w_s1.core_2x != w_s2.core_2x ||
        se_s1.se_cbcr != se_s2.se_cbcr ||
        se_s1.cmd != se_s2.cmd ||
        se_s1.cfg != se_s2.cfg ||
        se_s1.dfs_status != se_s2.dfs_status) {
        flags |= kGateUnstable;
    }

    if ((vote2_s1 & desc.vote_mask) != desc.vote_mask ||
        (vote2_s2 & desc.vote_mask) != desc.vote_mask) {
        flags |= kGateVoteMissing;
    }

    if (IsCbcrClkOff(w_s2.core) || IsCbcrClkOff(w_s2.core_2x)) {
        flags |= kGateWrapperCoreOff;
    }

    auto checkAhb = [&](uint32_t cbcr) {
        if (IsCbcrClkOff(cbcr)) {
            if (IsCbcrHwcgEnabled(cbcr)) {
                flags |= kGateWrapperAhbHwcgOff;
            } else {
                flags |= kGateWrapperAhbOff;
            }
        }
    };
    checkAhb(w_s2.m_ahb);
    checkAhb(w_s2.s_ahb);

    if (IsCbcrClkOff(se_s2.se_cbcr)) {
        flags |= kGateSeClkOff;
    }
    if ((se_s2.cmd & 0x80000000U) != 0U) {
        flags |= kGateRootOff;
    }
    if ((se_s2.cmd & 0x00000001U) != 0U) {
        flags |= kGateRcgUpdatePending;
    }

    return flags;
}

inline constexpr bool Stage0BAllowed(uint32_t gate_flags, bool allow_hwcg_ahb) noexcept {
    if ((gate_flags & kHardGateMask) != 0U) {
        return false;
    }
    if (!allow_hwcg_ahb && (gate_flags & kGateWrapperAhbHwcgOff) != 0U) {
        return false;
    }
    return true;
}

// ---- GENI packing helper (4 x 8-bit bytes per 32-bit FIFO word) ------------
// From msm-geni-se.c packing formula: (startBit<<5)|(msbFirst<<4)|(7<<1)|last
inline constexpr uint32_t PackVecEntry(uint32_t start_bit, bool msb_first, uint32_t len_bits, bool stop) noexcept {
    return ((start_bit & 0x1FU) << 5U) |
           ((msb_first ? 1U : 0U) << 4U) |
           (((len_bits - 1U) & 0x7U) << 1U) |
           (stop ? 1U : 0U);
}

inline constexpr uint32_t kPacking4x8MsbCfg0 =
    PackVecEntry(7U, true, 8U, false) | (PackVecEntry(15U, true, 8U, false) << 10U);
inline constexpr uint32_t kPacking4x8MsbCfg1 =
    PackVecEntry(23U, true, 8U, false) | (PackVecEntry(31U, true, 8U, true) << 10U);

// ---- GENI HW_PARAM / FW_REVISION decoders ----------------------------------
inline constexpr uint32_t DecodeProtocol(uint32_t fw_rev) noexcept {
    return (fw_rev >> 8U) & 0xFFU;
}

inline constexpr uint32_t DecodeFwMajor(uint32_t fw_rev) noexcept {
    return (fw_rev >> 4U) & 0xFU;
}

inline constexpr uint32_t DecodeFwMinor(uint32_t fw_rev) noexcept {
    return fw_rev & 0xFU;
}

inline constexpr uint32_t DecodeFifoDepth(uint32_t hw_param) noexcept {
    return (hw_param >> 16U) & 0x3FU;
}

inline constexpr uint32_t DecodeFifoWidth(uint32_t hw_param) noexcept {
    return (hw_param >> 24U) & 0x3FU;
}

} // namespace qup
