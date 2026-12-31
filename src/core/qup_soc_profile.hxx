// SPDX-License-Identifier: MIT
// Declarative SoC hardware profile table for spacewar-qup (QUPv3 GENI I2C / SpbCx / UART / GPI / SPI / Probe).
// Follows the Akatsuki / spacewar-venus SocProfile pattern: pure C++17, constexpr POD table,
// zero kernel/WDK headers, zero mutable globals, zero floating-point arithmetic, host-test-safe.
//
// SM7325 (Kodiak / Nothing Phone (1) "spacewar") values match the live-verified hardware constants in:
//   qup_geni_core.hxx, vote_bank.hxx, pep_aeob.hxx, geni_i2c_irq.hxx, geni_spi_gpi.hxx,
//   spi_kmdf.hxx, src/i2c, src/i2c_spb, src/uart, src/gpi, and src/spi.
//
// CRITICAL INVARIANT: VOTE2 (0x00152008, page 0x00152000) is owned exclusively by qcpep;
// all drivers map it PAGE_READONLY | PAGE_NOCACHE and have zero write paths.
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace qup {

enum QupSocId : uint32_t {
    kQupSocUnknown = 0U,
    kQupSocSm7325  = 475U,  // Qualcomm SM7325 (Kodiak) / Nothing Phone (1) "spacewar" [LIVE-VERIFIED]
};

// GENI protocol IDs in GENI_FW_REVISION_RO[15:8]
inline constexpr uint32_t kProtoNone = 0U;
inline constexpr uint32_t kProtoSpi  = 1U;
inline constexpr uint32_t kProtoUart = 2U;
inline constexpr uint32_t kProtoI2c  = 3U;

// Wrapper CBCR offsets from gccBase
struct WrapperGccInfo {
    uint32_t index;
    uint32_t vote_mask;      // m-ahb | s-ahb | core | core-2x in VOTE2
    uint32_t m_ahb_cbcr;
    uint32_t s_ahb_cbcr;
    uint32_t core_cbcr;
    uint32_t core_2x_cbcr;
};

struct WrapperProfile {
    WrapperGccInfo gcc;
    uint64_t       wrapper_base;
    uint32_t       ahb_page_off;             // Offset from gccBase (0x17000 / 0x18000)
    uint32_t       core_cbcr_in_core_page;   // Offset within gccCoresPagePa
    uint32_t       core_2x_cbcr_in_core_page;
    uint32_t       core_rcg_off_in_core_page; // Wrapper core RCG checked by wrapperReady()
    uint32_t       gpi_base_pa;
    uint32_t       gpi_region_size;
    uint32_t       gpi_channel_base_pa;
    uint32_t       gpi_channel_size;
    uint32_t       gpi_irq0;
    uint32_t       gpi_irq1;
    const char*    icb_master;
    const char*    icb_slave;
    const char*    icb_core_master;
    const char*    icb_core_slave;
    const char*    core_clk;
    const char*    core_2x_clk;
    const char*    m_ahb_clk;
    const char*    s_ahb_clk;
    const wchar_t* qgp_instance_id;
};

struct SeDescriptor {
    uint32_t    slot;
    uint32_t    wrapper;         // 0 or 1
    uint32_t    local_se;        // 0..7
    uint32_t    global_se;       // wrapper * 8 + local_se
    uint64_t    se_phys;         // SE MMIO base
    uint32_t    gsi;             // ACPI GSI (SPI + 32)
    uint32_t    gcc_clk_id;      // DT clock ID
    uint32_t    vote_mask;       // Combined wrapper + SE mask at GCC+0x52008
    uint32_t    se_vote_bit;     // Individual SE bit mask at GCC+0x52008
    uint32_t    se_cbcr_off;     // Offset from gccBase
    uint32_t    se_cmd_rcgr_off; // Offset from gccBase (+4 CFG, +8 M, +C N, +10 D, +14 DFS)
    uint32_t    expected_proto;  // kProtoI2c / kProtoSpi / kProtoUart
    uint8_t     shared;          // 1 for 0.1 (qcom,shared + critical)
    uint8_t     pin_count;       // 2 or 4
    uint16_t    pins[4];         // TLMM GPIO numbers
    const char* name;
    const char* role;
};

// Matches pep::Node ordering: I2C2 (0), IC10 (1), UARD (2), UAR8 (3), SP14 (4)
struct PepConsumerProfile {
    const char*    acpi_path;
    const char*    se_clk_name;
    const char*    companion_clk_name; // nullptr when none
    uint32_t       companion_clk_action;
    uint32_t       companion_clk_hz;
    const wchar_t* instance_id;
    uint8_t        wrapper;
    uint8_t        is_uart;
    uint8_t        is_i2c;
    uint8_t        has_discoverable_pstate;
};

struct QupSocProfile {
    uint32_t                  socId;
    const char*               socName;
    uint8_t                   referenceOnly;  // 0 = verified on live HW, 1 = reference only
    uint8_t                   pad[3];

    // Physical bases & aperture sizes
    uint64_t                  gccBase;
    uint64_t                  tlmmBase;
    uint64_t                  gccCoresPagePa;
    uint32_t                  seRegionSize;
    uint32_t                  pageSize;

    // GCC APCS branch vote bank (VOTE2 is strictly read-only across all drivers)
    uint32_t                  gccVote1Off;
    uint32_t                  gccVote2Off;
    uint64_t                  gccVote2PagePa;
    uint64_t                  gccVote2Pa;
    uint32_t                  gccVote2ByteOff;
    uint32_t                  gccVote2AllTargetsMask;

    // ICB fabric endpoints shared by all QUP wrappers
    const char*               icbAppssMaster;
    const char*               icbMemorySlave;

    // Wrappers & allowlisted serial engines
    uint32_t                  wrapperCount;
    const WrapperProfile*     wrappers;
    uint32_t                  seCount;
    const SeDescriptor*       ses;

    // Board-specific SE role indices / exclusions (SM7325 spacewar)
    uint32_t                  sharedI2cSeSlot;   // 0.1 I2C2
    uint32_t                  audioI2cSeSlot;    // 0.2 TFA9873
    uint32_t                  nfcI2cSeSlot;      // 1.1 IC10 NFC
    uint32_t                  touchSpiSeSlot;    // 1.5 SP14 FT3680 touch
    uint32_t                  debugUartSeSlot;   // 0.5 UARD
    uint32_t                  btUartSeSlot;      // 0.7 UAR8
    uint64_t                  udfpsSePhys;       // 1.6 Goodix FP (excluded from SE allowlist)
    uint32_t                  udfpsLocalSe;
    uint32_t                  udfpsVote1Mask;    // bit 13 in VOTE1
    const char*               udfpsClkName;

    // GENI / GPI clock & DFS table parameters
    uint64_t                  parentBiTcxoHz;    // RCG src 0
    uint64_t                  parentGpll0MainHz; // RCG src 1
    uint64_t                  parentGpll0EvenHz; // RCG src 6
    uint32_t                  spiClockHz;
    uint32_t                  maxDfsLevels;
    uint32_t                  maxPerfStates;
    uint32_t                  pepRateCount;
    uint32_t                  pepUartSafeRateCount;
    const uint32_t*           pepRates;

    // ACPI / PEP consumer table (indexed by pep::Node)
    uint32_t                  pepConsumerCount;
    const PepConsumerProfile* pepConsumers;
};

// ---- SM7325 (Kodiak / Nothing Phone (1) "spacewar") LIVE-VERIFIED tables ----
inline constexpr WrapperProfile kSm7325Wrappers[2] = {
    {
        // QUP0: m-ahb b6 (0x40), s-ahb b7 (0x80), core b8 (0x100), core-2x b9 (0x200) -> 0x3C0
        { 0U, 0x000003C0U, 0x00017004U, 0x00017008U, 0x00023000U, 0x00023008U },
        0x009C0000ULL, 0x00017000U, 0x000U, 0x008U, 0x00CU,
        0U, 0U, 0U, 0U, 0U, 0U,
        "ICBID_MASTER_QUP_0", "ICBID_SLAVE_QUP_0",
        "ICBID_MASTER_QUP_CORE_0", "ICBID_SLAVE_QUP_CORE_0",
        "gcc_qupv3_wrap0_core_clk", "gcc_qupv3_wrap0_core_2x_clk",
        "gcc_qupv3_wrap_0_m_ahb_clk", "gcc_qupv3_wrap_0_s_ahb_clk",
        L"ACPI\\QCOM0A88\\0",
    },
    {
        // QUP1: core-2x b18 (0x40000), core b19 (0x80000), m-ahb b20 (0x100000), s-ahb b21 (0x200000) -> 0x3C0000
        { 1U, 0x003C0000U, 0x00018004U, 0x00018008U, 0x00023138U, 0x00023140U },
        0x00AC0000ULL, 0x00018000U, 0x138U, 0x140U, 0x144U,
        0x00A04000U, 0x00050000U, 0x00A10000U, 0x00004000U, 311U, 312U,
        "ICBID_MASTER_QUP_1", "ICBID_SLAVE_QUP_1",
        "ICBID_MASTER_QUP_CORE_1", "ICBID_SLAVE_QUP_CORE_1",
        "gcc_qupv3_wrap1_core_clk", "gcc_qupv3_wrap1_core_2x_clk",
        "gcc_qupv3_wrap_1_m_ahb_clk", "gcc_qupv3_wrap_1_s_ahb_clk",
        L"ACPI\\QCOM0A88\\1",
    },
};

// Allowlisted 6 Spacewar SEs (QUP1 SE6 Goodix UDFPS @ 0x00A98000 explicitly excluded).
inline constexpr SeDescriptor kSm7325AllowlistedSes[6] = {
    { 0U, 0U, 1U,  1U, 0x00984000ULL, 634U, 0x46U, 0x00000BC0U, 0x00000800U, 0x0001713CU, 0x00017140U, kProtoI2c,  1U, 2U, { 4U,  5U,  0U,  0U }, "0.1", "I2C2 Shared (AW21018/FSA4480)" },
    { 1U, 0U, 2U,  2U, 0x00988000ULL, 635U, 0x48U, 0x000013C0U, 0x00001000U, 0x0001726CU, 0x00017270U, kProtoI2c,  0U, 2U, { 8U,  9U,  0U,  0U }, "0.2", "I2C Isolated (TFA9873)" },
    { 2U, 1U, 1U,  9U, 0x00A84000ULL, 386U, 0x58U, 0x00BC0000U, 0x00800000U, 0x0001813CU, 0x00018140U, kProtoI2c,  0U, 2U, { 36U, 37U, 0U,  0U }, "1.1", "IC10 I2C (NFC sn-nci)" },
    { 3U, 1U, 5U, 13U, 0x00A94000ULL, 390U, 0x60U, 0x083C0000U, 0x08000000U, 0x000185FCU, 0x00018600U, kProtoSpi,  0U, 4U, { 52U, 53U, 54U, 55U }, "1.5", "SP14 SPI (FT3680 Touch)" },
    { 4U, 0U, 5U,  5U, 0x00994000ULL, 638U, 0x4EU, 0x000083C0U, 0x00008000U, 0x000175FCU, 0x00017600U, kProtoUart, 0U, 2U, { 22U, 23U, 0U,  0U }, "0.5", "UARD UART (Debug)" },
    { 5U, 0U, 7U,  7U, 0x0099C000ULL, 640U, 0x52U, 0x000203C0U, 0x00020000U, 0x0001785CU, 0x00017860U, kProtoUart, 0U, 4U, { 28U, 29U, 30U, 31U }, "0.7", "UAR8 UART (BT WCN6750)" },
};

// SM7325 PEP RCG clock rate table (first 8 entries intersect published UART PSTATE metadata).
inline constexpr uint32_t kSm7325PepRates[12] = {
    7372800U,  14745600U, 29491200U,  32000000U,  48000000U,  64000000U,
    80000000U, 96000000U, 102400000U, 112000000U, 117964800U, 128000000U,
};

inline constexpr PepConsumerProfile kSm7325PepConsumers[5] = {
    // I2C2 owns the adjacent audio SE (0.2), which has no ACPI node.
    { "\\_SB.I2C2", "gcc_qupv3_wrap0_s1_clk", "gcc_qupv3_wrap0_s2_clk", 8U, 19200000U, L"ACPI\\QCOM0A10\\2", 0U, 0U, 1U, 0U },
    // IC10 owns the adjacent TZ Secure SPI14 SE (1.6, Goodix FP UDFPS), which has no ACPI node.
    { "\\_SB.IC10", "gcc_qupv3_wrap1_s1_clk", "gcc_qupv3_wrap1_s6_clk", 1U, 0U,        L"ACPI\\QCOM0A10\\A", 1U, 0U, 1U, 0U },
    { "\\_SB.UARD", "gcc_qupv3_wrap0_s5_clk", nullptr,                  0U, 0U,        L"ACPI\\QCOM0A16\\6", 0U, 1U, 0U, 0U },
    { "\\_SB.UAR8", "gcc_qupv3_wrap0_s7_clk", nullptr,                  0U, 0U,        L"ACPI\\QCOM0A16\\8", 0U, 1U, 0U, 0U },
    { "\\_SB.SP14", "gcc_qupv3_wrap1_s5_clk", nullptr,                  0U, 0U,        L"ACPI\\QCOM0A0E\\E", 1U, 0U, 0U, 1U },
};

inline constexpr QupSocProfile kSocProfileSm7325 = {
    kQupSocSm7325,
    "SM7325",
    0U,
    { 0U, 0U, 0U },

    0x00100000ULL,
    0x0F100000ULL,
    0x00123000ULL,
    0x00004000U,
    0x00001000U,

    0x00052000U,
    0x00052008U,
    0x00152000ULL,
    0x00152008ULL,
    0x00000008U,
    0x08BE9BC0U, // union of all 6 allowlisted SE + wrapper vote masks

    "ICBID_MASTER_APPSS_PROC",
    "ICBID_SLAVE_EBI1",

    2U,
    kSm7325Wrappers,
    6U,
    kSm7325AllowlistedSes,

    0U, // QUP0 SE1 (I2C2 shared)
    1U, // QUP0 SE2 (TFA9873 audio)
    2U, // QUP1 SE1 (IC10 NFC)
    3U, // QUP1 SE5 (SP14 FT3680 touch)
    4U, // QUP0 SE5 (UARD debug UART)
    5U, // QUP0 SE7 (UAR8 BT UART)
    0x00A98000ULL,
    6U,
    (1U << 13),
    "gcc_qupv3_wrap1_s6_clk",

    19200000ULL,
    600000000ULL,
    300000000ULL,
    48000000U,
    8U,
    32U,
    12U,
    8U,
    kSm7325PepRates,

    5U,
    kSm7325PepConsumers,
};

inline constexpr const QupSocProfile* kQupSocProfiles[] = {
    &kSocProfileSm7325,
};

inline constexpr size_t kQupSocProfileCount = sizeof(kQupSocProfiles) / sizeof(kQupSocProfiles[0]);

inline constexpr const QupSocProfile* FindSocProfile(uint32_t socId) noexcept {
    if (socId == kQupSocUnknown) {
        return nullptr;
    }
    for (size_t i = 0; i < kQupSocProfileCount; ++i) {
        if (kQupSocProfiles[i]->socId == socId) {
            return kQupSocProfiles[i];
        }
    }
    return nullptr;
}

inline constexpr const QupSocProfile& kActiveQupSocProfile = kSocProfileSm7325;

} // namespace qup
