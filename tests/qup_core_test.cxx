// SPDX-License-Identifier: MIT
// Host unit tests for qup_geni_core.hxx (Stage 0A/0B safety gates, RCG2/DFS decoder, allowlist, packing).

#include <stdio.h>
#include <stdlib.h>

#include "../src/core/qup_geni_core.hxx"
#include "../src/epiqup_probe_ioctl.h"

namespace {

int g_checks = 0;
int g_fails = 0;

void Check(bool cond, const char* expr, int line) {
    ++g_checks;
    if (!cond) {
        ++g_fails;
        fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    }
}

#define CHECK(x) Check((x), #x, __LINE__)

void TestAllowlist() {
    CHECK(qup::kSeCount == 6U);
    CHECK(qup::FindSe(0U) != nullptr && qup::FindSe(0U)->se_phys == 0x00984000ULL && qup::FindSe(0U)->shared == 1U);
    CHECK(qup::FindSe(1U) != nullptr && qup::FindSe(1U)->se_phys == 0x00988000ULL && qup::FindSe(1U)->shared == 0U);
    CHECK(qup::FindSe(2U) != nullptr && qup::FindSe(2U)->se_phys == 0x00A84000ULL);
    CHECK(qup::FindSe(3U) != nullptr && qup::FindSe(3U)->se_phys == 0x00A94000ULL);
    CHECK(qup::FindSe(4U) != nullptr && qup::FindSe(4U)->se_phys == 0x00994000ULL);
    CHECK(qup::FindSe(5U) != nullptr && qup::FindSe(5U)->se_phys == 0x0099C000ULL);
    CHECK(qup::FindSe(6U) == nullptr);
    CHECK(qup::FindSe(99U) == nullptr);

    // Goodix fingerprint (1.6 @ 0x00A98000) and disabled SEs must NEVER be allowed.
    CHECK(!qup::IsAllowedSePhys(0x00A98000ULL));
    CHECK(!qup::IsAllowedSePhys(0x00980000ULL)); // 0.0
    CHECK(!qup::IsAllowedSePhys(0x0098C000ULL)); // 0.3
    CHECK(!qup::IsAllowedSePhys(0x00A80000ULL)); // 1.0
    CHECK(!qup::IsAllowedSePhys(0x00A88000ULL)); // 1.2

    // Verify conservative vote masks match QUPV3_GENI_I2C_SPEC.md §8
    CHECK(qup::kAllowlistedSes[0].vote_mask == 0x00000BC0U); // 0.1
    CHECK(qup::kAllowlistedSes[1].vote_mask == 0x000013C0U); // 0.2
    CHECK(qup::kAllowlistedSes[2].vote_mask == 0x00BC0000U); // 1.1
    CHECK(qup::kAllowlistedSes[3].vote_mask == 0x083C0000U); // 1.5
    CHECK(qup::kAllowlistedSes[4].vote_mask == 0x000083C0U); // 0.5
    CHECK(qup::kAllowlistedSes[5].vote_mask == 0x000203C0U); // 0.7
}

void TestRcgAndDfsDecoder() {
    // 19.2 MHz XO: CFG=0x0001
    CHECK(qup::DecodeRcgConfigHz(0x0001U, 0U, 0U) == 19200000ULL);
    // 32 MHz GPLL0 even (300 MHz) 8/75: CFG=0x2601, M=0x0008, N=0xFFBC (~67)
    CHECK(qup::DecodeRcgConfigHz(0x2601U, 0x0008U, 0xFFBCU) == 32000000ULL);
    // 100 MHz GPLL0 main (600 MHz) /6: CFG=0x010B
    CHECK(qup::DecodeRcgConfigHz(0x010BU, 0U, 0U) == 100000000ULL);
    // 48 MHz SPI: GPLL0 even 4/25: CFG=0x2601, M=0x0004, N=0xFFEA (~21)
    CHECK(qup::DecodeRcgConfigHz(0x2601U, 0x0004U, 0xFFEAU) == 48000000ULL);
    // 7.3728 MHz UART (115200): CFG=0x2601, M=0x0180 (384), N=0xC476 (~(15625-384))
    CHECK(qup::DecodeRcgConfigHz(0x2601U, 0x0180U, 0xC476U) == 7372800ULL);
    // 51.2 MHz UART (3.2 Mbps): CFG=0x2601, M=0x0040 (64), N=0xFEC8 (~(375-64))
    CHECK(qup::DecodeRcgConfigHz(0x2601U, 0x0040U, 0xFEC8U) == 51200000ULL);
    // 102.4 MHz UART (3.2 Mbps @32x): CFG=0x2601, M=0x0080 (128), N=0xFF08 (~(375-128))
    CHECK(qup::DecodeRcgConfigHz(0x2601U, 0x0080U, 0xFF08U) == 102400000ULL);

    // DFS active selects dfs_cfg/m/n over base cfg/m/n
    qup::SeRcgSample s{};
    s.cfg = 0x0001U; // 19.2 MHz base
    s.dfs_status = 0U;
    CHECK(qup::DecodeSeRateHz(s) == 19200000ULL);
    s.dfs_status = (3U << 1U) | 1U; // DFS enabled, level 3
    s.dfs_cfg = 0x2601U;
    s.dfs_m = 0x0004U;
    s.dfs_n = 0xFFEAU;
    CHECK(qup::DecodeSeRateHz(s) == 48000000ULL);
}

void TestStage0AGates() {
    const auto& d02 = qup::kAllowlistedSes[1]; // 0.2 (mask 0x13C0)
    const qup::WrapperCbcrSample w_on{ 0x00000001U, 0x00000001U, 0x00000001U, 0x00000001U };
    const qup::SeRcgSample se_on{ 0x00000001U, 0x00000000U, 0x00000001U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };

    // Clean pass
    uint32_t f = qup::EvaluateStage0AGates(d02, 0x13C0U, 0x13C0U, w_on, w_on, se_on, se_on);
    CHECK(f == qup::kGateOk);
    CHECK(qup::Stage0BAllowed(f, false));

    // Missing SE vote bit -> hard fail
    f = qup::EvaluateStage0AGates(d02, 0x03C0U, 0x03C0U, w_on, w_on, se_on, se_on);
    CHECK((f & qup::kGateVoteMissing) != 0U);
    CHECK(!qup::Stage0BAllowed(f, true));

    // AHB CLK_OFF with HWCG=1 -> blocked unless allow_hwcg_ahb=true
    qup::WrapperCbcrSample w_hwcg = w_on;
    w_hwcg.m_ahb = 0x80000002U;
    f = qup::EvaluateStage0AGates(d02, 0x13C0U, 0x13C0U, w_hwcg, w_hwcg, se_on, se_on);
    CHECK(f == qup::kGateWrapperAhbHwcgOff);
    CHECK(!qup::Stage0BAllowed(f, false));
    CHECK(qup::Stage0BAllowed(f, true));

    // AHB CLK_OFF with HWCG=0 -> hard fail even with allow_hwcg_ahb=true
    qup::WrapperCbcrSample w_off = w_on;
    w_off.s_ahb = 0x80000000U;
    f = qup::EvaluateStage0AGates(d02, 0x13C0U, 0x13C0U, w_off, w_off, se_on, se_on);
    CHECK((f & qup::kGateWrapperAhbOff) != 0U);
    CHECK(!qup::Stage0BAllowed(f, true));

    // SE CLK_OFF -> hard fail
    qup::SeRcgSample se_off = se_on;
    se_off.se_cbcr = 0x80000000U;
    f = qup::EvaluateStage0AGates(d02, 0x13C0U, 0x13C0U, w_on, w_on, se_off, se_off);
    CHECK((f & qup::kGateSeClkOff) != 0U);
    CHECK(!qup::Stage0BAllowed(f, true));

    // ROOT_OFF -> hard fail
    qup::SeRcgSample root_off = se_on;
    root_off.cmd = 0x80000000U;
    f = qup::EvaluateStage0AGates(d02, 0x13C0U, 0x13C0U, w_on, w_on, root_off, root_off);
    CHECK((f & qup::kGateRootOff) != 0U);
    CHECK(!qup::Stage0BAllowed(f, true));

    // Unstable sample -> hard fail
    f = qup::EvaluateStage0AGates(d02, 0x13C0U, 0x03C0U, w_on, w_on, se_on, se_on);
    CHECK((f & qup::kGateUnstable) != 0U);
    CHECK(!qup::Stage0BAllowed(f, true));
}

void TestPackingAndDecoders() {
    // Spec §5: 4x8 MSB-first packing -> CFG0=0x7F8FE, CFG1=0xFFEFE
    CHECK(qup::kPacking4x8MsbCfg0 == 0x0007F8FEU);
    CHECK(qup::kPacking4x8MsbCfg1 == 0x000FFEFEU);

    // FW rev & HW param decoders
    CHECK(qup::DecodeProtocol(0x00000321U) == qup::kProtoI2c);
    CHECK(qup::DecodeFwMajor(0x00000321U) == 2U);
    CHECK(qup::DecodeFwMinor(0x00000321U) == 1U);
    CHECK(qup::DecodeFifoDepth((16U << 16U) | (32U << 24U)) == 16U);
    CHECK(qup::DecodeFifoWidth((16U << 16U) | (32U << 24U)) == 32U);

    // Struct packing sanity
    CHECK(sizeof(EPIQUP_STAGE0B_IN) == 16U);
    CHECK(sizeof(EPIQUP_STAGE0B_OUT) == 64U);
}

} // namespace

int main() {
    TestAllowlist();
    TestRcgAndDfsDecoder();
    TestStage0AGates();
    TestPackingAndDecoders();
    printf("qup_core_test: %d checks, %d failed\n", g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
