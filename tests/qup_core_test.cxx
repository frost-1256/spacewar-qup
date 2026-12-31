// SPDX-License-Identifier: MIT
// Host unit tests for qup_geni_core.hxx (Stage 0A/0B safety gates, RCG2/DFS decoder, allowlist, packing).

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/core/qup_soc_profile.hxx"
#include "../src/core/qup_geni_core.hxx"
#include "../src/core/geni_i2c_irq.hxx"
#include "../src/core/geni_spi_gpi.hxx"
#include "../src/core/pep_aeob.hxx"
#include "../src/epiqup_probe_ioctl.h"

static_assert(qup::kActiveQupSocProfile.socId == qup::kQupSocSm7325);
static_assert(qup::FindSocProfile(qup::kQupSocSm7325) == &qup::kSocProfileSm7325);
static_assert(qup::FindSocProfile(qup::kQupSocUnknown) == nullptr);
static_assert(qup::FindSocProfile(9999U) == nullptr);
static_assert(qup::kQupSocProfileCount >= 1);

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

void TestSocProfile() {
    CHECK(qup::FindSocProfile(0U) == nullptr);
    CHECK(qup::FindSocProfile(474U) == nullptr);
    CHECK(qup::FindSocProfile(476U) == nullptr);
    const qup::QupSocProfile* p = qup::FindSocProfile(475U);
    CHECK(p != nullptr);
    CHECK(p == &qup::kSocProfileSm7325);
    CHECK(p == &qup::kActiveQupSocProfile);
    CHECK(p->referenceOnly == 0U);
    CHECK(!strcmp(p->socName, "SM7325"));

    // Bases & VOTE2 read-only guard
    CHECK(p->gccBase == 0x00100000ULL && qup::kGccBase == p->gccBase);
    CHECK(p->tlmmBase == 0x0F100000ULL && qup::kTlmmBase == p->tlmmBase);
    CHECK(p->gccCoresPagePa == 0x00123000ULL);
    CHECK(p->seRegionSize == 0x00004000U && p->pageSize == 0x00001000U);
    CHECK(p->gccVote1Off == 0x00052000U && p->gccVote2Off == 0x00052008U);
    CHECK(p->gccVote2PagePa == 0x00152000ULL && p->gccVote2Pa == 0x00152008ULL);
    CHECK(p->gccVote2ByteOff == 0x00000008U);
    uint32_t voteUnion = 0U;
    for (uint32_t i = 0U; i < p->seCount; ++i) voteUnion |= p->ses[i].vote_mask;
    CHECK(p->gccVote2AllTargetsMask == voteUnion);
    CHECK(p->gccVote2AllTargetsMask == 0x08BE9BC0U);

    // Wrappers & GPI
    CHECK(p->wrapperCount == 2U);
    CHECK(p->wrappers[0].wrapper_base == 0x009C0000ULL && p->wrappers[0].ahb_page_off == 0x00017000U);
    CHECK(p->wrappers[0].gcc.vote_mask == 0x000003C0U && p->wrappers[0].core_rcg_off_in_core_page == 0x00CU);
    CHECK(p->wrappers[1].wrapper_base == 0x00AC0000ULL && p->wrappers[1].ahb_page_off == 0x00018000U);
    CHECK(p->wrappers[1].gcc.vote_mask == 0x003C0000U && p->wrappers[1].core_rcg_off_in_core_page == 0x144U);
    CHECK(p->wrappers[1].gpi_base_pa == 0x00A04000U && p->wrappers[1].gpi_region_size == 0x00050000U);
    CHECK(p->wrappers[1].gpi_channel_base_pa == 0x00A10000U && p->wrappers[1].gpi_channel_size == 0x00004000U);
    CHECK(p->wrappers[1].gpi_irq0 == 311U && p->wrappers[1].gpi_irq1 == 312U);
    CHECK(!wcscmp(p->wrappers[0].qgp_instance_id, L"ACPI\\QCOM0A88\\0"));
    CHECK(!wcscmp(p->wrappers[1].qgp_instance_id, L"ACPI\\QCOM0A88\\1"));

    // Board SE roles & UDFPS exclusion
    CHECK(p->seCount == 6U);
    CHECK(p->sharedI2cSeSlot == 0U && p->ses[p->sharedI2cSeSlot].se_phys == 0x00984000ULL);
    CHECK(p->audioI2cSeSlot == 1U && p->ses[p->audioI2cSeSlot].se_phys == 0x00988000ULL);
    CHECK(p->nfcI2cSeSlot == 2U && p->ses[p->nfcI2cSeSlot].se_phys == 0x00A84000ULL);
    CHECK(p->touchSpiSeSlot == 3U && p->ses[p->touchSpiSeSlot].se_phys == 0x00A94000ULL);
    CHECK(p->debugUartSeSlot == 4U && p->ses[p->debugUartSeSlot].se_phys == 0x00994000ULL);
    CHECK(p->btUartSeSlot == 5U && p->ses[p->btUartSeSlot].se_phys == 0x0099C000ULL);
    CHECK(p->udfpsSePhys == 0x00A98000ULL && p->udfpsLocalSe == 6U && p->udfpsVote1Mask == (1U << 13));
    CHECK(!qup::IsAllowedSePhys(p->udfpsSePhys));
    CHECK(!strcmp(p->udfpsClkName, "gcc_qupv3_wrap1_s6_clk"));

    // Clock / DFS / PEP table & wired helpers
    CHECK(p->parentBiTcxoHz == 19200000ULL && p->parentGpll0MainHz == 600000000ULL && p->parentGpll0EvenHz == 300000000ULL);
    CHECK(p->spiClockHz == 48000000U && spi::kSpiClockHz == p->spiClockHz);
    CHECK(p->maxDfsLevels == 8U && p->maxPerfStates == 32U && spi::kMaxPerfStates == p->maxPerfStates);
    CHECK(p->pepRateCount == 12U && p->pepUartSafeRateCount == 8U && p->pepConsumerCount == 5U);
    CHECK(pep::rates[0] == 7372800U && pep::rates[7] == 96000000U && pep::rates[11] == 128000000U);
    CHECK(spbfifo::slot(0x984000, 634) == 0 && spbfifo::slot(0xA84000, 386) == 2 && spbfifo::slot(0xA98000, 390) == -1);
    CHECK(spi::resource(true, 0xA04000, 0x50000, 311) && spi::resource(false, 0xA94000, 0x4000, 390));
    CHECK(!spi::resource(false, 0xA98000, 0x4000, 390));
    CHECK(!wcscmp(p->pepConsumers[0].instance_id, L"ACPI\\QCOM0A10\\2"));
    CHECK(!wcscmp(p->pepConsumers[1].instance_id, L"ACPI\\QCOM0A10\\A"));
    CHECK(!wcscmp(p->pepConsumers[2].instance_id, L"ACPI\\QCOM0A16\\6"));
    CHECK(!wcscmp(p->pepConsumers[3].instance_id, L"ACPI\\QCOM0A16\\8"));
    CHECK(!wcscmp(p->pepConsumers[4].instance_id, L"ACPI\\QCOM0A0E\\E"));
}

int main() {
    TestSocProfile();
    TestAllowlist();
    TestRcgAndDfsDecoder();
    TestStage0AGates();
    TestPackingAndDecoders();
    printf("qup_core_test: %d checks, %d failed\n", g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
