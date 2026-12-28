// SPDX-License-Identifier: MIT
// epiqup-probe.exe - CLI for read-only QUPv3 Stage 0A (GCC + TLMM) and Stage 0B (gated single-SE).

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#include "../core/qup_geni_core.hxx"
#include "../epiqup_probe_ioctl.h"

namespace {

const char* ProtoName(uint32_t proto) {
    switch (proto) {
    case qup::kProtoNone: return "NONE";
    case qup::kProtoSpi:  return "SPI";
    case qup::kProtoUart: return "UART";
    case qup::kProtoI2c:  return "I2C";
    default:              return "OTHER";
    }
}

void PrintGateFlags(uint32_t f) {
    if (f == 0U) {
        printf("PASS");
        return;
    }
    bool first = true;
    auto add = [&](uint32_t bit, const char* s) {
        if ((f & bit) != 0U) {
            printf("%s%s", first ? "" : "|", s);
            first = false;
        }
    };
    add(qup::kGateVoteMissing, "VOTE_MISS");
    add(qup::kGateWrapperCoreOff, "CORE_OFF");
    add(qup::kGateWrapperAhbOff, "AHB_OFF");
    add(qup::kGateWrapperAhbHwcgOff, "AHB_HWCG_OFF");
    add(qup::kGateSeClkOff, "SE_CLK_OFF");
    add(qup::kGateRootOff, "ROOT_OFF");
    add(qup::kGateRcgUpdatePending, "RCG_UPD");
    add(qup::kGateUnstable, "UNSTABLE");
}

void PrintCbcr(const char* label, uint32_t v1, uint32_t v2) {
    printf("  %-10s 0x%08X%s  CLK_OFF=%u HWCG=%u EN=%u\n",
           label, v2, (v1 != v2) ? " (!UNSTABLE)" : "",
           (v2 >> 31U) & 1U, (v2 >> 1U) & 1U, v2 & 1U);
}

int RunStage0A(HANDLE h) {
    EPIQUP_STAGE0A_OUT out{};
    DWORD returned = 0;
    if (!DeviceIoControl(h, IOCTL_EPIQUP_STAGE0A_SNAPSHOT, nullptr, 0, &out, sizeof(out), &returned, nullptr)) {
        printf("IOCTL_EPIQUP_STAGE0A_SNAPSHOT failed: GetLastError=%lu\n", GetLastError());
        return 1;
    }

    printf("=== Stage 0A: GCC Vote / CBCR / RCG / DFS / TLMM Snapshot (ZERO SE MMIO reads) ===\n");
    printf("GCC VOTE2 (0x00152008): s1=0x%08X  s2=0x%08X %s\n",
           out.vote2_s1, out.vote2_s2, (out.vote2_s1 == out.vote2_s2) ? "[STABLE]" : "[CHANGED]");
    printf("GCC VOTE1 (0x00152000): s1=0x%08X  s2=0x%08X (Goodix bit13=%u)\n",
           out.vote1_s1, out.vote1_s2, (out.vote1_s2 >> 13U) & 1U);

    for (uint32_t w = 0U; w < 2U; ++w) {
        const auto& ws = out.wrappers[w];
        printf("\nQUP%u Wrapper CBCRs (vote_mask=0x%08X, present=0x%08X):\n",
               w, qup::kWrappers[w].vote_mask, out.vote2_s2 & qup::kWrappers[w].vote_mask);
        PrintCbcr("m-ahb", ws.m_ahb_s1, ws.m_ahb_s2);
        PrintCbcr("s-ahb", ws.s_ahb_s1, ws.s_ahb_s2);
        PrintCbcr("core", ws.core_s1, ws.core_s2);
        PrintCbcr("core-2x", ws.core_2x_s1, ws.core_2x_s2);
    }

    printf("\nAllowlisted 6 Serial Engines:\n");
    for (uint32_t i = 0U; i < qup::kSeCount; ++i) {
        const auto& d = qup::kAllowlistedSes[i];
        const auto& s = out.ses[i];
        const uint32_t dfs_en = s.dfs_status_s2 & 1U;
        const uint32_t dfs_lvl = (s.dfs_status_s2 >> 1U) & 0xFU;
        printf("\n[%s] global=%u phys=0x%08llX %s\n",
               d.name, d.global_se, static_cast<unsigned long long>(d.se_phys), d.role);
        printf("  Vote mask=0x%08X  live=0x%08X  SE_bit=%u  Gate=",
               d.vote_mask, out.vote2_s2 & d.vote_mask,
               (out.vote2_s2 & d.se_vote_bit) ? 1U : 0U);
        PrintGateFlags(s.gate_flags);
        printf("\n");
        printf("  SE_CBCR=0x%08X (CLK_OFF=%u HWCG=%u)  CMD=0x%08X (ROOT_OFF=%u UPD=%u)  CFG=0x%08X\n",
               s.se_cbcr_s2, (s.se_cbcr_s2 >> 31U) & 1U, (s.se_cbcr_s2 >> 1U) & 1U,
               s.cmd_s2, (s.cmd_s2 >> 31U) & 1U, s.cmd_s2 & 1U, s.cfg_s2);
        printf("  M=0x%08X N=0x%08X D=0x%08X  DFS=0x%08X (en=%u lvl=%u cfg=0x%08X m=0x%04X n=0x%04X)\n",
               s.m_reg, s.n_reg, s.d_reg, s.dfs_status_s2, dfs_en, dfs_lvl,
               s.dfs_cfg, s.dfs_m & 0xFFFFU, s.dfs_n & 0xFFFFU);
        printf("  Decoded rate = %llu Hz (%llu.%03llu MHz)\n",
               static_cast<unsigned long long>(s.decoded_rate_hz),
               static_cast<unsigned long long>(s.decoded_rate_hz / 1000000ULL),
               static_cast<unsigned long long>((s.decoded_rate_hz % 1000000ULL) / 1000ULL));
        printf("  TLMM pins:");
        for (uint32_t p = 0U; p < s.pin_count && p < 4U; ++p) {
            const uint32_t ctl = s.pin_ctl[p];
            const uint32_t pull = ctl & 0x3U;
            const uint32_t func = (ctl >> 2U) & 0xFU;
            const uint32_t drv_ma = (((ctl >> 6U) & 0x7U) + 1U) * 2U;
            const uint32_t oe = (ctl >> 9U) & 1U;
            const uint32_t in_bit = s.pin_io[p] & 1U;
            printf(" GPIO%u[CTL=0x%03X F=%u P=%u %umA OE=%u IN=%u]",
                   s.pin_nums[p], ctl, func, pull, drv_ma, oe, in_bit);
        }
        printf("\n");
    }
    return 0;
}

int RunVoteTest(HANDLE h, const char* se_name, bool allow_hwcg_ahb, bool allow_shared) {
    uint32_t slot = 0xFFFFFFFFU;
    for (uint32_t i = 0U; i < qup::kSeCount; ++i) {
        if (strcmp(qup::kAllowlistedSes[i].name, se_name) == 0) {
            slot = i;
            break;
        }
    }
    if (slot == 0xFFFFFFFFU) {
        printf("Unknown or disallowed SE '%s'.\n", se_name);
        return 1;
    }

    EPIQUP_STAGE0B_IN in{};
    in.abi_version = EPIQUP_PROBE_ABI_VERSION;
    in.se_slot     = slot;
    in.flags       = EPIQUP_FLAG_CONFIRM_READ | EPIQUP_FLAG_TEMP_VOTE |
                     (allow_hwcg_ahb ? EPIQUP_FLAG_ALLOW_HWCG_AHB : 0U) |
                     (allow_shared ? EPIQUP_FLAG_ALLOW_SHARED : 0U);

    EPIQUP_VOTE_TEST_OUT out{};
    DWORD returned = 0;
    if (!DeviceIoControl(h, IOCTL_EPIQUP_STAGE0B_VOTE_TEST, &in, sizeof(in), &out, sizeof(out), &returned, nullptr)) {
        printf("IOCTL_EPIQUP_STAGE0B_VOTE_TEST failed: GetLastError=%lu\n", GetLastError());
        return 1;
    }

    const auto& d = qup::kAllowlistedSes[slot];
    printf("=== Stage 0B-1 Vote Test: SE %s (mask=0x%08X, ZERO SE MMIO reads) ===\n", d.name, out.vote_mask);
    printf("VOTE2: before=0x%08X  added=0x%08X  during=0x%08X  after=0x%08X  polls=%u\n",
           out.vote2_before, out.vote2_added, out.vote2_during, out.vote2_after, out.polls_taken);
    printf("Gate during: ");
    PrintGateFlags(out.gate_flags_during);
    printf("\n");
    PrintCbcr("m-ahb", out.m_ahb_during, out.m_ahb_during);
    PrintCbcr("s-ahb", out.s_ahb_during, out.s_ahb_during);
    PrintCbcr("core", out.core_during, out.core_during);
    PrintCbcr("core-2x", out.core_2x_during, out.core_2x_during);
    PrintCbcr("se_cbcr", out.se_cbcr_during, out.se_cbcr_during);
    printf("  CMD=0x%08X (ROOT_OFF=%u UPD=%u)  CFG=0x%08X  DFS=0x%08X  rate=%llu Hz\n",
           out.cmd_during, (out.cmd_during >> 31U) & 1U, out.cmd_during & 1U,
           out.cfg_during, out.dfs_status_during, static_cast<unsigned long long>(out.decoded_rate_hz));
    return 0;
}

int RunStage0B(HANDLE h, const char* se_name, bool allow_hwcg_ahb, bool allow_shared, bool temp_vote) {
    uint32_t slot = 0xFFFFFFFFU;
    for (uint32_t i = 0U; i < qup::kSeCount; ++i) {
        if (strcmp(qup::kAllowlistedSes[i].name, se_name) == 0) {
            slot = i;
            break;
        }
    }
    if (slot == 0xFFFFFFFFU) {
        printf("Unknown or disallowed SE '%s'. Allowed: 0.2, 1.1, 0.1, 1.5, 0.5, 0.7\n", se_name);
        return 1;
    }

    EPIQUP_STAGE0B_IN in{};
    in.abi_version = EPIQUP_PROBE_ABI_VERSION;
    in.se_slot     = slot;
    in.flags       = EPIQUP_FLAG_CONFIRM_READ |
                     (allow_hwcg_ahb ? EPIQUP_FLAG_ALLOW_HWCG_AHB : 0U) |
                     (allow_shared ? EPIQUP_FLAG_ALLOW_SHARED : 0U) |
                     (temp_vote ? EPIQUP_FLAG_TEMP_VOTE : 0U);

    EPIQUP_STAGE0B_OUT out{};
    DWORD returned = 0;
    if (!DeviceIoControl(h, IOCTL_EPIQUP_STAGE0B_SE_PROBE, &in, sizeof(in), &out, sizeof(out), &returned, nullptr)) {
        printf("IOCTL_EPIQUP_STAGE0B_SE_PROBE failed: GetLastError=%lu\n", GetLastError());
        return 1;
    }

    const auto& d = qup::kAllowlistedSes[slot];
    printf("=== Stage 0B: SE %s (global=%u, phys=0x%08llX, %s) ===\n",
           d.name, d.global_se, static_cast<unsigned long long>(d.se_phys), d.role);
    printf("Gate: ");
    PrintGateFlags(out.gate_flags);
    printf("  (vote2 before=0x%08X after=0x%08X)\n", out.vote2_before, out.vote2_after);

    if (out.se_mmio_read_done == 0U) {
        printf("BLOCKED BY STAGE 0A GATE — ZERO SE MMIO READS PERFORMED.\n");
        return 2;
    }

    const uint32_t proto = qup::DecodeProtocol(out.geni_fw_revision_ro);
    printf("+0x068 GENI_FW_REVISION_RO    = 0x%08X (proto=%u [%s], expected=%s, fw=%u.%u)\n",
           out.geni_fw_revision_ro, proto, ProtoName(proto), ProtoName(d.expected_proto),
           qup::DecodeFwMajor(out.geni_fw_revision_ro), qup::DecodeFwMinor(out.geni_fw_revision_ro));
    printf("+0x064 GENI_IF_FIFO_DISABLE   = 0x%08X (%s)\n",
           out.geni_if_fifo_disable,
           (out.geni_if_fifo_disable & 1U) ? "FIFO DISABLED -> GPI-DMA ONLY" : "FIFO ENABLED");

    if (out.fifo_regs_read_done != 0U) {
        printf("+0x06C GENI_FW_S_REVISION_RO  = 0x%08X\n", out.geni_fw_s_revision);
        printf("+0x040 GENI_STATUS            = 0x%08X (M_ACTIVE=%u S_ACTIVE=%u)\n",
               out.geni_status, out.geni_status & 1U, (out.geni_status >> 12U) & 1U);
        printf("+0xE24 SE_HW_PARAM_0 (TX)     = 0x%08X (depth=%u words, width=%u bits)\n",
               out.se_hw_param_0, qup::DecodeFifoDepth(out.se_hw_param_0), qup::DecodeFifoWidth(out.se_hw_param_0));
        printf("+0xE28 SE_HW_PARAM_1 (RX)     = 0x%08X (depth=%u words, width=%u bits)\n",
               out.se_hw_param_1, qup::DecodeFifoDepth(out.se_hw_param_1), qup::DecodeFifoWidth(out.se_hw_param_1));
        printf("+0x258 SE_DMA_MODE_EN         = 0x%08X\n", out.se_dma_mode_en);
        printf("+0x908 GENI_IOS               = 0x%08X (low2=0x%X)\n", out.geni_ios, out.geni_ios & 3U);
    } else {
        printf("Extended FIFO registers skipped (FIFO disabled or proto==0).\n");
    }
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        printf("Usage:\n");
        printf("  epiqup-probe stage0a\n");
        printf("  epiqup-probe votetest <0.2|1.1|0.1|1.5|0.5|0.7> [--allow-hwcg-ahb] [--allow-shared]\n");
        printf("  epiqup-probe stage0b  <0.2|1.1|0.1|1.5|0.5|0.7> [--vote] [--allow-hwcg-ahb] [--allow-shared]\n");
        return 1;
    }

    const bool need_write = (strcmp(argv[1], "votetest") == 0);
    HANDLE h = CreateFileW(EPIQUP_PROBE_USER_PATH,
                           need_write ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        printf("Failed to open %ls: GetLastError=%lu\n", EPIQUP_PROBE_USER_PATH, GetLastError());
        return 1;
    }

    int rc = 1;
    if (strcmp(argv[1], "stage0a") == 0) {
        rc = RunStage0A(h);
    } else if ((strcmp(argv[1], "votetest") == 0 || strcmp(argv[1], "stage0b") == 0) && argc >= 3) {
        bool allow_hwcg = false;
        bool allow_shared = false;
        bool temp_vote = false;
        for (int i = 3; i < argc; ++i) {
            if (strcmp(argv[i], "--allow-hwcg-ahb") == 0) allow_hwcg = true;
            if (strcmp(argv[i], "--allow-shared") == 0) allow_shared = true;
            if (strcmp(argv[i], "--vote") == 0) temp_vote = true;
        }
        if (strcmp(argv[1], "votetest") == 0) {
            rc = RunVoteTest(h, argv[2], allow_hwcg, allow_shared);
        } else {
            rc = RunStage0B(h, argv[2], allow_hwcg, allow_shared, temp_vote);
        }
    } else {
        printf("Invalid arguments.\n");
    }

    CloseHandle(h);
    return rc;
}
