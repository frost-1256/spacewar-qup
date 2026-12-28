// SPDX-License-Identifier: MIT
// Shared IOCTL contract for EpiQupProbe (read-only Stage 0A / Stage 0B).
// Strictly read-only, strictly allowlisted — ZERO arbitrary MMIO access, ZERO writes.

#pragma once

#include <stdint.h>

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#endif

#define EPIQUP_PROBE_DEVICE_NAME   L"\\Device\\EpiQupProbe"
#define EPIQUP_PROBE_DOS_NAME      L"\\DosDevices\\EpiQupProbe"
#define EPIQUP_PROBE_USER_PATH     L"\\\\.\\EpiQupProbe"

#define EPIQUP_PROBE_ABI_VERSION   1U
#define EPIQUP_PROBE_SE_COUNT      6U

#define FILE_DEVICE_EPIQUP_PROBE   0x8026U

// Stage 0A: Strictly read-only GCC votes, CBCRs, RCG/DFS, and TLMM pin states.
// NEVER maps or touches any QUP SE MMIO register.
#define IOCTL_EPIQUP_STAGE0A_SNAPSHOT \
    CTL_CODE(FILE_DEVICE_EPIQUP_PROBE, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS)

// Stage 0B: Single allowlisted SE read-only probe (+0x68, +0x64, and optional FIFO regs).
// Internally re-evaluates all Stage 0A GCC gates and refuses SE MMIO if any gate fails.
#define IOCTL_EPIQUP_STAGE0B_SE_PROBE \
    CTL_CODE(FILE_DEVICE_EPIQUP_PROBE, 0x802, METHOD_BUFFERED, FILE_READ_ACCESS)

// Stage 0B-1: Temporarily votes a single SE's GCC mask in 0x00152008, checks CBCR/CMD
// wake-up, and restores added bits. ZERO QUP SE MMIO reads.
#define IOCTL_EPIQUP_STAGE0B_VOTE_TEST \
    CTL_CODE(FILE_DEVICE_EPIQUP_PROBE, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define EPIQUP_FLAG_CONFIRM_READ      0x00000001U
#define EPIQUP_FLAG_ALLOW_HWCG_AHB    0x00000002U
#define EPIQUP_FLAG_ALLOW_SHARED      0x00000004U
#define EPIQUP_FLAG_TEMP_VOTE         0x00000008U

#pragma pack(push, 8)

typedef struct _EPIQUP_WRAPPER_SNAPSHOT {
    uint32_t m_ahb_s1;
    uint32_t s_ahb_s1;
    uint32_t core_s1;
    uint32_t core_2x_s1;
    uint32_t m_ahb_s2;
    uint32_t s_ahb_s2;
    uint32_t core_s2;
    uint32_t core_2x_s2;
} EPIQUP_WRAPPER_SNAPSHOT;

typedef struct _EPIQUP_SE_GCC_SNAPSHOT {
    uint32_t slot;
    uint32_t wrapper;
    uint32_t local_se;
    uint32_t global_se;
    uint32_t vote_mask;
    uint32_t gate_flags;
    uint32_t se_cbcr_s1;
    uint32_t se_cbcr_s2;
    uint32_t cmd_s1;
    uint32_t cmd_s2;
    uint32_t cfg_s1;
    uint32_t cfg_s2;
    uint32_t m_reg;
    uint32_t n_reg;
    uint32_t d_reg;
    uint32_t dfs_status_s1;
    uint32_t dfs_status_s2;
    uint32_t dfs_cfg;
    uint32_t dfs_m;
    uint32_t dfs_n;
    uint64_t decoded_rate_hz;
    uint32_t pin_count;
    uint32_t pin_nums[4];
    uint32_t pin_ctl[4];
    uint32_t pin_io[4];
} EPIQUP_SE_GCC_SNAPSHOT;

typedef struct _EPIQUP_STAGE0A_OUT {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t vote2_s1;      // GCC + 0x52008 sample 1
    uint32_t vote2_s2;      // GCC + 0x52008 sample 2
    uint32_t vote1_s1;      // GCC + 0x52000 sample 1
    uint32_t vote1_s2;      // GCC + 0x52000 sample 2
    EPIQUP_WRAPPER_SNAPSHOT wrappers[2];
    EPIQUP_SE_GCC_SNAPSHOT  ses[EPIQUP_PROBE_SE_COUNT];
} EPIQUP_STAGE0A_OUT;

typedef struct _EPIQUP_STAGE0B_IN {
    uint32_t abi_version;
    uint32_t se_slot;       // 0..5 allowlisted only
    uint32_t flags;         // EPIQUP_FLAG_*
    uint32_t reserved;
} EPIQUP_STAGE0B_IN;

typedef struct _EPIQUP_STAGE0B_OUT {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t se_slot;
    uint32_t gate_flags;
    uint32_t se_mmio_read_done;    // 0 if blocked by gate, 1 if +68/+64 read
    uint32_t fifo_regs_read_done;  // 1 if +64==0 & proto!=0 and extended regs read
    uint32_t geni_fw_revision_ro;  // +0x068
    uint32_t geni_if_fifo_disable; // +0x064
    uint32_t geni_fw_s_revision;   // +0x06C
    uint32_t geni_status;          // +0x040
    uint32_t se_hw_param_0;        // +0xE24
    uint32_t se_hw_param_1;        // +0xE28
    uint32_t se_dma_mode_en;       // +0x258
    uint32_t geni_ios;             // +0x908
    uint32_t vote2_before;
    uint32_t vote2_after;
} EPIQUP_STAGE0B_OUT;

typedef struct _EPIQUP_VOTE_TEST_OUT {
    uint32_t abi_version;
    uint32_t struct_size;
    uint32_t se_slot;
    uint32_t vote_mask;
    uint32_t vote2_before;
    uint32_t vote2_added;
    uint32_t vote2_during;
    uint32_t vote2_after;
    uint32_t polls_taken;
    uint32_t gate_flags_during;
    uint32_t m_ahb_during;
    uint32_t s_ahb_during;
    uint32_t core_during;
    uint32_t core_2x_during;
    uint32_t se_cbcr_during;
    uint32_t cmd_during;
    uint32_t cfg_during;
    uint32_t dfs_status_during;
    uint64_t decoded_rate_hz;
} EPIQUP_VOTE_TEST_OUT;

#pragma pack(pop)
