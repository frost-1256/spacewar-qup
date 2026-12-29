// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#define SPI_INFO CTL_CODE(FILE_DEVICE_UNKNOWN, 0x982, METHOD_BUFFERED, FILE_READ_ACCESS)
enum SpiFailStage : uint32_t {
    SPI_FAIL_NONE          = 0,
    SPI_FAIL_POFX_HANDLE   = 1,
    SPI_FAIL_PERF_REGISTER = 2,
    SPI_FAIL_PERF_STATE    = 3,
    SPI_FAIL_POWER_CLOCK   = 4,
    SPI_FAIL_CLOCK_RATE    = 5,
    SPI_FAIL_SE_IDENTITY   = 6,
    SPI_FAIL_QUARANTINED   = 7,
};
// Preserved v1 ABI for EpiGpi <-> EpiSpi internal IOCTL Packet compatibility.
struct GpiStats {
    uint64_t gpi_irq, se_irq, duplex_ok, seq_ok, write_ok, read_ok, errors, timeouts;
    uint32_t slot, gsi, avg_us, max_us, vote2, cbcr, cmd, dfs, gpi_bound, targets, quarantined;
};
static_assert(sizeof(GpiStats) == 112);
struct SpiStats {
    uint64_t gpi_irq, se_irq, duplex_ok, seq_ok, write_ok, read_ok, errors, timeouts;
    uint32_t slot, gsi, avg_us, max_us, vote2, cbcr, cmd, dfs, gpi_bound, targets, quarantined;
    uint32_t pep_found, pep_registered, pep_status, aeob_bytes;
    uint32_t pofx_registered, pofx_status, perf_status;
    uint32_t online, fail_stage, admit_flags;
    uint32_t cfg, m, n, d, resolved_hz;
    uint32_t perf_count, perf_idx, perf_hz;
    uint32_t perf_rates[8];
};
#ifdef _KERNEL_MODE
inline constexpr GUID GUID_EPIGPI_QUP1_V1 = {
    0x90539423, 0x771c, 0x451b, {0xab, 0x63, 0x7e, 0x13, 0x21, 0x17, 0x13, 0x28}};
#define GPI_SUBMIT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x981, METHOD_BUFFERED, FILE_ANY_ACCESS)
// Synchronous internal IOCTL. The open target holds the exclusive lease.
struct Packet {
    uint32_t version, hz, tx, rx, sequence;
    uint8_t *out, *in;
    PIRP origin;
    GpiStats stats;
};
#endif
