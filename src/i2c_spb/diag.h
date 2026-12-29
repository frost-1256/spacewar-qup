// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#define SPB_DIAG_NAME L"\\Device\\EpiI2cSpbDiag"
#define SPB_DIAG_LINK L"\\DosDevices\\EpiI2cSpbDiag"
#define SPB_INFO CTL_CODE(FILE_DEVICE_UNKNOWN,0x940,METHOD_BUFFERED,FILE_READ_ACCESS)
#define SPB_TEST CTL_CODE(FILE_DEVICE_UNKNOWN,0x941,METHOD_BUFFERED,FILE_READ_ACCESS|FILE_WRITE_ACCESS)
struct SpbStats {
    uint64_t irq_count, ok, nack, err, timeout;
    uint32_t present, online, slot, gsi, avg_us, max_us, vote2, cbcr, cmd, dfs, targets, quarantined;
};
struct SpbInfo { SpbStats bus[2]; uint32_t version[4]; };
struct SpbProbe {
    uint64_t before, after;
    uint32_t address, value, result;
};
struct SpbTest { uint32_t slot, count; SpbProbe probe[2]; };
