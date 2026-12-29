// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
#define QUP_POWER_INFO CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9a1, METHOD_BUFFERED, FILE_READ_ACCESS)
struct PowerInfo {
    uint32_t pep_found, pep_registered, pep_status, aeob_bytes;
    uint32_t wrapper_d0, lease_active, lease_count, lease_status;
    uint32_t pofx_registered, pofx_status, f0_active, pstate_idx, pstate_status;
};
struct PowerPair {
    PowerInfo w[2];
};
