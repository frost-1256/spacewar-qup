// SPDX-License-Identifier: MIT
#pragma once
#include "pep_diag.h"
inline void printPower(HANDLE h) {
    PowerPair p{};
    DWORD got;
    if (!DeviceIoControl(h, QUP_POWER_INFO, nullptr, 0, &p, sizeof(p), &got, nullptr) || got != sizeof(p)) {
        printf("power unavailable %lu\n", GetLastError());
        return;
    }
    for (unsigned i = 0; i < 2; i++) {
        auto &s = p.w[i];
        printf("QUP%u pep_found=%u pep_registered=%u pep_status=%08X aeob_bytes=%u pofx_registered=%u pofx_status=%08X wrapper_d0=%u "
               "lease_active=%u lease_count=%u lease_status=%08X\n",
               i, s.pep_found, s.pep_registered, s.pep_status, s.aeob_bytes, s.pofx_registered, s.pofx_status, s.wrapper_d0, s.lease_active,
               s.lease_count, s.lease_status);
    }
}
