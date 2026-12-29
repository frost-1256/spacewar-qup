// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
namespace qup {
// Only qcpep owns VOTE2. The observer has no write API or writable mapping.
template<class Vote, class Core>
bool wrapperReady(Vote &vote, Core &core, uint32_t wrapper, uint32_t mask) {
    if (wrapper > 1 || !mask) return false;
    const auto bits = vote.read(8);
    return bits != ~0u && (bits & mask) == mask &&
           !(core.read(wrapper ? 0x144 : 0x00c) & 0x80000001u);
}
#ifdef _KERNEL_MODE
class VotePage {
    PULONG base;
public:
    bool map() {
        PHYSICAL_ADDRESS pa{};
        pa.QuadPart = 0x152000;
        base = static_cast<PULONG>(MmMapIoSpaceEx(pa, PAGE_SIZE, PAGE_READONLY | PAGE_NOCACHE));
        return base != nullptr;
    }
    uint32_t read(uint32_t off) const { return READ_REGISTER_ULONG(base + off / 4); }
    void close() {
        if (base) MmUnmapIoSpace(base, PAGE_SIZE);
        base = nullptr;
    }
    void write(uint32_t, uint32_t) = delete;
};
#endif
} // namespace qup
