// SPDX-License-Identifier: MIT
// Serialized, cross-driver VOTE2 ownership. PASSIVE_LEVEL only.
// A zero-filled kernel section lives until the last participating device is removed.
// Interlocked operations apply to normal shared RAM, never ARM device memory.
#pragma once
#include "../src/core/geni_i2c.hxx"
#ifdef _KERNEL_MODE
#error Historical vote simulation must never be compiled into a driver
#endif
namespace geni {
// Caller serializes both the bookkeeping and the VOTE2 read/modify/write.
struct Votes {
    U owned, refs[32];
    U acquire(U current, U mask) {
        for (U i = 0; i < 32; i++) {
            U bit = 1u << i;
            if ((mask & bit) && !refs[i]++ && !(current & bit))
                owned |= bit; // only the first holder establishes ownership
        }
        return current | mask;
    }
    U release(U current, U mask) {
        for (U i = 0; i < 32; i++) {
            U bit = 1u << i;
            if ((mask & bit) && refs[i] && !--refs[i]) {
                current &= ~(owned & bit);
                owned &= ~bit;
            }
        }
        return current;
    }
};
} // namespace geni
namespace qup {
// Preserve the v1 shared-section layout. Both clients run the same bounded protocol.
struct VoteShared {
    volatile int32_t busy;
    geni::Votes bits;
};
template<class Wait> struct VoteOps {
    VoteShared *shared;
    bool lock() {
        const uint64_t start = Wait::now();
        for (unsigned i = 0; i < 500 && Wait::now() - start < 50000; ++i) {
            if (Wait::enter(shared->busy))
                return true;
            Wait::pause(); // no critical region is held while sleeping
        }
        return false;
    }
    geni::U required() const {
        geni::U mask = 0;
        for (unsigned i = 0; i < 32; ++i)
            if (shared->bits.refs[i])
                mask |= 1u << i;
        return mask;
    }
    // True means a reference was recorded/removed. Validate the hardware separately:
    // an external VOTE2 writer can drop a bit immediately after any readback.
    template <class Page> bool change(Page &page, geni::U mask, bool add) {
        if (!lock())
            return false;
        auto &bits = shared->bits;
        auto current = page.read(8);
        auto next = add ? bits.acquire(current, mask) : bits.release(current, mask);
        // A nonparticipating GCC writer may have dropped a peer's live bits.
        // Repair every outstanding reference, without claiming external votes.
        next |= required();
        // First drop the SE. Never gate a wrapper in a write whose snapshot
        // still shows a live branch, including the final falling edge.
        auto drop = current & ~next & 0x003c03c0u;
        if ((current | next) & 0x3fc00u)
            next |= 0x3c0u;
        if ((current | next) & 0x3fc00000u)
            next |= 0x003c0000u;
        if (next != current)
            page.write(8, next);
        auto observed = page.read(8);
        if (observed & 0x3fc00u) drop &= ~0x3c0u;
        if (observed & 0x3fc00000u) drop &= ~0x003c0000u;
        if (observed & drop) {
            page.write(8, observed & ~drop);
            (void)page.read(8);
        }
        Wait::leave(shared->busy);
        return true;
    }
    template <class Page> bool reassert(Page &page, geni::U mask) {
        if (!lock())
            return false;
        auto current = page.read(8);
        mask |= required();
        if ((current & mask) != mask) {
            page.write(8, current | mask);
        }
        bool ok = (page.read(8) & mask) == mask;
        Wait::leave(shared->busy);
        return ok;
    }
};
static_assert(sizeof(VoteShared) == 136, "v1 shared vote layout");
} // namespace qup
