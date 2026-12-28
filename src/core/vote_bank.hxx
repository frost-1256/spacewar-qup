// SPDX-License-Identifier: MIT
// Serialized, cross-driver VOTE2 ownership. PASSIVE_LEVEL only.
// A zero-filled kernel section lives until the last participating device is removed.
// Interlocked operations apply to normal shared RAM, never ARM device memory.
#pragma once
#include "geni_i2c.hxx"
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
        auto drop = current & ~next & 0x3c0u;
        if ((current | next) & 0x3fc00u)
            next |= 0x3c0u;
        if (next != current)
            page.write(8, next);
        auto observed = page.read(8);
        if (drop && !(observed & 0x3fc00u) && (observed & drop)) {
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
#ifdef _KERNEL_MODE
struct VoteWait {
    static uint64_t now() { return KeQueryInterruptTime() / 10; }
    static bool enter(volatile int32_t &busy) {
        KeEnterCriticalRegion();
        if (!InterlockedCompareExchange(reinterpret_cast<volatile LONG *>(&busy), 1, 0))
            return true;
        KeLeaveCriticalRegion();
        return false;
    }
    static void leave(volatile int32_t &busy) {
        InterlockedExchange(reinterpret_cast<volatile LONG *>(&busy), 0);
        KeLeaveCriticalRegion();
    }
    static void pause() {
        LARGE_INTEGER delay;
        delay.QuadPart = -1000;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
};
struct VoteBank : VoteOps<VoteWait> {
    HANDLE handle;
    bool open() {
        UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\EpiQupVote2_v1");
        OBJECT_ATTRIBUTES attr;
        InitializeObjectAttributes(&attr, &name, OBJ_KERNEL_HANDLE | OBJ_OPENIF | OBJ_CASE_INSENSITIVE,
                                   nullptr, nullptr);
        LARGE_INTEGER bytes;
        bytes.QuadPart = PAGE_SIZE;
        NTSTATUS s = ZwCreateSection(&handle, SECTION_MAP_READ | SECTION_MAP_WRITE, &attr, &bytes,
                                     PAGE_READWRITE, SEC_COMMIT, nullptr);
        if (!NT_SUCCESS(s))
            return false;
        PVOID object = nullptr, view = nullptr;
        s = ObReferenceObjectByHandle(handle, SECTION_MAP_READ | SECTION_MAP_WRITE, nullptr, KernelMode,
                                      &object, nullptr);
        if (NT_SUCCESS(s)) {
            SIZE_T n = PAGE_SIZE;
            s = MmMapViewInSystemSpace(object, &view, &n);
            ObDereferenceObject(object);
        }
        if (!NT_SUCCESS(s)) {
            close();
            return false;
        }
        shared = static_cast<VoteShared *>(view);
        return true;
    }
    void close() {
        if (shared)
            MmUnmapViewInSystemSpace(shared);
        if (handle)
            ZwClose(handle);
        shared = nullptr;
        handle = nullptr;
    }
};
#endif
} // namespace qup
