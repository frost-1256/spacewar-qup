// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
namespace qup {
// One naturally aligned CAS per global SE. Ownership can span different
// PASSIVE_LEVEL callbacks. No thread-affine critical region or MMIO atomics.
struct BusShared { volatile int32_t owner[16]; };
static_assert(sizeof(BusShared) == 64, "bus lock v1");
template<class Wait> struct BusOps {
    BusShared *shared;
    bool acquire(unsigned se, int32_t token) {
        if (!shared || se >= 16 || !token)
            return false;
        auto start = Wait::now();
        for (unsigned n = 0; n < 1000 && Wait::now() - start < 100000; ++n) {
            if (Wait::cas(shared->owner[se], 0, token))
                return true;
            Wait::pause();
        }
        return false;
    }
    bool release(unsigned se, int32_t token) {
        return shared && se < 16 && token && Wait::cas(shared->owner[se], token, 0);
    }
};
#ifdef _KERNEL_MODE
struct BusWait {
    static uint64_t now() { return KeQueryInterruptTime() / 10; }
    static bool cas(volatile int32_t &value, int32_t from, int32_t to) {
        return InterlockedCompareExchange(reinterpret_cast<volatile LONG *>(&value), to, from) == from;
    }
    static void pause() {
        LARGE_INTEGER delay;
        delay.QuadPart = -1000;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
};
struct BusLock : BusOps<BusWait> {
    HANDLE handle;
    bool open() {
        UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\EpiQupBusLock_v1");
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
        shared = static_cast<BusShared *>(view);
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
