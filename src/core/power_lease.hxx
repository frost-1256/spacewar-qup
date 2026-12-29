// SPDX-License-Identifier: MIT
#pragma once
#include "pep_client.hxx"
namespace pep {
// One D0 pin per owner. The top bit admits users, low bits count outstanding leases.
// Revoking admission and taking a reference are mutually exclusive CAS operations.
constexpr U online = 0x40000000;
inline bool eligible(const PowerInfo &s) {
    return s.pep_registered && s.pofx_registered && !s.pep_status && !s.pofx_status;
}
struct Slot {
    volatile int32_t gate, count;
    PowerInfo info;
};
struct Shared {
    volatile int32_t version;
    Slot slot[2];
};
template <class Atomic> struct Access {
    Shared *shared;
    bool acquire(U w) {
        if (!shared || shared->version != 1 || w >= 2)
            return false;
        auto &s = shared->slot[w];
        for (U n = 0; n < 128; n++) {
            U old = Atomic::load(s.gate);
            if (!(old & online) || old >= 0x7fffffffu)
                return false;
            if (Atomic::cas(s.gate, old, old + 1)) {
                // Older owners used the same layout but never registered PoFx.
                if (!eligible(s.info)) {
                    Atomic::add(s.gate, -1);
                    return false;
                }
                Atomic::add(s.count, 1);
                return true;
            }
        }
        return false;
    }
    void release(U w) { Atomic::add(shared->slot[w].gate, -1); }
    void snapshot(U w, PowerInfo &out) {
        out = {};
        out.lease_status = unavailable;
        if (!shared || w >= 2)
            return;
        auto &s = shared->slot[w];
        if (acquire(w)) {
            out = s.info;
            out.wrapper_d0 = 1;
            out.lease_status = 0;
            out.lease_active = (Atomic::load(s.gate) & ~online) - 1;
            Atomic::add(s.count, -1);
            release(w);
        }
        out.lease_count = Atomic::load(s.count);
    }
};
#ifdef _KERNEL_MODE
struct Atomic {
    static LONG *ptr(volatile int32_t &v) { return reinterpret_cast<LONG *>(const_cast<int32_t *>(&v)); }
    static U load(volatile int32_t &v) { return U(InterlockedCompareExchange(ptr(v), 0, 0)); }
    static bool cas(volatile int32_t &v, U a, U b) {
        return U(InterlockedCompareExchange(ptr(v), LONG(b), LONG(a))) == a;
    }
    static void add(volatile int32_t &v, int n) { InterlockedExchangeAdd(ptr(v), n); }
};
struct Bank : Access<Atomic> {
    bool pinned;
    HANDLE handle;
    bool open() {
        UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\Device\\EpiQupPowerLease_v1");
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
        shared = static_cast<Shared *>(view);
        auto old = InterlockedCompareExchange(Atomic::ptr(shared->version), 1, 0);
        if (old && old != 1) {
            close();
            return false;
        }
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

    NTSTATUS publish(WDFDEVICE dev, U w, PowerInfo &info) {
        auto &s = shared->slot[w];
        if (!eligible(info) || Atomic::load(s.gate))
            return STATUS_DEVICE_BUSY;
        auto st = WdfDeviceStopIdle(dev, FALSE);
        if (!NT_SUCCESS(st))
            return st;
        pinned = true;
        s.info = info;
        InterlockedExchange(Atomic::ptr(s.gate), online);
        return STATUS_SUCCESS;
    }
    NTSTATUS withdraw(WDFDEVICE dev, U w) {
        if (!pinned)
            return STATUS_SUCCESS;
        auto &g = shared->slot[w].gate;
        InterlockedAnd(Atomic::ptr(g), LONG(~online));
        LARGE_INTEGER delay;
        delay.QuadPart = -10000;
        auto until = KeQueryInterruptTime() + 160000000ull;
        while (Atomic::load(g)) {
            if (KeQueryInterruptTime() >= until)
                return STATUS_IO_TIMEOUT;
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
        pinned = false;
        WdfDeviceResumeIdle(dev);
        return STATUS_SUCCESS;
    }
};
struct Token {
    Bank &bank;
    U wrapper;
    bool held;
    Token(Bank &b, U w) : bank(b), wrapper(w), held(b.acquire(w)) {}
    ~Token() {
        if (held)
            bank.release(wrapper);
    }
    Token(const Token &) = delete;
};
#endif
} // namespace pep
