// SPDX-License-Identifier: MIT
#pragma once
#include "pep_client.hxx"
#define EPII2CSPB_DIAG_NT_NAME L"\\Device\\EpiI2cSpbDiag"
#ifdef _KERNEL_MODE
#define EPII2CSPB_LEASE_ACQUIRE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9a2, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define EPII2CSPB_LEASE_RELEASE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x9a3, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
namespace pep {
// One D0 lease gate per wrapper owner. The top bit admits fast-path users in D0;
// low bits count outstanding leases. Revoking admission and taking a reference
// are mutually exclusive CAS operations. When D0 is released during S0 idle
// (online == 0), consumers wake the owner via EPII2CSPB_LEASE_ACQUIRE, which
// acquires WdfDeviceStopIdle(dev, TRUE) at PASSIVE_LEVEL (or FALSE at higher IRQL)
// and releases it via WdfDeviceResumeIdle(dev) on EPII2CSPB_LEASE_RELEASE.
constexpr U online = 0x40000000;
inline bool eligible(const PowerInfo &s) {
    return s.pep_registered && s.pofx_registered && !s.pep_status && !s.pofx_status;
}
// Zero-initialized file context. Caller serializes these transitions, but
// drops the lock between reserve and commit while the controller wakes.
template<class T> struct FileLeases {
    T *held[2];
    bool pending[2], closed;
    bool reserve(U w) {
        if (closed || pending[w] || held[w]) return false;
        pending[w] = true;
        return true;
    }
    bool commit(U w, T *device) {
        pending[w] = false;
        if (closed) return false;
        held[w] = device;
        return true;
    }
    T *take(U w) {
        auto *device = held[w];
        held[w] = nullptr;
        return device;
    }
};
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
// Host-testable owner/consumer D0/D3 lease coordinator.
// publish() never pins D0; only active consumer leases hold StopIdle/ResumeIdle.
template <class Atomic, class Ops> struct LeaseCycle {
    Access<Atomic> access;
    Ops &ops;
    bool published = false;
    bool publish(U w, const PowerInfo &info) {
        if (!access.shared || access.shared->version != 1 || w >= 2)
            return false;
        auto &s = access.shared->slot[w];
        if (!eligible(info) || Atomic::load(s.gate))
            return false;
        s.info = info;
        Atomic::store(s.gate, online);
        published = true;
        return true;
    }
    bool withdraw(U w) {
        if (!published)
            return true;
        if (!access.shared || w >= 2)
            return false;
        auto &g = access.shared->slot[w].gate;
        Atomic::andNot(g, online);
        if (!ops.waitZero(g))
            return false;
        published = false;
        return true;
    }
    // Consumer-side acquire at PASSIVE_LEVEL ALWAYS pins StopIdle via wakeAcquire
    // so the wrapper cannot enter D0->D3 withdraw() while a nested consumer
    // (e.g. EpiSpi -> EpiGpi) holds a lease and tries to wake the wrapper.
    // Non-passive callers keep the non-blocking fast-path gate check only.
    bool acquireOrWake(U w, bool passive, bool &wokeOut) {
        wokeOut = false;
        if (!access.shared || access.shared->version != 1 || w >= 2)
            return false;
        if (passive) {
            if (!ops.wakeAcquire(w))
                return false;
            wokeOut = true;
            return true;
        }
        return access.acquire(w);
    }
    void releaseToken(U w, bool woke) {
        if (woke)
            ops.wakeRelease(w);
        else
            access.release(w);
    }
    // Provider-side wake acquire: StopIdle first (never under owner gate), then take fast gate ref.
    bool providerAcquire(U w, bool passive) {
        if (!access.shared || access.shared->version != 1 || w >= 2 || ops.isRemoving(w))
            return false;
        int rc = ops.stopIdle(w, passive);
        if (rc < 0)
            return false;
        if (rc > 0) { // STATUS_PENDING at elevated IRQL
            ops.resumeIdle(w);
            return false;
        }
        if (!access.acquire(w)) {
            ops.resumeIdle(w);
            return false;
        }
        return true;
    }
    void providerRelease(U w) {
        access.release(w);
        ops.resumeIdle(w);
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
    static void store(volatile int32_t &v, U val) { InterlockedExchange(ptr(v), LONG(val)); }
    static void andNot(volatile int32_t &v, U mask) { InterlockedAnd(ptr(v), LONG(~mask)); }
};
struct Bank : Access<Atomic> {
    bool published;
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

    // Publish D0 availability without holding WdfDeviceStopIdle so S0 idle can park
    // the wrapper in D3. Consumers acquire StopIdle on wake or hold a gate token in D0.
    NTSTATUS publish(U w, PowerInfo &info) {
        if (!shared || shared->version != 1 || w >= 2)
            return STATUS_DEVICE_NOT_READY;
        auto &s = shared->slot[w];
        if (!eligible(info) || Atomic::load(s.gate))
            return STATUS_DEVICE_BUSY;
        s.info = info;
        Atomic::store(s.gate, online);
        published = true;
        return STATUS_SUCCESS;
    }
    NTSTATUS withdraw(U w) {
        if (!published)
            return STATUS_SUCCESS;
        if (!shared || w >= 2)
            return STATUS_DEVICE_NOT_READY;
        auto &g = shared->slot[w].gate;
        Atomic::andNot(g, online);
        LARGE_INTEGER delay;
        delay.QuadPart = -10000;
        auto until = KeQueryInterruptTime() + 160000000ull;
        while (Atomic::load(g)) {
            if (KeQueryInterruptTime() >= until)
                return STATUS_IO_TIMEOUT;
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
        published = false;
        return STATUS_SUCCESS;
    }
    static NTSTATUS sendLeaseIoctl(PDEVICE_OBJECT devObj, PFILE_OBJECT fo, ULONG code, U w) {
        KEVENT event;
        KeInitializeEvent(&event, NotificationEvent, FALSE);
        IO_STATUS_BLOCK iosb{};
        U payload = w;
        PIRP irp = IoBuildDeviceIoControlRequest(code, devObj, &payload, sizeof(payload), nullptr, 0, TRUE,
                                                 &event, &iosb);
        if (!irp)
            return STATUS_INSUFFICIENT_RESOURCES;
        IoGetNextIrpStackLocation(irp)->FileObject = fo;
        NTSTATUS st = IoCallDriver(devObj, irp);
        if (st == STATUS_PENDING) {
            KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, nullptr);
            st = iosb.Status;
        }
        return st;
    }
    static bool wakeAcquire(U w, HANDLE &wakeHandle) {
        wakeHandle = nullptr;
        UNICODE_STRING name = RTL_CONSTANT_STRING(EPII2CSPB_DIAG_NT_NAME);
        OBJECT_ATTRIBUTES attr;
        InitializeObjectAttributes(&attr, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        IO_STATUS_BLOCK iosb{};
        HANDLE h = nullptr;
        NTSTATUS st = ZwCreateFile(&h, GENERIC_READ | GENERIC_WRITE, &attr, &iosb, nullptr,
                                   FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
                                   FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, nullptr, 0);
        if (!NT_SUCCESS(st))
            return false;
        PFILE_OBJECT fo = nullptr;
        st = ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, reinterpret_cast<PVOID *>(&fo),
                                       nullptr);
        if (NT_SUCCESS(st)) {
            st = sendLeaseIoctl(IoGetRelatedDeviceObject(fo), fo, EPII2CSPB_LEASE_ACQUIRE, w);
            ObDereferenceObject(fo);
        }
        if (!NT_SUCCESS(st)) {
            ZwClose(h);
            return false;
        }
        wakeHandle = h;
        return true;
    }
    static void wakeRelease(U w, HANDLE wakeHandle) {
        if (KeGetCurrentIrql() != PASSIVE_LEVEL)
            return;
        PFILE_OBJECT fo = nullptr;
        if (NT_SUCCESS(ObReferenceObjectByHandle(wakeHandle, 0, *IoFileObjectType, KernelMode,
                                                 reinterpret_cast<PVOID *>(&fo), nullptr))) {
            (void)sendLeaseIoctl(IoGetRelatedDeviceObject(fo), fo, EPII2CSPB_LEASE_RELEASE, w);
            ObDereferenceObject(fo);
        }
        ZwClose(wakeHandle);
    }
    bool acquire(U w, HANDLE &wakeHandle) {
        wakeHandle = nullptr;
        if (!shared || shared->version != 1 || w >= 2)
            return false;
        if (KeGetCurrentIrql() == PASSIVE_LEVEL)
            return wakeAcquire(w, wakeHandle);
        return Access<Atomic>::acquire(w);
    }
    void release(U w, HANDLE &wakeHandle) {
        if (wakeHandle) {
            HANDLE h = wakeHandle;
            wakeHandle = nullptr;
            wakeRelease(w, h);
            return;
        }
        Access<Atomic>::release(w);
    }
};
struct Token {
    Bank &bank;
    U wrapper;
    HANDLE wakeHandle;
    bool held;
    Token(Bank &b, U w) : bank(b), wrapper(w), wakeHandle(nullptr), held(b.acquire(w, wakeHandle)) {}
    ~Token() {
        if (held)
            bank.release(wrapper, wakeHandle);
    }
    Token(const Token &) = delete;
};
#endif
} // namespace pep
