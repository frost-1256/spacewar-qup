// SPDX-License-Identifier: MIT
#pragma once
#include "pep_aeob.hxx"
#include "pep_diag.h"
namespace pep {
constexpr U unavailable = 0xc00000a3u, invalid = 0xc000000du;
template <class Provider> U install(Node id, PowerInfo &s, Provider &p, uint8_t *buf, U size) {
    if (s.pep_registered)
        return 0;
    s.aeob_bytes = build(id, buf, size);
    if (!s.aeob_bytes)
        return s.pep_status = invalid;
    s.pep_status = p.find();
    s.pep_found = !s.pep_status;
    if (s.pep_found) {
        s.pep_status = p.submit(buf);
        p.close();
    }
    s.pep_registered = !s.pep_status;
    return s.pep_status;
}
// PoFxStartDevicePowerManagement implicitly idles every component with
// no explicit active reference. Never issue unmatched PoFxIdleComponent calls.
template<class Call> void startOnce(bool &started, Call start) {
    if (!started) {
        started = true;
        start();
    }
}
template <class Call> bool activate(PowerInfo &s, bool powered, Call call) {
    if (!powered || !s.pofx_registered)
        return false;
    if (!s.f0_active) {
        call();
        s.f0_active = 1;
    }
    return true;
}
template <class Call> void deactivate(PowerInfo &s, Call call) {
    if (s.f0_active) {
        s.f0_active = 0;
        call();
    }
}
template <class Call> bool select(PowerInfo &s, U hz, Call call) {
    U idx = uartIndex(hz);
    s.pstate_idx = idx;
    if (!s.f0_active || idx >= 8 || rates[idx] != hz) {
        s.pstate_status = invalid;
        return false;
    }
    U in[] = {0, idx}, out[3] = {};
    s.pstate_status = call(in, out);
    if (!s.pstate_status && (out[0] != 3 || out[1] || out[2] != idx))
        s.pstate_status = unavailable;
    return !s.pstate_status;
}
#ifdef _KERNEL_MODE
struct Interface {
    INTERFACE base;
    NTSTATUS (*publish)(void *);
};
static_assert(sizeof(Interface) == 0x28 && offsetof(Interface, publish) == 0x20);
struct Provider {
    WDFDEVICE dev;
    WDFIOTARGET target;
    void close() {
        if (target) {
            WdfObjectDelete(target);
            target = nullptr;
        }
    }
    U find() {
        constexpr GUID iid = {0x55beca03, 0xba2c, 0x4fbc, {0x9e, 0xfc, 0xee, 0x8e, 0xca, 0x56, 0xf0, 0xc7}};
        PWSTR list = nullptr;
        auto st = IoGetDeviceInterfaces(&iid, nullptr, 0, &list);
        if (!NT_SUCCESS(st))
            return U(st);
        if (!*list)
            st = STATUS_DEVICE_NOT_READY;
        else {
            UNICODE_STRING name;
            RtlInitUnicodeString(&name, list);
            WDF_IO_TARGET_OPEN_PARAMS op;
            WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&op, &name, FILE_READ_ATTRIBUTES);
            op.ShareAccess = FILE_SHARE_READ | FILE_SHARE_WRITE;
            st = WdfIoTargetCreate(dev, WDF_NO_OBJECT_ATTRIBUTES, &target);
            if (NT_SUCCESS(st))
                st = WdfIoTargetOpen(target, &op);
        }
        ExFreePool(list);
        if (!NT_SUCCESS(st))
            close();
        return U(st);
    }
    U submit(uint8_t *b) {
        constexpr GUID query = {0xa0e1dd36, 0xdfb9, 0x4c0e, {0xbb, 0xaa, 0x78, 0xf0, 0x74, 0x6b, 0xe1, 0x81}};
        Interface i{};
        auto st = WdfIoTargetQueryForInterface(target, &query, &i.base, sizeof(i), 1, nullptr);
        if (!NT_SUCCESS(st))
            return U(st);
        if (i.base.Size != sizeof(i) || i.base.Version != 1 || !i.publish || !i.base.InterfaceDereference)
            st = STATUS_INVALID_DEVICE_REQUEST;
        else
            st = i.publish(b);
        if (i.base.InterfaceDereference)
            i.base.InterfaceDereference(i.base.Context);
        return U(st);
    }
};
inline NTSTATUS registerNode(WDFDEVICE dev, Node id, PowerInfo &s) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL)
        return STATUS_INVALID_DEVICE_STATE;
    if (s.pep_registered)
        return STATUS_SUCCESS;
    auto buf = static_cast<uint8_t *>(ExAllocatePool2(POOL_FLAG_NON_PAGED, 4096, 'boeA'));
    if (!buf)
        return STATUS_INSUFFICIENT_RESOURCES;
    Provider p{dev, nullptr};
    auto result = install(id, s, p, buf, 4096);
    ExFreePool(buf);
    return result ? (NT_SUCCESS(NTSTATUS(result)) ? STATUS_DEVICE_NOT_READY : NTSTATUS(result))
                  : STATUS_SUCCESS;
}
#endif
} // namespace pep
