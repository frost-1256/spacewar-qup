// SPDX-License-Identifier: MIT
#pragma once
#include "pep_client.hxx"
namespace pep {
struct Fx {
    PowerInfo info;
    POHANDLE handle;
    volatile LONG powered, pending;
    bool started;
    Node node;
    volatile LONG optionalWhileActive;
    void (*onOptional)(void *);
    void *userCtx;
    static void active(void *, ULONG) {}
    static void idle(void *ctx, ULONG k) { PoFxCompleteIdleCondition(static_cast<Fx *>(ctx)->handle, k); }
    static void state(void *ctx, ULONG k, ULONG) { PoFxCompleteIdleState(static_cast<Fx *>(ctx)->handle, k); }
    static void required(void *ctx) {
        auto &f = *static_cast<Fx *>(ctx);
        InterlockedExchange(&f.pending, 1);
        f.report();
    }
    static void optional(void *ctx) {
        auto &f = *static_cast<Fx *>(ctx);
        if (ReadULongNoFence(reinterpret_cast<volatile ULONG *>(&f.info.f0_active))) {
            InterlockedIncrement(&f.optionalWhileActive);
            if (f.onOptional)
                f.onOptional(f.userCtx);
        }
        PoFxCompleteDevicePowerNotRequired(f.handle);
    }
    void report() {
        if (InterlockedCompareExchange(&powered, 0, 0) && InterlockedExchange(&pending, 0))
            PoFxReportDevicePoweredOn(handle);
    }
    NTSTATUS setup(WDFDEVICE dev) {
        if (!info.pep_registered) return STATUS_DEVICE_NOT_READY;
        struct Layout {
            PO_FX_DEVICE_V1 device;
            PO_FX_COMPONENT_V1 second;
        } layout{};
        static_assert(offsetof(Layout, second) ==
                      offsetof(PO_FX_DEVICE_V1, Components) + sizeof(PO_FX_COMPONENT_V1));
        auto &d = layout.device;
        d.Version = 1;
        d.ComponentCount = 2;
        d.DeviceContext = this;
        d.ComponentActiveConditionCallback = active;
        d.ComponentIdleConditionCallback = idle;
        d.ComponentIdleStateCallback = state;
        d.DevicePowerRequiredCallback = required;
        d.DevicePowerNotRequiredCallback = optional;
        PO_FX_COMPONENT_IDLE_STATE states[2][2] = {};
        for (U k = 0; k < 2; k++) {
            auto &c = k ? layout.second : d.Components[0];
            c.IdleStateCount = 2;
            c.DeepestWakeableIdleState = 1;
            c.IdleStates = states[k];
            for (auto &v : states[k])
                v.NominalPower = MAXULONG;
        }
        auto st = PoFxRegisterDevice(WdfDeviceWdmGetPhysicalDevice(dev), &d, &handle);
        info.pofx_status = U(st);
        info.pofx_registered = NT_SUCCESS(st);
        return st;
    }
    void enter() {
        InterlockedExchange(&powered, 1);
        startOnce(started, [&] { PoFxStartDevicePowerManagement(handle); });
        report();
    }
    bool acquire() {
        if (!handle || !powered || KeGetCurrentIrql() != PASSIVE_LEVEL)
            return false;
        return activate(info, powered != 0, [&] { PoFxActivateComponent(handle, 0, PO_FX_FLAG_BLOCKING); });
    }
    void release() {
        deactivate(info, [&] { PoFxIdleComponent(handle, 0, PO_FX_FLAG_BLOCKING); });
    }
    void exit() {
        release();
        InterlockedExchange(&powered, 0);
    }
    void close() {
        if (!info.pofx_registered)
            return;
        exit();
        PoFxUnregisterDevice(handle);
        handle = nullptr;
        started = false;
        pending = 0;
        info.pofx_registered = 0;
    }
    bool set(U hz) {
        return select(info, hz, [&](U *in, U *out) {
            GUID g = {0x3404daac, 0x8e2c, 0x41e4, {0x84, 0x58, 0x31, 0x58, 0xe5, 0xad, 0x44, 0x2b}};
            return U(PoFxPowerControl(handle, &g, in, 8, out, 12, nullptr));
        });
    }
};
} // namespace pep
