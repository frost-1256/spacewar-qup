// SPDX-License-Identifier: MIT
#pragma once
#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <initguid.h>
#include <devpkey.h>
#include "i2c_kmdf.hxx"
#include "gpi_ring.hxx"
#include "epigpi_if.h"
namespace spi {
using i2chw::Guard;
using i2chw::Pace;
using i2chw::Page;
struct Resources {
    PCM_PARTIAL_RESOURCE_DESCRIPTOR r[2], t[2];
    static bool matchesInstance(WDFDEVICE dev, PCWSTR expected) {
        WDF_DEVICE_PROPERTY_DATA prop;
        WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &DEVPKEY_Device_InstanceId);
        WCHAR id[128] = {};
        ULONG bytes = 0;
        DEVPROPTYPE type = 0;
        if (!NT_SUCCESS(WdfDeviceQueryPropertyEx(dev, &prop, sizeof(id), id, &bytes, &type)) ||
            type != DEVPROP_TYPE_STRING || bytes < 2 || bytes > sizeof(id) || id[bytes / 2 - 1] ||
            _wcsicmp(id, expected))
            return false;
        return true;
    }
    static bool matches(WDFDEVICE dev, bool g) {
        return matchesInstance(dev, g ? L"ACPI\\QCOM0A88\\1" : L"ACPI\\QCOM0A0E\\E");
    }
    static bool matchesQgp0(WDFDEVICE dev) {
        return matchesInstance(dev, L"ACPI\\QCOM0A88\\0");
    }
    bool check(WDFDEVICE dev, WDFCMRESLIST raw, WDFCMRESLIST translated, bool g) {
        if (!matches(dev, g)) return false;
        A base = 0;
        U size = 0;
        for (ULONG j = 0; j < WdfCmResourceListGetCount(translated); j++) {
            auto x = WdfCmResourceListGetDescriptor(raw, j),
                 y = WdfCmResourceListGetDescriptor(translated, j);
            if (!x || !y)
                return false;
            if (y->Type == CmResourceTypeMemory) {
                if (size)
                    return false;
                base = y->u.Memory.Start.QuadPart;
                size = y->u.Memory.Length;
            }
            if (y->Type == CmResourceTypeInterrupt) {
                U k = x->u.Interrupt.Vector - (g ? 311u : 390u);
                if (x->Type != CmResourceTypeInterrupt || k > U(g) || r[k])
                    return false;
                r[k] = x;
                t[k] = y;
            }
        }
        return r[0] && (!g || r[1]) && resource(g, base, size, r[0]->u.Interrupt.Vector);
    }
    NTSTATUS irq(WDFDEVICE dev, U k, PFN_WDF_INTERRUPT_ISR isr, PFN_WDF_INTERRUPT_DPC dpc, WDFINTERRUPT *h) {
        WDF_INTERRUPT_CONFIG c;
        WDF_INTERRUPT_CONFIG_INIT(&c, isr, dpc);
        c.InterruptRaw = r[k];
        c.InterruptTranslated = t[k];
        c.AutomaticSerialization = FALSE;
        return WdfInterruptCreate(dev, &c, WDF_NO_OBJECT_ATTRIBUTES, h);
    }
};
struct Power {
    qup::VotePage vote;
    pep::Bank wrapper;
    HANDLE wakeHandle;
    bool leased;
    Page gcc, core;
    bool held, wrapperOnly;
    bool open() { return wrapper.open() && vote.map() && gcc.map(0x118000) && core.map(0x123000); }
    bool alive() {
        U m = gcc.read(4), s = gcc.read(8);
        return held && qup::wrapperReady(vote, core, 1, wrapperOnly ? 0x3c0000 : 0x83c0000) && (!(m >> 31) || (m & 2)) &&
               (!(s >> 31) || (s & 2)) &&
               !((core.read(0x138) | core.read(0x140)) >> 31) &&
               (wrapperOnly || (!(gcc.read(0x5fc) >> 31) && !(gcc.read(0x600) & 0x80000001u)));
    }
    bool acquire(bool wrapperOnlyRequest = false) {
        wrapperOnly = wrapperOnlyRequest;
        if (!leased) leased = wrapper.acquire(1, wakeHandle);
        if (!leased) return false;
        held = true;
        for (U j = 0; j < 1000; j++) {
            if (alive())
                return true;
            gcc.stall();
        }
        return false;
    }
    void drop() {
        held = false;
        if (leased) {
            wrapper.release(1, wakeHandle);
            leased = false;
        }
    }
    void close() {
        drop();
        vote.close();
        gcc.close();
        core.close();
        wrapper.close();
    }
};
} // namespace spi
