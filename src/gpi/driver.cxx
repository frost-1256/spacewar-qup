// SPDX-License-Identifier: MIT
// Independent QUP1 GPI provider based on reverse engineering.
#include "../core/spi_kmdf.hxx"
namespace {
using namespace spi;
struct Window {
    PULONG base;
    U read(U o) { return READ_REGISTER_ULONG(base + o / 4); }
    void write(U o, U v) { WRITE_REGISTER_ULONG(base + o / 4, v); }
    void pause() { KeStallExecutionProcessor(2); }
    void fence() { KeMemoryBarrier(); }
};
struct Dev {
    bool passive;
    Power power;
    Window w[2];
    WDFINTERRUPT irq[2];
    U slot;
    Engine e;
    WDFDMAENABLER dma;
    WDFCOMMONBUFFER buf[5];
    A addr[5];
    void *va[5];
    volatile LONG64 count;
    volatile LONG active, error, accessible;
    KEVENT event;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Dev, get)
BOOLEAN isr(WDFINTERRUPT irq, ULONG) {
    auto &d = *get(WdfInterruptGetDevice(irq));
    if (!d.accessible || irq != d.irq[d.slot] || !d.power.alive())
        return FALSE;
    if (!d.active) {
        U k = irq == d.irq[0] ? 0 : 1;
        if (k != d.slot)
            return FALSE;
        mask(d.w[k]);
        return TRUE;
    }
    auto &i = d.w[d.slot];
    U v = i.read(0x3080);
    if (!v)
        return FALSE;
    if (v & 8)
        i.write(0x30c0, 1);
    if (v & ~8u) {
        mask(i);
        InterlockedExchange(&d.error, 1);
    }
    InterlockedIncrement64(&d.count);
    WdfInterruptQueueDpcForIsr(irq);
    return TRUE;
}
void wake(WDFINTERRUPT irq, WDFOBJECT) { KeSetEvent(&get(WdfInterruptGetDevice(irq))->event, 0, FALSE); }
NTSTATUS enter(WDFDEVICE dev, WDF_POWER_DEVICE_STATE) {
    auto &d = *get(dev);
    if (d.passive)
        return STATUS_SUCCESS;
    auto &p = d.power;
    if (d.e.quarantine)
        return STATUS_DEVICE_HARDWARE_ERROR;
    if (!p.acquire(true)) {
        p.drop();
        return STATUS_DEVICE_NOT_READY;
    }
    d.slot = selectSlot(d.w);
    for (U k = 0; k < 2; k++) {
        auto &i = d.w[k];
        if (!available(i)) {
            // A foreign slot must already be silent before GIC connection.
            if (i.read(0x3088)) {
                p.drop();
                return STATUS_DEVICE_BUSY;
            }
            continue;
        }
        mask(i);
    }
    p.drop();
    return d.slot < 2 ? STATUS_SUCCESS : STATUS_DEVICE_BUSY;
}
NTSTATUS transfer(Dev &d, Packet &x, WDFREQUEST req) {
    auto &e = d.e;
    Plan plan{};
    if (e.quarantine)
        return STATUS_DEVICE_HARDWARE_ERROR;
    bool seq = (x.sequence & 1u) != 0;
    U dfsIdx = (x.sequence >> 8) & 0xFu;
    if (!plan.build(x.hz, x.tx, x.rx, seq, d.addr[3], d.addr[4], dfsIdx) || (x.tx && !x.out) ||
        (x.rx && !x.in))
        return STATUS_INVALID_PARAMETER;
    auto &p = d.power;
    if (!p.acquire()) {
        p.drop();
        return STATUS_DEVICE_NOT_READY;
    }
    auto &i = d.w[d.slot];
    if (x.tx)
        RtlCopyMemory(d.va[3], x.out, x.tx);
    NTSTATUS st = STATUS_IO_DEVICE_ERROR;
    if (!available(i)) {
        p.drop();
        return STATUS_DEVICE_BUSY;
    }
    InterlockedExchange(&d.accessible, 1);
    const auto baseline = d.count;
    if (e.start(i)) {
        KeClearEvent(&d.event);
        d.error = 0;
        InterlockedExchange(&d.active, 1);
        mask(i, 1);
        auto end = Pace::now() + 20000 + ((A(x.tx) + x.rx) * divider(x.hz)) / 6;
        if (e.submit(i, plan))
            while (!d.error) {
                if (WdfRequestIsCanceled(req) || (x.origin && x.origin->Cancel)) {
                    st = STATUS_CANCELLED;
                    break;
                }
                if (Pace::now() > end) {
                    st = STATUS_IO_TIMEOUT;
                    break;
                }
                LARGE_INTEGER delay;
                delay.QuadPart = -10000;
                KeWaitForSingleObject(&d.event, Executive, KernelMode, FALSE, &delay);
                if (!p.alive()) {
                    e.quarantine = true;
                    break;
                }
                if (!e.drain(i))
                    break;
                if (!e.need && d.count != baseline) {
                    st = STATUS_SUCCESS;
                    break;
                }
            }
    }
    auto irq = d.irq[d.slot];
    WdfInterruptAcquireLock(irq);
    if (p.alive())
        mask(i);
    else
        e.quarantine = true;
    InterlockedExchange(&d.active, 0);
    InterlockedExchange(&d.accessible, 0);
    WdfInterruptReleaseLock(irq);
    if (e.quarantine || !e.stop(i)) {
        // Keep DMA storage referenced until reset. Never recycle a possible live mapping,
        // but always drop the QUP power lease so I2C10 D0->D3 withdraw never deadlocks.
        for (auto b : d.buf)
            WdfObjectReference(b);
        WdfObjectReference(d.dma);
        p.drop();
        return STATUS_DEVICE_HARDWARE_ERROR;
    }
    if (d.error)
        st = STATUS_IO_DEVICE_ERROR;
    if (NT_SUCCESS(st) && x.rx) {
        KeMemoryBarrier();
        RtlCopyMemory(x.in, d.va[4], x.rx);
    }
    p.drop();
    return st;
}
void internal(WDFQUEUE q, WDFREQUEST r, size_t, size_t, ULONG code) {
    auto &d = *get(WdfIoQueueGetDevice(q));
    Packet *x = nullptr;
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    if (code == GPI_SUBMIT && WdfRequestGetRequestorMode(r) == KernelMode &&
        NT_SUCCESS(WdfRequestRetrieveInputBuffer(r, sizeof(Packet), (void **)&x, nullptr)) &&
        x->version == 1) {
        st = (x->tx || x->rx) ? transfer(d, *x, r) : STATUS_SUCCESS;
        x->stats.slot = d.slot;
        x->stats.gsi = qup::kActiveQupSocProfile.wrappers[1].gpi_irq0 + d.slot;
        x->stats.gpi_irq = d.count;
        x->stats.quarantined = d.e.quarantine;
    }
    WdfRequestCompleteWithInformation(r, st, NT_SUCCESS(st) ? sizeof(Packet) : 0);
}
NTSTATUS release(WDFDEVICE dev, WDFCMRESLIST) {
    auto &d = *get(dev);
    if (d.passive)
        return STATUS_SUCCESS;
    if (d.e.quarantine)
        return STATUS_DEVICE_HARDWARE_ERROR;
    for (auto &irq : d.irq) {
        if (irq)
            WdfObjectDelete(irq);
        irq = nullptr;
    }
    for (auto &w : d.w) {
        if (w.base)
            MmUnmapIoSpace(w.base, qup::kActiveQupSocProfile.wrappers[1].gpi_channel_size);
        w.base = nullptr;
    }
    d.power.close();
    return STATUS_SUCCESS;
}
NTSTATUS prepare(WDFDEVICE dev, WDFCMRESLIST raw, WDFCMRESLIST tr) {
    auto &d = *get(dev);
    if (d.passive)
        return STATUS_SUCCESS;
    Resources rs{};
    if (!rs.check(dev, raw, tr, true))
        return STATUS_NOT_SUPPORTED;
    if (!d.power.open())
        return STATUS_INSUFFICIENT_RESOURCES;
    const auto &w1 = qup::kActiveQupSocProfile.wrappers[1];
    for (U k = 0; k < 2; k++) {
        PHYSICAL_ADDRESS a;
        a.QuadPart = w1.gpi_channel_base_pa + w1.gpi_channel_size * k;
        d.w[k].base = (PULONG)MmMapIoSpaceEx(a, w1.gpi_channel_size, PAGE_READWRITE | PAGE_NOCACHE);
        if (!d.w[k].base)
            return STATUS_INSUFFICIENT_RESOURCES;
        auto st = rs.irq(dev, k, isr, wake, &d.irq[k]);
        if (!NT_SUCCESS(st))
            return st;
    }
    return STATUS_SUCCESS;
}
NTSTATUS add(WDFDRIVER, PWDFDEVICE_INIT init) {
    WdfDeviceInitSetExclusive(init, TRUE);
    WDF_PNPPOWER_EVENT_CALLBACKS c;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&c);
    c.EvtDevicePrepareHardware = prepare;
    c.EvtDeviceReleaseHardware = release;
    c.EvtDeviceD0Entry = enter;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &c);
    WDF_OBJECT_ATTRIBUTES a;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&a, Dev);
    a.ExecutionLevel = WdfExecutionLevelPassive;
    WDFDEVICE dev;
    auto st = WdfDeviceCreate(&init, &a, &dev);
    if (!NT_SUCCESS(st))
        return st;
    auto &d = *get(dev);
    // QGP0 has no work. QGP1 reconnects interrupts and reselects its slot on entry.
    WDF_DEVICE_POWER_POLICY_IDLE_SETTINGS idle;
    WDF_DEVICE_POWER_POLICY_IDLE_SETTINGS_INIT(&idle, IdleCannotWakeFromS0);
    idle.DxState = PowerDeviceD3;
    idle.IdleTimeout = 1000;
    st = WdfDeviceAssignS0IdleSettings(dev, &idle);
    if (!NT_SUCCESS(st))
        return st;
    if (Resources::matchesQgp0(dev)) {
        // DSDT I2C2 (_UID=2) lists \_SB.QGP0 in _DEP. Keep QGP0 started as a
        // strictly passive zero-MMIO / zero-IRQ / zero-DMA ACPI dependency stub
        // so Windows enumerates I2C2 while QGP0 hardware remains untouched.
        d.passive = true;
        return STATUS_SUCCESS;
    }
    KeInitializeEvent(&d.event, SynchronizationEvent, FALSE);
    WDF_DMA_ENABLER_CONFIG cfg;
    WDF_DMA_ENABLER_CONFIG_INIT(&cfg, WdfDmaProfileScatterGather64Duplex, 8192);
    cfg.WdmDmaVersionOverride = 3;
    st = WdfDmaEnablerCreate(dev, &cfg, WDF_NO_OBJECT_ATTRIBUTES, &d.dma);
    if (!NT_SUCCESS(st))
        return st;
    for (U j = 0; j < 5; j++) {
        WDF_COMMON_BUFFER_CONFIG b;
        WDF_COMMON_BUFFER_CONFIG_INIT(&b, 511);
        st = WdfCommonBufferCreateWithConfig(d.dma, j < 3 ? 512 : 8192, &b, WDF_NO_OBJECT_ATTRIBUTES,
                                             &d.buf[j]);
        if (!NT_SUCCESS(st))
            return st;
        d.addr[j] = WdfCommonBufferGetAlignedLogicalAddress(d.buf[j]).QuadPart;
        d.va[j] = WdfCommonBufferGetAlignedVirtualAddress(d.buf[j]);
        if (!d.addr[j] || (d.addr[j] & 511) || !d.va[j])
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (j < 3)
            (j == 2 ? d.e.ev : d.e.ch[j]) = {static_cast<Entry *>(d.va[j]), d.addr[j], 0};
    }
    WDF_IO_QUEUE_CONFIG queue;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&queue, WdfIoQueueDispatchSequential);
    queue.PowerManaged = WdfTrue;
    queue.EvtIoInternalDeviceControl = internal;
    st = WdfIoQueueCreate(dev, &queue, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    return NT_SUCCESS(st) ? WdfDeviceCreateDeviceInterface(dev, &GUID_EPIGPI_QUP1_V1, nullptr) : st;
}
} // namespace
extern "C" DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT o, PUNICODE_STRING p) {
    WDF_DRIVER_CONFIG c;
    WDF_DRIVER_CONFIG_INIT(&c, add);
    return WdfDriverCreate(o, p, WDF_NO_OBJECT_ATTRIBUTES, &c, WDF_NO_HANDLE);
}
