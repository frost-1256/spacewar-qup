// SPDX-License-Identifier: MIT
// Independent open-source SM7325 GENI I2C driver based on reverse engineering.
#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include "../core/qup_geni_core.hxx"
#include "../core/vote_bank.hxx"
using namespace geni;
namespace {
struct Page {
    PULONG p;
    bool map(uint64_t address) {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = address;
        p = (PULONG)MmMapIoSpaceEx(pa, 4096, PAGE_READWRITE | PAGE_NOCACHE);
        return p != nullptr;
    }
    void close() {
        if (p)
            MmUnmapIoSpace(p, 4096);
        p = nullptr;
    }
    U read(U offset = 0) { return READ_REGISTER_ULONG(p + (offset & 4095) / 4); }
    void write(U offset, U v) { WRITE_REGISTER_ULONG(p + (offset & 4095) / 4, v); }
};
struct Bus {
    WDFWAITLOCK lock;
    Page se, pin[2];
    bool quarantine, voted;
    uint64_t total;
    EPII2C_BUS_INFO stats;
};
struct Device {
    WDFWAITLOCK lock;
    qup::VoteBank votes;
    Page vote, cores, ahb[2];
    Bus buses[3];
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Device, context)
struct Guard {
    WDFWAITLOCK lock;
    explicit Guard(WDFWAITLOCK l) : lock(l) { WdfWaitLockAcquire(l, nullptr); }
    ~Guard() { WdfWaitLockRelease(lock); }
};
struct Pace {
    static uint64_t now() {
        ULONG64 stamp;
        return KeQueryInterruptTimePrecise(&stamp) / 10;
    }
    uint64_t since = now();
    void operator()() {
        if (now() - since < 950) {
            KeStallExecutionProcessor(2);
            return;
        }
        LARGE_INTEGER delay;
        delay.QuadPart = -1000;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
        since = now();
    }
};
struct Lease {
    Device &dev;
    Bus &bus;
    const qup::SeDescriptor &d;
    U saved[2] = {};
    bool switched = false;
    void pins() {
        for (U i = 0; i < 2; i++) {
            saved[i] = bus.pin[i].read();
            bus.pin[i].write(0, (saved[i] & ~0x3ffu) | 7);
        }
        switched = true;
        KeStallExecutionProcessor(3);
    }
    void release(bool restore) {
        if (switched && restore)
            for (U i = 0; i < 2; i++)
                bus.pin[i].write(0, saved[i]);
        Guard g(dev.lock);
        if (bus.voted && dev.votes.change(dev.vote, d.vote_mask, false))
            bus.voted = false;
    }
    bool ready() {
        const auto &wrap = qup::kWrappers[d.wrapper];
        auto &page = dev.ahb[d.wrapper];
        U m = page.read(wrap.m_ahb_cbcr), s = page.read(wrap.s_ahb_cbcr);
        return (dev.vote.read(8) & d.vote_mask) == d.vote_mask && (!(m >> 31) || (m & 2)) &&
               (!(s >> 31) || (s & 2)) &&
               !((dev.cores.read(wrap.core_cbcr) | dev.cores.read(wrap.core_2x_cbcr) |
                  page.read(d.se_cbcr_off)) >>
                 31) &&
               !(page.read(d.se_cmd_rcgr_off) & 0x80000001) &&
               page.read(d.se_cmd_rcgr_off + 20) == 0x21 &&
               qup::DecodeRcgConfigHz(page.read(d.se_cmd_rcgr_off + 0x1c),
                                      page.read(d.se_cmd_rcgr_off + 0x5c),
                                      page.read(d.se_cmd_rcgr_off + 0x9c)) == 19200000;
    }
    bool acquire() {
        {
            Guard g(dev.lock);
            // A timed-out release still owns its reference. Reuse it on retry.
            if (!bus.voted && !dev.votes.change(dev.vote, d.vote_mask, true))
                return false;
            bus.voted = true;
        }
        for (U i = 0; i < 100; i++) {
            KeStallExecutionProcessor(2);
            if ((dev.vote.read(8) & d.vote_mask) != d.vote_mask) {
                Guard g(dev.lock);
                if (!dev.votes.reassert(dev.vote, d.vote_mask))
                    break;
            }
            if (ready()) {
                KeStallExecutionProcessor(2);
                if (ready())
                    return true;
            }
        }
        release(false);
        return false;
    }
};
void closeAll(Device &dev) {
    for (U i = 0; i < 3; ++i)
        if (dev.buses[i].voted && dev.votes.shared && dev.vote.p &&
            dev.votes.change(dev.vote, qup::kAllowlistedSes[i].vote_mask, false))
            dev.buses[i].voted = false;
    dev.votes.close();
    dev.vote.close();
    dev.cores.close();
    for (auto &p : dev.ahb)
        p.close();
    for (auto &b : dev.buses) {
        b.se.close();
        for (auto &p : b.pin)
            p.close();
    }
}
// Framework drains the power-managed queue before D0Exit.
NTSTATUS exitD0(WDFDEVICE device, WDF_POWER_DEVICE_STATE) {
    closeAll(*context(device));
    return STATUS_SUCCESS;
}
NTSTATUS releaseHardware(WDFDEVICE device, WDFCMRESLIST) {
    closeAll(*context(device));
    return STATUS_SUCCESS;
}
NTSTATUS enterD0(WDFDEVICE device, WDF_POWER_DEVICE_STATE) {
    auto &dev = *context(device);
    bool ok = dev.votes.open() && dev.vote.map(0x152000) && dev.cores.map(0x123000) && dev.ahb[0].map(0x117000) &&
              dev.ahb[1].map(0x118000);
    for (U i = 0; i < 3 && ok; i++) {
        auto &b = dev.buses[i];
        auto &d = qup::kAllowlistedSes[i];
        ok = b.se.map(d.se_phys);
        for (U j = 0; j < 2 && ok; j++)
            ok = b.pin[j].map(qup::kTlmmBase + 4096u * d.pins[j]);
    }
    if (!ok) {
        closeAll(dev);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
}
void info(Device &dev, EPII2C_INFO &out) {
    out = {};
    out.abi_version = 1;
    out.driver_version[0] = 1;
    out.driver_version[3] = 3;
    for (U i = 0; i < 3; i++) {
        auto &b = dev.buses[i];
        Guard g(b.lock);
        auto &d = qup::kAllowlistedSes[i];
        auto &page = dev.ahb[d.wrapper];
        auto &v = out.bus[i];
        v = b.stats;
        v.quarantined = b.quarantine;
        for (U j = 0; j < 2; j++)
            v.pin_ctl[j] = b.pin[j].read();
        v.vote2 = dev.vote.read(8);
        v.se_cbcr = page.read(d.se_cbcr_off);
        v.cmd = page.read(d.se_cmd_rcgr_off);
        v.dfs = page.read(d.se_cmd_rcgr_off + 20);
    }
}
void execute(Device &dev, Transfer &x, bool reset) {
    if (reset ? x.bus_id >= 3 : !valid(x)) {
        x.result_code = EPII2C_BAD_PARAM;
        return;
    }
    auto &b = dev.buses[x.bus_id];
    Guard g(b.lock);
    Lease lease{dev, b, qup::kAllowlistedSes[x.bus_id]};
    Pace pace;
    Engine<Page, Lease, Pace> engine{b.se, lease, pace, b.quarantine};
    auto start = pace.now();
    x.result_code = engine.run(x, reset);
    x.elapsed_us = U(pace.now() - start);
    if (reset)
        return;
    auto &s = b.stats;
    switch (x.result_code) {
    case EPII2C_OK:
        ++s.ok;
        break;
    case EPII2C_TIMEOUT:
        ++s.timeout;
        break;
    case EPII2C_NACK:
        ++s.nack;
        break;
    default:
        ++s.err;
    }
    if (x.result_code)
        s.last_error = x.result_code;
    b.total += x.elapsed_us;
    s.avg_us = U(b.total / (s.ok + s.err + s.nack + s.timeout));
    if (x.elapsed_us > s.max_us)
        s.max_us = x.elapsed_us;
}
void control(WDFQUEUE queue, WDFREQUEST req, size_t output, size_t input, ULONG code) {
    auto &dev = *context(WdfIoQueueGetDevice(queue));
    bool reset = code == IOCTL_EPII2C_RESET_BUS, get = code == IOCTL_EPII2C_GET_INFO;
    size_t size = get ? sizeof(EPII2C_INFO) : reset ? sizeof(EPII2C_RESET) : sizeof(Transfer);
    if ((!reset && !get && code != IOCTL_EPII2C_TRANSFER) || output != size ||
        input != (get ? 0 : size)) {
        WdfRequestComplete(req, STATUS_INVALID_PARAMETER);
        return;
    }
    void *buf = nullptr;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(req, size, &buf, nullptr);
    if (!NT_SUCCESS(status)) {
        WdfRequestComplete(req, status);
        return;
    }
    // METHOD_BUFFERED aliases input and output.
    if (get)
        info(dev, *static_cast<EPII2C_INFO *>(buf));
    else if (reset) {
        auto &v = *static_cast<EPII2C_RESET *>(buf);
        Transfer x = {};
        x.bus_id = v.bus_id;
        if (v.abi_version == 1)
            execute(dev, x, true);
        else
            x.result_code = EPII2C_BAD_PARAM;
        v.result_code = x.result_code;
    } else {
        auto &x = *static_cast<Transfer *>(buf);
        RtlZeroMemory(x.read_buf, sizeof(x.read_buf));
        x.elapsed_us = x.ios_before = x.ios_after = x.m_irq_raw = 0;
        execute(dev, x, false);
    }
    WdfRequestCompleteWithInformation(req, STATUS_SUCCESS, size);
}
NTSTATUS add(WDFDRIVER, PWDFDEVICE_INIT init) {
    DECLARE_CONST_UNICODE_STRING(name, EPII2C_DEVICE);
    DECLARE_CONST_UNICODE_STRING(link, EPII2C_LINK);
    NTSTATUS st = WdfDeviceInitAssignName(init, &name);
    if (!NT_SUCCESS(st))
        return st;
    st = WdfDeviceInitAssignSDDLString(init, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (!NT_SUCCESS(st))
        return st;
    WDF_PNPPOWER_EVENT_CALLBACKS cb;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&cb);
    cb.EvtDeviceD0Entry = enterD0;
    cb.EvtDeviceD0Exit = exitD0;
    cb.EvtDeviceReleaseHardware = releaseHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &cb);
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, Device);
    attr.ExecutionLevel = WdfExecutionLevelPassive;
    WDFDEVICE device;
    st = WdfDeviceCreate(&init, &attr, &device);
    if (!NT_SUCCESS(st))
        return st;
    auto &dev = *context(device);
    WDF_OBJECT_ATTRIBUTES_INIT(&attr);
    attr.ParentObject = device;
    st = WdfWaitLockCreate(&attr, &dev.lock);
    if (!NT_SUCCESS(st))
        return st;
    for (auto &b : dev.buses) {
        st = WdfWaitLockCreate(&attr, &b.lock);
        if (!NT_SUCCESS(st))
            return st;
    }
    st = WdfDeviceCreateSymbolicLink(device, &link);
    if (!NT_SUCCESS(st))
        return st;
    WDF_IO_QUEUE_CONFIG cfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&cfg, WdfIoQueueDispatchParallel);
    cfg.EvtIoDeviceControl = control;
    cfg.PowerManaged = WdfTrue;
    return WdfIoQueueCreate(device, &cfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
}
} // namespace
extern "C" DRIVER_INITIALIZE DriverEntry;
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT obj, PUNICODE_STRING path) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, add);
    return WdfDriverCreate(obj, path, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
