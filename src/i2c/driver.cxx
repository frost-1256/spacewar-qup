// SPDX-License-Identifier: MIT
// Independent open-source SM7325 GENI I2C driver based on reverse engineering.
#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include "../core/i2c_kmdf.hxx"
using namespace geni;
namespace {
using namespace i2chw;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Device, context)
void closeAll(Device &dev) {
    dev.power.close();
    dev.locks.close();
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
    const auto &soc = qup::kActiveQupSocProfile;
    bool ok = dev.power.open() && dev.locks.open() && dev.vote.map() &&
              dev.cores.map(soc.gccCoresPagePa) &&
              dev.ahb[0].map(soc.gccBase + soc.wrappers[0].ahb_page_off) &&
              dev.ahb[1].map(soc.gccBase + soc.wrappers[1].ahb_page_off);
    for (U i = 0; i < 3 && ok; i++) {
        auto &b = dev.buses[i];
        auto &d = soc.ses[i];
        ok = b.se.map(d.se_phys);
        for (U j = 0; j < 2 && ok; j++)
            ok = b.pin[j].map(soc.tlmmBase + soc.pageSize * d.pins[j]);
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
    out.driver_version[3] = 8;
    for (U i = 0; i < 3; i++) {
        auto &b = dev.buses[i];
        Guard g(b.lock);
        auto &d = qup::kActiveQupSocProfile.ses[i];
        auto &page = dev.ahb[d.wrapper];
        auto &v = out.bus[i];
        v = b.stats;
        v.quarantined = b.quarantine;
        for (U j = 0; j < 2; j++)
            v.pin_ctl[j] = b.pin[j].read();
        v.vote2 = dev.vote.read(qup::kActiveQupSocProfile.gccVote2ByteOff);
        pep::Token pin(dev.power, d.wrapper);
        if (!pin.held) {
            v.se_cbcr = v.cmd = v.dfs = ~0u;
            continue;
        }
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
    pep::Token pin(dev.power, qup::kActiveQupSocProfile.ses[x.bus_id].wrapper);
    if (!pin.held) {
        x.result_code = EPII2C_CLOCK_FAIL;
        ++b.stats.err;
        b.stats.last_error = x.result_code;
        return;
    }
    Lease lease{dev, b, qup::kActiveQupSocProfile.ses[x.bus_id], 1};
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
    if (code == QUP_POWER_INFO && !input && output == sizeof(PowerPair)) {
        PowerPair *pair;
        auto st = WdfRequestRetrieveOutputBuffer(req, output, (void **)&pair, nullptr);
        if (NT_SUCCESS(st))
            for (U i = 0; i < 2; ++i) dev.power.snapshot(i, pair->w[i]);
        WdfRequestCompleteWithInformation(req, st, NT_SUCCESS(st) ? output : 0);
        return;
    }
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
