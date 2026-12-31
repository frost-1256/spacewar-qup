// SPDX-License-Identifier: MIT
// Independent SP14 controller based on reverse engineering (EpiSpi 1.0.0.7).
#include "../core/spi_kmdf.hxx"
#include <reshub.h>
#include <spbcx.h>
#define SPB_DIAG_NAME L"\\Device\\EpiSpiDiag"
#define SPB_DIAG_LINK L"\\DosDevices\\EpiSpiDiag"
namespace {
using namespace spi;
struct Target {
    U hz;
};
struct Controller {
    PowerInfo pepInfo;
    POHANDLE poHandle;
    AdmitState admit;
    U perfRates[kMaxPerfStates];
    U perfCount, perfIndex, perfHz;
    bool perfActive, sampled;
    WDFWAITLOCK gate;
    WDFWORKITEM work, initWork;
    SPBREQUEST request;
    SPBTARGET locked;
    WDFIOTARGET provider;
    WDFINTERRUPT irq;
    Power power;
    Page se, pin[4];
    SpiStats stats;
    A total, since;
    bool published;
    volatile LONG accessible;
    uint8_t tx[8192], rx[8192];
};
struct Hub {
    WDFWAITLOCK mutex;
    Controller *port;
    WDFDEVICE diag;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Controller, get)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Hub, registry)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Target, target)
Hub &hub(WDFDEVICE dev) { return *registry(WdfDeviceGetDriver(dev)); }
void perfCallback(PVOID, ULONG, BOOLEAN, PVOID) {}
void syncDiag(Controller &d) {
    auto &s = d.stats;
    s.pep_found = d.pepInfo.pep_found;
    s.pep_registered = d.pepInfo.pep_registered;
    s.pep_status = d.pepInfo.pep_status;
    s.aeob_bytes = d.pepInfo.aeob_bytes;
    s.pofx_registered = d.pepInfo.pofx_registered;
    s.pofx_status = d.pepInfo.pofx_status;
    s.online = d.admit.online ? 1u : 0u;
    s.admit_flags = d.admit.flags(d.perfActive);
    s.perf_count = d.perfCount;
    s.perf_idx = d.perfIndex;
    s.perf_hz = d.perfHz;
    for (U i = 0; i < 8u; ++i)
        s.perf_rates[i] = i < d.perfCount ? d.perfRates[i] : 0u;
}
ClockRegs sampleClocks(Controller &d) {
    auto &p = d.power;
    auto &s = d.stats;
    ClockRegs r{};
    if (!p.gcc.p)
        return r;
    const auto &soc = qup::kActiveQupSocProfile;
    const auto &touch = soc.ses[soc.touchSpiSeSlot];
    const U cmd = touch.se_cmd_rcgr_off & 0xFFFU;
    s.vote2 = p.vote.read(soc.gccVote2ByteOff);
    s.cbcr = p.gcc.read(touch.se_cbcr_off & 0xFFFU);
    s.cmd = p.gcc.read(cmd);
    r.cfg = p.gcc.read(cmd + 0x04u);
    r.m = p.gcc.read(cmd + 0x08u);
    r.n = p.gcc.read(cmd + 0x0cu);
    r.d = p.gcc.read(cmd + 0x10u);
    r.dfs = p.gcc.read(cmd + 0x14u);
    if (r.dfs & 1u) {
        U lvl = d.perfIndex < soc.maxDfsLevels ? d.perfIndex : ((r.dfs >> 1) & 15u);
        r.dfs_slot = lvl;
        if (lvl < soc.maxDfsLevels) {
            U off = lvl * 4u;
            r.dfs_cfg = p.gcc.read(cmd + 0x1cu + off);
            r.dfs_m = p.gcc.read(cmd + 0x5cu + off);
            r.dfs_n = p.gcc.read(cmd + 0x9cu + off);
        }
    }
    s.cfg = r.cfg;
    s.m = r.m;
    s.n = r.n;
    s.d = r.d;
    s.dfs = r.dfs;
    (void)decodeClockSample(r, s.resolved_hz);
    d.sampled = true;
    return r;
}
NTSTATUS bind(WDFDEVICE dev, Controller &d) {
    PWSTR names = nullptr;
    auto st = IoGetDeviceInterfaces(&GUID_EPIGPI_QUP1_V1, nullptr, 0, &names);
    if (!NT_SUCCESS(st))
        return st;
    if (!*names)
        st = STATUS_DEVICE_NOT_READY;
    else {
        UNICODE_STRING name;
        RtlInitUnicodeString(&name, names);
        WDF_IO_TARGET_OPEN_PARAMS op;
        WDF_IO_TARGET_OPEN_PARAMS_INIT_OPEN_BY_NAME(&op, &name, GENERIC_READ | GENERIC_WRITE);
        st = WdfIoTargetCreate(dev, WDF_NO_OBJECT_ATTRIBUTES, &d.provider);
        if (NT_SUCCESS(st))
            st = WdfIoTargetOpen(d.provider, &op);
    }
    ExFreePool(names);
    if (NT_SUCCESS(st)) {
        Packet query{};
        query.version = 1;
        WDF_MEMORY_DESCRIPTOR b;
        WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&b, &query, sizeof(query));
        WDF_REQUEST_SEND_OPTIONS o;
        WDF_REQUEST_SEND_OPTIONS_INIT(&o, WDF_REQUEST_SEND_OPTION_TIMEOUT);
        WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&o, WDF_REL_TIMEOUT_IN_SEC(2));
        st = WdfIoTargetSendInternalIoctlSynchronously(d.provider, nullptr, GPI_SUBMIT, &b, &b, &o, nullptr);
        if (NT_SUCCESS(st)) {
            d.stats.slot = query.stats.slot;
            d.stats.gsi = query.stats.gsi;
            d.stats.gpi_irq = query.stats.gpi_irq;
            d.stats.quarantined = query.stats.quarantined;
            d.admit.quarantined = query.stats.quarantined != 0;
        }
    }
    d.stats.gpi_bound = NT_SUCCESS(st);
    return st;
}
bool applyPerfRate(WDFDEVICE dev, Controller &d, U targetHz) {
    if (!d.poHandle || !d.admit.pofxStarted || !d.perfCount)
        return false;
    U idx = 0, div = 0, srcHz = 0;
    if (!selectPerfState(d.perfRates, d.perfCount, targetHz, 1, idx, div, srcHz) || srcHz != kSpiClockHz) {
        d.stats.perf_status = U(STATUS_NOT_FOUND);
        return false;
    }
    PO_FX_PERF_STATE_CHANGE ch{};
    ch.Set = 0;
    ch.StateIndex = idx;
    PoFxIssueComponentPerfStateChange(d.poHandle, PO_FX_FLAG_BLOCKING, 0, &ch, dev);
    ULONGLONG cur = ~0ull;
    auto st = PoFxQueryCurrentComponentPerfState(d.poHandle, 0, 0, 0, &cur);
    if (!NT_SUCCESS(st)) {
        d.stats.perf_status = U(st);
        d.perfActive = false;
        return false;
    }
    if (cur != idx) {
        d.stats.perf_status = U(STATUS_UNSUCCESSFUL);
        d.perfActive = false;
        return false;
    }
    d.stats.perf_status = 0;
    d.perfIndex = idx;
    d.perfHz = srcHz;
    d.perfActive = true;
    return true;
}
bool ready(Controller &d, U expectedHz) {
    auto &p = d.power;
    auto &s = d.stats;
    (void)sampleClocks(d);
    if (!p.acquire()) {
        (void)sampleClocks(d);
        s.fail_stage = SPI_FAIL_POWER_CLOCK;
        return false;
    }
    auto r = sampleClocks(d);
    if (expectedHz && !clockReady(r, expectedHz, s.resolved_hz)) {
        s.fail_stage = SPI_FAIL_CLOCK_RATE;
        return false;
    }
    if (((d.se.read(0x68) >> 8) & 255) != 1 || d.se.read(0x64) != 1) {
        s.fail_stage = SPI_FAIL_SE_IDENTITY;
        return false;
    }
    s.fail_stage = SPI_FAIL_NONE;
    return true;
}
void silent(Controller &d) {
    d.se.write(0xe1c, 0);
    d.se.write(0xe18, 0);
    (void)d.se.read(0xe1c);
}
BOOLEAN isr(WDFINTERRUPT irq, ULONG) {
    auto &d = *get(WdfInterruptGetDevice(irq));
    if (!d.accessible || !d.power.alive())
        return FALSE;
    silent(d);
    InterlockedIncrement64((volatile LONG64 *)&d.stats.se_irq);
    return TRUE;
}
void admitOnline(WDFDEVICE dev, Controller &d) {
    if (d.admit.quarantined || d.stats.quarantined) {
        d.admit.quarantined = true;
        d.stats.fail_stage = SPI_FAIL_QUARANTINED;
        syncDiag(d);
        return;
    }
    if (!d.admit.canAdmit()) {
        syncDiag(d);
        return;
    }
    if (d.perfCount) {
        if (!applyPerfRate(dev, d, kSpiClockHz)) {
            (void)sampleClocks(d);
            d.stats.fail_stage = SPI_FAIL_PERF_STATE;
            syncDiag(d);
            return;
        }
    }
    if (!ready(d, kSpiClockHz)) {
        if (!d.perfCount && d.stats.fail_stage == SPI_FAIL_CLOCK_RATE)
            d.stats.fail_stage = SPI_FAIL_PERF_REGISTER;
        d.power.drop();
        syncDiag(d);
        return;
    }
    silent(d);
    d.power.drop();
    d.admit.online = true;
    d.stats.fail_stage = SPI_FAIL_NONE;
    syncDiag(d);
}
NTSTATUS send(WDFDEVICE dev, Controller &d, Packet &x) {
    auto &s = d.stats;
    if (d.perfCount && !d.perfActive && !applyPerfRate(dev, d, kSpiClockHz)) {
        (void)sampleClocks(d);
        s.fail_stage = SPI_FAIL_PERF_STATE;
        syncDiag(d);
        return STATUS_DEVICE_NOT_READY;
    }
    if (!ready(d, kSpiClockHz)) {
        d.power.drop();
        syncDiag(d);
        return STATUS_DEVICE_NOT_READY;
    }
    silent(d);
    InterlockedExchange(&d.accessible, 1);
    U saved[4];
    for (U j = 0; j < 4; j++) {
        saved[j] = d.pin[j].read();
        d.pin[j].write(0, (saved[j] & ~0x23cu) | 4);
    }
    d.se.write(0x258, 1);
    d.se.write(0xe18, 0xf);
    (void)d.se.read(0xe18);
    while (Pace::now() - d.since < 150)
        KeStallExecutionProcessor(2);
    WDF_MEMORY_DESCRIPTOR b;
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&b, &x, sizeof(x));
    WDF_REQUEST_SEND_OPTIONS opts;
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_SEC(15));
    auto st =
        WdfIoTargetSendInternalIoctlSynchronously(d.provider, nullptr, GPI_SUBMIT, &b, &b, &opts, nullptr);
    d.since = Pace::now();
    if (NT_SUCCESS(st)) {
        s.slot = x.stats.slot;
        s.gsi = x.stats.gsi;
        s.gpi_irq = x.stats.gpi_irq;
    }
    s.quarantined = x.stats.quarantined || st == STATUS_DEVICE_HARDWARE_ERROR || !d.power.alive();
    if (s.quarantined) {
        d.admit.quarantined = true;
        d.admit.online = false;
        s.fail_stage = SPI_FAIL_QUARANTINED;
    } else {
        WdfInterruptAcquireLock(d.irq);
        silent(d);
        InterlockedExchange(&d.accessible, 0);
        WdfInterruptReleaseLock(d.irq);
        if (!NT_SUCCESS(st))
            for (U j = 0; j < 4; j++)
                d.pin[j].write(0, saved[j]);
        d.power.drop();
    }
    syncDiag(d);
    return s.quarantined ? STATUS_DEVICE_HARDWARE_ERROR : st;
}
bool copyChain(PMDL mdl, uint8_t *buffer, U n, bool read) {
    for (U hops = 0; mdl && n && hops < 256; mdl = mdl->Next, ++hops) {
        U bytes = MmGetMdlByteCount(mdl);
        auto p = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
        if (!p || !bytes)
            return false;
        if (bytes > n)
            bytes = n;
        if (buffer) {
            if (read)
                RtlCopyMemory(p, buffer, bytes);
            else
                RtlCopyMemory(buffer, p, bytes);
            buffer += bytes;
        }
        n -= bytes;
    }
    return !n;
}
NTSTATUS execute(WDFDEVICE dev, Controller &d, SPBREQUEST r, size_t &bytes) {
    if (!d.admit.online && d.admit.canLazyAdmit()) {
        d.admit.onPoFxStarted();
        admitOnline(dev, d);
    }
    if (!d.admit.online || d.stats.quarantined) {
        ++d.stats.errors;
        return STATUS_DEVICE_NOT_READY;
    }
    auto owner = SpbRequestGetTarget(r);
    SPB_REQUEST_PARAMETERS p;
    SPB_REQUEST_PARAMETERS_INIT(&p);
    SpbRequestGetParameters(r, &p);
    if (p.Type == SpbRequestTypeLockController) {
        if (d.locked)
            return STATUS_DEVICE_BUSY;
        d.locked = owner;
        return STATUS_SUCCESS;
    }
    if (d.locked && d.locked != owner)
        return STATUS_DEVICE_BUSY;
    if (p.Type == SpbRequestTypeUnlockController) {
        d.locked = nullptr;
        return STATUS_SUCCESS;
    }
    bool seq = p.Type == SpbRequestTypeSequence, fd = p.Type == SpbRequestTypeOther;
    if ((seq || fd) && p.SequenceTransferCount != 2)
        return STATUS_NOT_SUPPORTED;
    U seqFlags = (seq ? 1u : 0u) | ((d.perfIndex < 8u ? d.perfIndex : 0u) << 8);
    Packet x{1, target(owner)->hz, 0, 0, seqFlags, d.tx, d.rx, WdfRequestWdmGetIrp(r), {}};
    PMDL rx = nullptr;
    for (U j = 0; j < ((seq || fd) ? 2u : 1u); j++) {
        SPB_TRANSFER_DESCRIPTOR v;
        SPB_TRANSFER_DESCRIPTOR_INIT(&v);
        PMDL m = nullptr;
        SpbRequestGetTransferParameters(r, j, &v, &m);
        if (!v.TransferLength || v.TransferLength > 8192 || v.DelayInUs)
            return STATUS_INVALID_PARAMETER;
        U n = U(v.TransferLength);
        if (v.Direction == SpbTransferDirectionToDevice && !j) {
            x.tx = n;
            if (!copyChain(m, d.tx, n, false))
                return STATUS_INVALID_PARAMETER;
        } else if (v.Direction == SpbTransferDirectionFromDevice && (j || (!seq && !fd))) {
            x.rx = n;
            rx = m;
            if (!copyChain(m, nullptr, n, false))
                return STATUS_INVALID_PARAMETER;
        } else
            return STATUS_NOT_SUPPORTED;
    }
    if (fd && x.tx != x.rx)
        return STATUS_INVALID_PARAMETER;
    if (WdfRequestIsCanceled(r))
        return STATUS_CANCELLED;
    auto start = Pace::now();
    auto st = send(dev, d, x);
    auto &s = d.stats;
    if (!NT_SUCCESS(st)) {
        ++s.errors;
        if (st == STATUS_IO_TIMEOUT)
            ++s.timeouts;
        return st;
    }
    if (rx && !copyChain(rx, d.rx, x.rx, true))
        return STATUS_INSUFFICIENT_RESOURCES;
    ++(fd ? s.duplex_ok : seq ? s.seq_ok : rx ? s.read_ok : s.write_ok);
    U elapsed = U(Pace::now() - start);
    d.total += elapsed;
    s.avg_us = U(d.total / (s.duplex_ok + s.seq_ok + s.read_ok + s.write_ok));
    if (elapsed > s.max_us)
        s.max_us = elapsed;
    bytes = x.tx + x.rx;
    return STATUS_SUCCESS;
}
void run(WDFWORKITEM item) {
    auto dev = static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(item));
    auto &d = *get(dev);
    auto r = d.request;
    size_t bytes = 0;
    NTSTATUS st;
    {
        Guard guard(d.gate);
        st = execute(dev, d, r, bytes);
    }
    WdfRequestSetInformation(r, bytes);
    SpbRequestComplete(r, st);
}
void enqueue(WDFDEVICE device, SPBTARGET, SPBREQUEST r) {
    auto &d = *get(device);
    d.request = r;
    WdfWorkItemEnqueue(d.work);
}
void readWrite(WDFDEVICE device, SPBTARGET t, SPBREQUEST r, size_t) { enqueue(device, t, r); }
void sequence(WDFDEVICE device, SPBTARGET t, SPBREQUEST r, ULONG) { enqueue(device, t, r); }
void capture(WDFDEVICE dev, WDFREQUEST r) {
    WDF_REQUEST_PARAMETERS p;
    WDF_REQUEST_PARAMETERS_INIT(&p);
    WdfRequestGetParameters(r, &p);
    NTSTATUS st = STATUS_NOT_SUPPORTED;
    if (p.Parameters.DeviceIoControl.IoControlCode == IOCTL_SPB_FULL_DUPLEX) {
        st = SpbRequestCaptureIoOtherTransferList(reinterpret_cast<SPBREQUEST>(r));
        if (NT_SUCCESS(st))
            st = WdfDeviceEnqueueRequest(dev, r);
    }
    if (!NT_SUCCESS(st))
        WdfRequestComplete(r, st);
}
void other(WDFDEVICE dev, SPBTARGET t, SPBREQUEST r, size_t, size_t, ULONG code) {
    if (code == IOCTL_SPB_FULL_DUPLEX)
        enqueue(dev, t, r);
    else
        SpbRequestComplete(r, STATUS_NOT_SUPPORTED);
}
NTSTATUS connect(WDFDEVICE device, SPBTARGET t) {
    auto &d = *get(device);
    Guard guard(d.gate);
    SPB_CONNECTION_PARAMETERS params;
    SPB_CONNECTION_PARAMETERS_INIT(&params);
    SpbTargetGetConnectionParameters(t, &params);
    auto rh = static_cast<PRH_QUERY_CONNECTION_PROPERTIES_OUTPUT_BUFFER>(params.ConnectionParameters);

    if (!rh || !descriptor(rh->ConnectionProperties, rh->PropertiesLength, target(t)->hz))
        return STATUS_NOT_SUPPORTED;
    ++d.stats.targets;
    return STATUS_SUCCESS;
}
void disconnect(WDFDEVICE dev, SPBTARGET t) {
    auto &d = *get(dev);
    Guard g(d.gate);
    if (d.locked == t)
        d.locked = nullptr;
    --d.stats.targets;
}
void control(WDFQUEUE q, WDFREQUEST r, size_t, size_t, ULONG code) {
    auto &h = hub(WdfIoQueueGetDevice(q));
    SpiStats *out = nullptr;
    NTSTATUS st = STATUS_DEVICE_NOT_READY;
    {
        Guard g(h.mutex);
        if (h.port && code == SPI_INFO) {
            st = WdfRequestRetrieveOutputBuffer(r, sizeof(*out), (void **)&out, nullptr);
            if (NT_SUCCESS(st)) {
                Guard lock(h.port->gate);
                if (h.port->admit.online || !h.port->sampled)
                    (void)sampleClocks(*h.port);
                syncDiag(*h.port);
                *out = h.port->stats;
            }
        }
    }
    WdfRequestCompleteWithInformation(r, st, NT_SUCCESS(st) ? sizeof(*out) : 0);
}
NTSTATUS publish(WDFDEVICE dev, Controller &d) {
    auto &h = hub(dev);
    Guard guard(h.mutex);
    auto &entry = h.port;
    if (entry)
        return STATUS_DEVICE_BUSY;
    if (!h.diag) {
        DECLARE_CONST_UNICODE_STRING(name, SPB_DIAG_NAME);
        DECLARE_CONST_UNICODE_STRING(link, SPB_DIAG_LINK);
        auto init = WdfControlDeviceInitAllocate(WdfDeviceGetDriver(dev), &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
        if (!init)
            return STATUS_INSUFFICIENT_RESOURCES;
        WdfDeviceInitSetIoType(init, WdfDeviceIoBuffered);
        WDF_OBJECT_ATTRIBUTES attr;
        WDF_OBJECT_ATTRIBUTES_INIT(&attr);
        attr.ExecutionLevel = WdfExecutionLevelPassive;
        auto st = WdfDeviceInitAssignName(init, &name);
        WDFDEVICE diag = nullptr;
        if (NT_SUCCESS(st))
            st = WdfDeviceCreate(&init, &attr, &diag);
        if (init)
            WdfDeviceInitFree(init);
        if (!NT_SUCCESS(st))
            return st;
        WDF_IO_QUEUE_CONFIG cfg;
        WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&cfg, WdfIoQueueDispatchSequential);
        cfg.PowerManaged = WdfFalse;
        cfg.EvtIoDeviceControl = control;
        st = WdfIoQueueCreate(diag, &cfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
        if (NT_SUCCESS(st))
            st = WdfDeviceCreateSymbolicLink(diag, &link);
        if (!NT_SUCCESS(st)) {
            WdfObjectDelete(diag);
            return st;
        }
        WdfControlFinishInitializing(diag);
        h.diag = diag;
    }
    entry = &d;
    d.published = true;
    return STATUS_SUCCESS;
}

// D0Entry runs before PoFx registration / perf-state activation.
// Never fail start prematurely here; silence SE only if clocks are already live,
// and defer full 48 MHz + SE admission to the post-PoFx/post-D0 rendezvous.
NTSTATUS enter(WDFDEVICE dev, WDF_POWER_DEVICE_STATE) {
    auto &d = *get(dev);
    Guard g(d.gate);
    if (d.stats.quarantined || d.admit.quarantined)
        return STATUS_DEVICE_HARDWARE_ERROR;
    if (ready(d, 0))
        silent(d);
    d.power.drop();
    syncDiag(d);
    return STATUS_SUCCESS;
}
void admitWorkFn(WDFWORKITEM item) {
    auto dev = static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(item));
    auto &d = *get(dev);
    auto idleSt = WdfDeviceStopIdle(dev, TRUE);
    if (!NT_SUCCESS(idleSt))
        return;
    {
        Guard g(d.gate);
        d.admit.onPoFxStarted();
        admitOnline(dev, d);
    }
    WdfDeviceResumeIdle(dev);
}
NTSTATUS online(WDFDEVICE dev, WDF_POWER_DEVICE_STATE) {
    auto &d = *get(dev);
    Guard g(d.gate);
    if (d.stats.quarantined || d.admit.quarantined)
        return STATUS_DEVICE_HARDWARE_ERROR;
    d.admit.onD0PostInterrupts();
    admitOnline(dev, d);
    return STATUS_SUCCESS;
}
NTSTATUS selfManagedIoInit(WDFDEVICE dev) {
    auto &d = *get(dev);
    Guard g(d.gate);
    d.admit.onSelfManagedIoInit();
    admitOnline(dev, d);
    return STATUS_SUCCESS;
}
NTSTATUS registered(WDFDEVICE dev, POHANDLE handle) {
    auto &d = *get(dev);
    bool schedule = false;
    {
        Guard g(d.gate);
        d.poHandle = handle;
        d.pepInfo.pofx_registered = handle != nullptr;
        d.pepInfo.pofx_status = handle ? 0 : pep::unavailable;
        d.perfCount = 0;
        d.perfIndex = ~0u;
        d.perfHz = 0;
        d.perfActive = false;
        d.admit.onPoFxRegistered(handle != nullptr);
        if (!handle) {
            d.stats.fail_stage = SPI_FAIL_POFX_HANDLE;
            syncDiag(d);
            return STATUS_DEVICE_NOT_READY;
        }
        // Register DISCOVERABLE_PSTATE perf states (matching stock qcspi7325 RVA 0xA34C).
        // Do NOT call PoFxIssueComponentPerfStateChange synchronously here: KMDF calls
        // PoFxStartDevicePowerManagement right after this callback returns. Enqueue
        // initWork so admission runs immediately after PoFxStartDevicePowerManagement.
        PPO_FX_COMPONENT_PERF_INFO info = nullptr;
        auto st = PoFxRegisterComponentPerfStates(handle, 0, 0, perfCallback, nullptr, &info);
        d.stats.perf_status = U(st);
        if (NT_SUCCESS(st) && info && info->PerfStateSetsCount >= 1 &&
            info->PerfStateSets[0].Type == PoFxPerfStateTypeDiscrete &&
            info->PerfStateSets[0].Discrete.Count > 0 &&
            info->PerfStateSets[0].Discrete.States != nullptr) {
            U n = info->PerfStateSets[0].Discrete.Count;
            if (n > kMaxPerfStates)
                n = kMaxPerfStates;
            for (U i = 0; i < n; ++i)
                d.perfRates[i] = U(info->PerfStateSets[0].Discrete.States[i].Value);
            d.perfCount = n;
        } else if (NT_SUCCESS(st)) {
            d.stats.perf_status = U(STATUS_NOT_FOUND);
        }
        schedule = d.initWork != nullptr;
        syncDiag(d);
    }
    if (schedule)
        WdfWorkItemEnqueue(d.initWork);
    return STATUS_SUCCESS;
}
void unregistering(WDFDEVICE dev, POHANDLE) {
    auto &d = *get(dev);
    Guard g(d.gate);
    d.poHandle = nullptr;
    d.pepInfo.pofx_registered = 0;
    d.perfCount = 0;
    d.perfIndex = ~0u;
    d.perfHz = 0;
    d.perfActive = false;
    d.admit.onPoFxUnregistering();
    syncDiag(d);
}
NTSTATUS leave(WDFDEVICE dev, WDF_POWER_DEVICE_STATE) {
    auto &d = *get(dev);
    Guard g(d.gate);
    d.perfActive = false;
    d.admit.onD0Exit();
    syncDiag(d);
    return STATUS_SUCCESS;
}
NTSTATUS release(WDFDEVICE dev, WDFCMRESLIST) {
    auto &d = *get(dev);
    if (d.published) {
        auto &h = hub(dev);
        WDFDEVICE remove = nullptr;
        {
            Guard guard(h.mutex);
            h.port = nullptr;
            d.published = false;
            if (!h.port) {
                remove = h.diag;
                h.diag = nullptr;
            }
        }
        if (remove)
            WdfObjectDelete(remove);
    }
    WdfWorkItemFlush(d.initWork);
    WdfWorkItemFlush(d.work);

    if (d.provider) {
        WdfIoTargetClose(d.provider);
        WdfObjectDelete(d.provider);
        d.provider = nullptr;
    }
    if (d.irq) {
        WdfObjectDelete(d.irq);
        d.irq = nullptr;
    }
    d.se.close();
    for (auto &p : d.pin)
        p.close();
    if (!d.stats.quarantined)
        d.power.close();
    d.admit = {};
    d.perfActive = false;
    d.sampled = false;
    return STATUS_SUCCESS;
}
NTSTATUS prepare(WDFDEVICE dev, WDFCMRESLIST raw, WDFCMRESLIST tr) {
    Resources rs{};
    if (!rs.check(dev, raw, tr, false))
        return STATUS_NOT_SUPPORTED;
    auto &d = *get(dev);
    d.stats.slot = ~0u;
    d.perfIndex = ~0u;
    syncDiag(d);
    auto st = bind(dev, d);
    if (!NT_SUCCESS(st))
        return st;
    const auto &soc = qup::kActiveQupSocProfile;
    const auto &touch = soc.ses[soc.touchSpiSeSlot];
    if (!d.power.open() || !d.se.map(touch.se_phys))
        return STATUS_INSUFFICIENT_RESOURCES;
    for (U j = 0; j < touch.pin_count; j++)
        if (!d.pin[j].map(soc.tlmmBase + touch.pins[j] * soc.pageSize))
            return STATUS_INSUFFICIENT_RESOURCES;
    st = rs.irq(dev, 0, isr, nullptr, &d.irq);
    return NT_SUCCESS(st) ? publish(dev, d) : st;
}
NTSTATUS add(WDFDRIVER, PWDFDEVICE_INIT init) {
    auto st = SpbDeviceInitConfig(init);
    if (!NT_SUCCESS(st))
        return st;
    WDF_PNPPOWER_EVENT_CALLBACKS power;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&power);
    power.EvtDevicePrepareHardware = prepare;
    power.EvtDeviceReleaseHardware = release;
    power.EvtDeviceD0Entry = enter;
    power.EvtDeviceD0EntryPostInterruptsEnabled = online;
    power.EvtDeviceD0ExitPreInterruptsDisabled = leave;
    power.EvtDeviceSelfManagedIoInit = selfManagedIoInit;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &power);
    WDF_OBJECT_ATTRIBUTES a;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&a, Controller);
    a.ExecutionLevel = WdfExecutionLevelPassive;
    WDFDEVICE dev;
    st = WdfDeviceCreate(&init, &a, &dev);
    if (!NT_SUCCESS(st))
        return st;
    auto &d = *get(dev);

    if (!Resources::matches(dev, false)) return STATUS_NOT_SUPPORTED;
    st = pep::registerNode(dev, pep::Node::SP14, d.pepInfo);
    if (!NT_SUCCESS(st)) return st;
    WDF_DEVICE_POWER_POLICY_IDLE_SETTINGS idle;
    WDF_DEVICE_POWER_POLICY_IDLE_SETTINGS_INIT(&idle, IdleCannotWakeFromS0);
    idle.DxState = PowerDeviceD3;
    idle.IdleTimeout = 1000;
    idle.IdleTimeoutType = SystemManagedIdleTimeoutWithHint;
    st = WdfDeviceAssignS0IdleSettings(dev, &idle);
    if (!NT_SUCCESS(st)) return st;
    WDF_POWER_FRAMEWORK_SETTINGS fx;
    WDF_POWER_FRAMEWORK_SETTINGS_INIT(&fx);
    fx.PoFxDeviceContext = &d;
    fx.EvtDeviceWdmPostPoFxRegisterDevice = registered;
    fx.EvtDeviceWdmPrePoFxUnregisterDevice = unregistering;
    st = WdfDeviceWdmAssignPowerFrameworkSettings(dev, &fx);
    if (!NT_SUCCESS(st)) return st;
    WDF_OBJECT_ATTRIBUTES_INIT(&a);
    a.ParentObject = dev;
    st = WdfWaitLockCreate(&a, &d.gate);

    if (!NT_SUCCESS(st))
        return st;
    WDF_WORKITEM_CONFIG work;
    WDF_WORKITEM_CONFIG_INIT(&work, run);
    work.AutomaticSerialization = FALSE;
    st = WdfWorkItemCreate(&work, &a, &d.work);
    if (!NT_SUCCESS(st))
        return st;
    WDF_WORKITEM_CONFIG initWorkCfg;
    WDF_WORKITEM_CONFIG_INIT(&initWorkCfg, admitWorkFn);
    initWorkCfg.AutomaticSerialization = FALSE;
    st = WdfWorkItemCreate(&initWorkCfg, &a, &d.initWork);
    if (!NT_SUCCESS(st))
        return st;
    SPB_CONTROLLER_CONFIG cfg;
    SPB_CONTROLLER_CONFIG_INIT(&cfg);
    cfg.PowerManaged = WdfTrue;
    cfg.EvtSpbTargetConnect = connect;
    cfg.EvtSpbTargetDisconnect = disconnect;
    cfg.EvtSpbControllerLock = enqueue;
    cfg.EvtSpbControllerUnlock = enqueue;
    cfg.EvtSpbIoRead = readWrite;
    cfg.EvtSpbIoWrite = readWrite;
    cfg.EvtSpbIoSequence = sequence;
    st = SpbDeviceInitialize(dev, &cfg);
    if (!NT_SUCCESS(st))
        return st;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&a, Target);
    SpbControllerSetTargetAttributes(dev, &a);
    SpbControllerSetIoOtherCallback(dev, other, capture);
    return STATUS_SUCCESS;
}
} // namespace
extern "C" DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(PDRIVER_OBJECT obj, PUNICODE_STRING path) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, add);
    WDF_OBJECT_ATTRIBUTES a;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&a, Hub);
    WDFDRIVER driver;
    auto st = WdfDriverCreate(obj, path, &a, &cfg, &driver);
    if (!NT_SUCCESS(st))
        return st;
    WDF_OBJECT_ATTRIBUTES_INIT(&a);
    a.ParentObject = driver;
    return WdfWaitLockCreate(&a, &registry(driver)->mutex);
}
