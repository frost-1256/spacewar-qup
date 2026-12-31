// SPDX-License-Identifier: MIT
// Independent open-source SM7325 I2C controller based on reverse engineering.
#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>
#include <initguid.h>
#include <devpkey.h>
#include <reshub.h>
#include <spbcx.h>
#include "../core/i2c_kmdf.hxx"
#include "../core/geni_i2c_irq.hxx"
#include "diag.h"
namespace {
using namespace i2chw;
using spbfifo::Target;
using spbfifo::Segment;
using spbfifo::pending;
using spbfifo::cancelled;
struct Controller {
    WDFDEVICE dev;
    Device hw;
    PowerInfo pepInfo;
    int expected;
    bool entered;
    const qup::SeDescriptor *desc;
    WDFWAITLOCK gate;
    WDFINTERRUPT irq;
    WDFWORKITEM work;
    WDFTIMER watchdog;
    SPBREQUEST request;
    SPBTARGET locked;
    KEVENT event;
    spbfifo::Engine engine;
    SpbStats stats;
    uint64_t elapsed, expiry;
    bool owned, held, online, published, lockPinned;
    uint8_t data[spbfifo::maxTransfer];
    Bus &bus() { return hw.buses[desc->slot]; }
    Lease lease() { return {hw, bus(), *desc, 2}; }
};
struct Hub {
    WDFWAITLOCK mutex;
    // Release must never wait behind a diagnostic holding mutex while waiting
    // for a controller gate during D0 withdrawal.
    WDFWAITLOCK files;
    WDFDEVICE diag;
    Controller *ports[2];
    EX_RUNDOWN_REF rundown[2];
    bool removing[2];
    bool leaving[2];
};
using LeaseFile = pep::FileLeases<Controller>;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Controller, get)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Hub, registry)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Target, target)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(LeaseFile, leaseFile)
Hub &hub(WDFDEVICE d) { return *registry(WdfDeviceGetDriver(d)); }

// Acquire a wrapper D0 lease without holding h.mutex or d.gate across WdfDeviceStopIdle.
// Both the registry wait lock and synchronous wake require passive dispatch.
NTSTATUS acquireLease(Hub &h, U w, Controller *&outDev) {
    outDev = nullptr;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    if (w >= 2)
        return STATUS_INVALID_PARAMETER;
    Controller *d = nullptr;
    WDFDEVICE dev = nullptr;
    {
        Guard m(h.mutex);
        if (!h.ports[w] || h.removing[w])
            return STATUS_DEVICE_NOT_READY;
        if (h.leaving[w] && h.ports[w]->hw.power.shared &&
            (pep::Atomic::load(h.ports[w]->hw.power.shared->slot[w].gate) & ~pep::online) != 0)
            return STATUS_DEVICE_NOT_READY;
        if (!ExAcquireRundownProtection(&h.rundown[w]))
            return STATUS_DEVICE_NOT_READY;
        d = h.ports[w];
        dev = d->dev;
    }
    NTSTATUS st = WdfDeviceStopIdle(dev, TRUE);
    if (!NT_SUCCESS(st)) {
        ExReleaseRundownProtection(&h.rundown[w]);
        return st;
    }
    if (st == STATUS_PENDING) {
        WdfDeviceResumeIdle(dev);
        ExReleaseRundownProtection(&h.rundown[w]);
        return STATUS_DEVICE_NOT_READY;
    }
    if (!d->hw.power.Access<pep::Atomic>::acquire(w)) {
        WdfDeviceResumeIdle(dev);
        ExReleaseRundownProtection(&h.rundown[w]);
        return STATUS_DEVICE_NOT_READY;
    }
    outDev = d;
    return STATUS_SUCCESS;
}
void releaseLease(Hub &h, U w, Controller *d) {
    d->hw.power.Access<pep::Atomic>::release(w);
    WdfDeviceResumeIdle(d->dev);
    ExReleaseRundownProtection(&h.rundown[w]);
}

// Interrupt lock protects ownership, FIFO state and the pending snapshot.
// No section access at elevated IRQL. An interrupt left over after handoff
// must never acknowledge the polling driver's latches.
BOOLEAN isr(WDFINTERRUPT irq, ULONG) {
    auto &d = *get(WdfInterruptGetDevice(irq));
    if (!d.owned)
        return TRUE; // exclusive GSI, already masked before handoff
    if (!d.lease().ready()) {
        if (d.engine.accept)
            WdfInterruptQueueDpcForIsr(irq);
        return TRUE;
    }
    ++d.stats.irq_count;
    if (d.engine.interrupt(d.bus().se))
        WdfInterruptQueueDpcForIsr(irq);
    return TRUE;
}
void dpc(WDFINTERRUPT irq, WDFOBJECT) {
    auto &d = *get(WdfInterruptGetDevice(irq));
    WdfInterruptAcquireLock(irq);
    bool signal = false;
    if (d.owned && d.engine.accept) {
        if (d.lease().ready())
            signal = d.engine.dpc(d.bus().se);
        else {
            d.engine.accept = false;
            d.engine.result = EPII2C_CLOCK_FAIL;
            signal = true;
        }
    }
    WdfInterruptReleaseLock(irq);
    if (signal)
        KeSetEvent(&d.event, IO_NO_INCREMENT, FALSE);
}
uint64_t interrupts(Controller &d) {
    WdfInterruptAcquireLock(d.irq);
    auto count = d.stats.irq_count;
    WdfInterruptReleaseLock(d.irq);
    return count;
}
void detach(Controller &d) {
    WdfInterruptAcquireLock(d.irq);
    d.owned = false;
    d.engine.accept = false;
    d.engine.latched = 0;
    if (d.lease().ready())
        d.engine.mask(d.bus().se);
    WdfInterruptReleaseLock(d.irq);
}
U finish(Controller &d, U rc) {
    if (!d.held) return rc;
    auto c = d.lease();
    auto &io = d.bus().se;
    detach(d);
    if (!c.ready())
        rc = EPII2C_CLOCK_FAIL;
    else {
        if ((rc || d.engine.stretched) && !d.engine.recover(io, c, rc)) {
            d.bus().quarantine = true;
            if (!rc || rc == EPII2C_NACK) rc = EPII2C_QUARANTINED;
        }
        if (!c.ready() || !d.engine.silence(io)) {
            d.bus().quarantine = true;
            rc = EPII2C_CLOCK_FAIL;
        } else {
            d.engine.clear(io);
        }
    }
    d.held = false;
    d.engine.stretched = false;
    c.release(false);
    return rc;
}
U begin(Controller &d, Target t) {
    if (!d.online || !spbfifo::allowed(t) || t.bus != d.desc->slot)
        return EPII2C_BAD_PARAM;
    if (d.bus().quarantine) return EPII2C_QUARANTINED;
    auto c = d.lease();
    if (!c.acquire()) return EPII2C_CLOCK_FAIL;
    auto &io = d.bus().se;
    if (!d.engine.quiesce(io, c)) {
        c.release(false);
        return EPII2C_PROTOCOL;
    }
    c.pins(); // keep only the two I2C lines muxed, never touch target enable pins
    U rc = c.ready() ? d.engine.configure(io, t) : EPII2C_CLOCK_FAIL;
    if (rc) {
        c.release(true);
        return rc;
    }
    d.held = true;
    return EPII2C_OK;
}
// PASSIVE_LEVEL only. The interrupt DPC drives all FIFO progress. Short
// interruptible waits bound cancellation latency without polling the SE.
U phase(Controller &d, Target t, Segment s, bool more, WDFREQUEST req) {
    if (WdfRequestIsCanceled(req)) return cancelled;
    auto &io = d.bus().se;
    KeClearEvent(&d.event);
    WdfInterruptAcquireLock(d.irq);
    d.owned = true;
    U rc = d.lease().ready() ? d.engine.start(io, t, s, more) : EPII2C_CLOCK_FAIL;
    WdfInterruptReleaseLock(d.irq);
    auto until = spbfifo::Engine::deadline(Pace::now(), s.length, t.khz);
    while (rc == pending) {
        LARGE_INTEGER slice;
        slice.QuadPart = -20000;
        KeWaitForSingleObject(&d.event, Executive, KernelMode, FALSE, &slice);
        WdfInterruptAcquireLock(d.irq);
        rc = d.engine.result;
        WdfInterruptReleaseLock(d.irq);
        if (WdfRequestIsCanceled(req)) rc = cancelled;
        else if (rc == pending && Pace::now() >= until) rc = EPII2C_TIMEOUT;
    }
    detach(d);
    return rc;
}
void record(Controller &d, U result, uint64_t since) {
    auto &s = d.stats;
    if (!result) ++s.ok;
    else if (result == EPII2C_NACK) ++s.nack;
    else if (result == EPII2C_TIMEOUT) ++s.timeout;
    else ++s.err;
    auto us = U(Pace::now() - since);
    d.elapsed += us;
    s.avg_us = U(d.elapsed / (s.ok + s.nack + s.timeout + s.err));
    if (us > s.max_us) s.max_us = us;
}
NTSTATUS status(U rc) {
    switch (rc) {
    case EPII2C_OK: return STATUS_SUCCESS;
    case EPII2C_NACK: return STATUS_NO_SUCH_DEVICE;
    case EPII2C_ARB_LOST: return STATUS_RETRY;
    case EPII2C_BAD_PARAM: return STATUS_INVALID_PARAMETER;
    case EPII2C_TIMEOUT: return STATUS_IO_TIMEOUT;
    case EPII2C_CLOCK_FAIL: return STATUS_DEVICE_POWER_FAILURE;
    case cancelled: return STATUS_CANCELLED;
    default: return STATUS_IO_DEVICE_ERROR;
    }
}
// SpbCx owns these MDLs. Validate and map the complete chain before START.
bool copyChain(PMDL mdl, uint8_t *buffer, U n, bool read) {
    for (U hops = 0; mdl && n && hops < 256; mdl = mdl->Next, ++hops) {
        U bytes = MmGetMdlByteCount(mdl);
        auto p = MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
        if (!p || !bytes) return false;
        if (bytes > n) bytes = n;
        if (buffer) {
            if (read) RtlCopyMemory(p, buffer, bytes);
            else RtlCopyMemory(buffer, p, bytes);
            buffer += bytes;
        }
        n -= bytes;
    }
    return !n;
}
U transfer(Controller &d, SPBREQUEST r, Target t, const SPB_REQUEST_PARAMETERS &p, size_t &bytes) {
    const U count = p.Type == SpbRequestTypeSequence ? p.SequenceTransferCount : 1;
    if (!count || count > 256 || !spbfifo::allowed(t)) return EPII2C_BAD_PARAM;
    auto deadline = Pace::now() + 8000000;
    U delays = 0;
    for (U i = 0; i < count; ++i) {
        SPB_TRANSFER_DESCRIPTOR x;
        SPB_TRANSFER_DESCRIPTOR_INIT(&x);
        PMDL mdl = nullptr;
        SpbRequestGetTransferParameters(r, i, &x, &mdl);
        if (!x.TransferLength || x.TransferLength > spbfifo::maxTransfer || x.DelayInUs > 100000 - delays ||
            (x.Direction != SpbTransferDirectionFromDevice && x.Direction != SpbTransferDirectionToDevice) ||
            !copyChain(mdl, nullptr, U(x.TransferLength), false))
            return EPII2C_BAD_PARAM;
        delays += x.DelayInUs;
    }
    if (!d.held) {
        U rc = begin(d, t);
        if (rc) return rc;
    }
    const bool keep = d.locked && (p.Position == SpbRequestSequencePositionFirst ||
                                   p.Position == SpbRequestSequencePositionContinue);
    for (U i = 0; i < count; ++i) {
        SPB_TRANSFER_DESCRIPTOR x;
        SPB_TRANSFER_DESCRIPTOR_INIT(&x);
        PMDL mdl = nullptr;
        SpbRequestGetTransferParameters(r, i, &x, &mdl);
        if (Pace::now() >= deadline) return EPII2C_TIMEOUT;
        if (WdfRequestIsCanceled(r)) return cancelled;
        bool read = x.Direction == SpbTransferDirectionFromDevice;
        U n = U(x.TransferLength);
        if (!read && !copyChain(mdl, d.data, n, false)) return EPII2C_BAD_PARAM;
        if (x.DelayInUs) {
            auto end = Pace::now() + x.DelayInUs;
            for (;;) {
                if (WdfRequestIsCanceled(r)) return cancelled;
                auto now = Pace::now();
                if (now >= end) break;
                auto us = end - now;
                if (us < 50) {
                    KeStallExecutionProcessor(ULONG(us));
                    break;
                }
                LARGE_INTEGER delay;
                delay.QuadPart = -10LL * LONG(us > 2000 ? 2000 : us);
                KeDelayExecutionThread(KernelMode, FALSE, &delay);
            }
        }
        U rc = phase(d, t, {d.data, n, read}, i + 1 < count || keep, r);
        if (rc) return rc;
        if (read && !copyChain(mdl, d.data, n, true)) return EPII2C_BAD_PARAM;
        bytes += n;
    }
    return EPII2C_OK;
}
void unlockBus(Controller &d) {
    if (d.held) finish(d, d.engine.stretched ? cancelled : 0);
    d.locked = nullptr;
    if (d.lockPinned) {
        d.lockPinned = false;
        WdfDeviceResumeIdle(d.dev);
    }
}
void expire(WDFTIMER timer) {
    auto &d = *get(static_cast<WDFDEVICE>(WdfTimerGetParentObject(timer)));
    Guard g(d.gate);
    if (!d.locked) return;
    auto now = Pace::now();
    if (now >= d.expiry)
        unlockBus(d);
    else
        WdfTimerStart(timer, WDF_REL_TIMEOUT_IN_US(d.expiry - now));
}
NTSTATUS execute(Controller &d, SPBREQUEST r, size_t &bytes) {
    if (!d.online) return STATUS_DEVICE_NOT_READY;
    auto owner = SpbRequestGetTarget(r);
    Target t = *target(owner);
    SPB_REQUEST_PARAMETERS p;
    SPB_REQUEST_PARAMETERS_INIT(&p);
    SpbRequestGetParameters(r, &p);
    if (p.Type == SpbRequestTypeUnlockController) {
        if (d.locked != owner) return STATUS_IO_TIMEOUT;
        unlockBus(d);
        return STATUS_SUCCESS;
    }
    if (WdfRequestIsCanceled(r)) {
        if (d.locked == owner) unlockBus(d);
        return STATUS_CANCELLED;
    }
    if (p.Type == SpbRequestTypeLockController) {
        if (d.locked) return STATUS_DEVICE_BUSY;
        U rc = begin(d, t);
        if (rc) return status(rc);
        if (WdfRequestIsCanceled(r)) return status(finish(d, cancelled));
        // Request came from SpbCx's power-managed queue so device is already in D0.
        // Hold StopIdle across LockController..UnlockController so S0 idle cannot tear down the stretch.
        auto idleSt = WdfDeviceStopIdle(d.dev, FALSE);
        if (!NT_SUCCESS(idleSt) || idleSt == STATUS_PENDING) {
            if (idleSt == STATUS_PENDING) WdfDeviceResumeIdle(d.dev);
            (void)finish(d, cancelled);
            return idleSt == STATUS_PENDING ? STATUS_DEVICE_NOT_READY : idleSt;
        }
        d.lockPinned = true;
        d.locked = owner;
    } else {
        if (d.locked && d.locked != owner) return STATUS_DEVICE_BUSY;
        if (!d.locked && p.Position != SpbRequestSequencePositionSingle && p.Type != SpbRequestTypeSequence)
            return STATUS_IO_TIMEOUT;
        auto start = Pace::now();
        U rc = transfer(d, r, t, p, bytes);
        if (rc || !d.locked) rc = finish(d, rc);
        record(d, rc, start);
        if (rc) {
            d.locked = nullptr;
            return status(rc);
        }
    }
    if (d.locked) {
        d.expiry = Pace::now() + 1000000;
        WdfTimerStart(d.watchdog, WDF_REL_TIMEOUT_IN_MS(1000));
    }
    return STATUS_SUCCESS;
}
// The SpbCx queue is sequential. Complete only after releasing the passive
// gate, so inline dispatch of the next request cannot recurse into our locks.
void run(WDFWORKITEM item) {
    auto &d = *get(static_cast<WDFDEVICE>(WdfWorkItemGetParentObject(item)));
    auto r = d.request;
    size_t bytes = 0;
    NTSTATUS st;
    {
        Guard guard(d.gate);
        st = execute(d, r, bytes);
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
void other(WDFDEVICE, SPBTARGET, SPBREQUEST r, size_t, size_t, ULONG) {
    SpbRequestComplete(r, STATUS_NOT_SUPPORTED);
}
NTSTATUS connect(WDFDEVICE device, SPBTARGET t) {
    auto &d = *get(device);
    Guard guard(d.gate);
    SPB_CONNECTION_PARAMETERS params;
    SPB_CONNECTION_PARAMETERS_INIT(&params);
    SpbTargetGetConnectionParameters(t, &params);
    auto rh = static_cast<PRH_QUERY_CONNECTION_PROPERTIES_OUTPUT_BUFFER>(params.ConnectionParameters);
    static_assert(sizeof(PNP_SERIAL_BUS_DESCRIPTOR) == 12);
    if (!d.desc || !rh || !spbfifo::parse(rh->ConnectionProperties, rh->PropertiesLength,
                                           d.desc->slot, *target(t)))
        return STATUS_NOT_SUPPORTED;
    ++d.stats.targets;
    return STATUS_SUCCESS;
}
void disconnect(WDFDEVICE device, SPBTARGET t) {
    auto &d = *get(device);
    Guard guard(d.gate);
    if (d.locked == t) unlockBus(d);
    if (d.stats.targets) --d.stats.targets;
}
U probe(Controller &d, WDFREQUEST req, SpbProbe &out, U addr, uint8_t reg, U expected) {
    Target t{d.desc->slot, addr, 400};
    uint8_t value = 0;
    out.address = addr;
    out.before = interrupts(d);
    auto since = Pace::now();
    U rc = begin(d, t);
    if (!rc && !t.bus)
        rc = phase(d, t, {&reg, 1, false}, true, req);
    if (!rc)
        rc = phase(d, t, {&value, 1, true}, false, req);
    rc = finish(d, rc);
    out.after = interrupts(d);
    out.value = value;
    if ((!rc || rc == EPII2C_NACK) && out.after == out.before)
        rc = EPII2C_TIMEOUT;
    if (!rc && !t.bus && value != expected) rc = EPII2C_PROTOCOL;
    record(d, rc, since);
    out.result = rc;
    return rc;
}
NTSTATUS diagnostic(Hub &h, WDFREQUEST r, ULONG code, size_t in, size_t out, size_t &bytes) {
    if (code == SPB_TEST && in == sizeof(U) && out == sizeof(SpbTest)) {
        U *input;
        auto st = WdfRequestRetrieveInputBuffer(r, in, reinterpret_cast<void **>(&input), nullptr);
        if (!NT_SUCCESS(st)) return st;
        U slot = *input;
        if (slot != 0 && slot != 2) return STATUS_INVALID_PARAMETER;
        SpbTest *test;
        st = WdfRequestRetrieveOutputBuffer(r, out, reinterpret_cast<void **>(&test), nullptr);
        if (!NT_SUCCESS(st)) return st;
        U w = slot / 2;
        Controller *ptr = nullptr;
        st = acquireLease(h, w, ptr);
        if (!NT_SUCCESS(st)) return st;
        {
            auto &d = *ptr;
            Guard g(d.gate);
            if (!d.online || d.locked)
                st = STATUS_DEVICE_BUSY;
            else {
                RtlZeroMemory(test, out);
                test->slot = slot;
                test->count = 1;
                if (!slot) {
                    U rc = probe(d, r, test->probe[0], 0x20, 0x70, 2);
                    if (rc == EPII2C_OK || rc == EPII2C_NACK || rc == EPII2C_PROTOCOL) {
                        test->count = 2;
                        probe(d, r, test->probe[1], 0x42, 0, 0xf1);
                    }
                } else {
                    probe(d, r, test->probe[0], 0x28, 0, 0);
                }
                if (WdfRequestIsCanceled(r)) st = STATUS_CANCELLED;
            }
        }
        releaseLease(h, w, ptr);
        if (NT_SUCCESS(st)) bytes = out;
        return st;
    }
    Guard registryLock(h.mutex);
    if (code == QUP_POWER_INFO && !in && out == sizeof(PowerPair)) {
        PowerPair *pair;
        auto st = WdfRequestRetrieveOutputBuffer(r, out, (void **)&pair, nullptr);
        if (!NT_SUCCESS(st)) return st;
        *pair = {};
        for (U i = 0; i < 2; ++i) {
            auto d = h.ports[i];
            if (d) {
                Guard g(d->gate);
                d->hw.power.snapshot(i, pair->w[i]);
                if (!pair->w[i].wrapper_d0) {
                    pair->w[i] = d->pepInfo;
                    pair->w[i].lease_status = pep::unavailable;
                }
            } else pair->w[i].lease_status = pep::unavailable;
        }
        bytes = out;
        return STATUS_SUCCESS;
    }
    if (code == SPB_INFO && !in && (out == sizeof(SpbInfo) || out == sizeof(SpbStats)*2)) {
        SpbInfo *info;
        auto st = WdfRequestRetrieveOutputBuffer(r, out, reinterpret_cast<void **>(&info), nullptr);
        if (!NT_SUCCESS(st)) return st;
        RtlZeroMemory(info, out);
        if (out == sizeof(SpbInfo)) {
            info->version[0] = 1;
            info->version[3] = 11;
        }
        for (U i = 0; i < 2; ++i) {
            auto ptr = h.ports[i];
            if (!ptr) continue;
            auto &d = *ptr;
            Guard g(d.gate);
            auto &s = info->bus[i];
            if (d.online) WdfInterruptAcquireLock(d.irq);
            s = d.stats;
            if (d.online) WdfInterruptReleaseLock(d.irq);
            s.slot = d.desc->slot;
            s.gsi = d.desc->gsi;
            s.present = 1;
            s.online = d.online;
            s.quarantined = d.bus().quarantine;
            if (d.online) {
                auto &a = d.hw.ahb[d.desc->wrapper];
                s.vote2 = d.hw.vote.read(qup::kActiveQupSocProfile.gccVote2ByteOff);
                s.cbcr = a.read(d.desc->se_cbcr_off);
                s.cmd = a.read(d.desc->se_cmd_rcgr_off);
                s.dfs = a.read(d.desc->se_cmd_rcgr_off + 20);
            }
        }
    } else return STATUS_INVALID_PARAMETER;
    bytes = out;
    return STATUS_SUCCESS;
}
void control(WDFQUEUE q, WDFREQUEST r, size_t out, size_t in, ULONG code) {
    size_t bytes = 0;
    auto st = diagnostic(hub(WdfIoQueueGetDevice(q)), r, code, in, out, bytes);
    WdfRequestCompleteWithInformation(r, st, bytes);
}
void diagInternalControl(WDFQUEUE q, WDFREQUEST r, size_t, size_t in, ULONG code) {
    if (WdfRequestGetRequestorMode(r) != KernelMode || in != sizeof(U) ||
        (code != EPII2CSPB_LEASE_ACQUIRE && code != EPII2CSPB_LEASE_RELEASE)) {
        WdfRequestComplete(r, STATUS_INVALID_DEVICE_REQUEST);
        return;
    }
    auto fo = WdfRequestGetFileObject(r);
    auto *lf = fo ? leaseFile(fo) : nullptr;
    if (!lf) {
        WdfRequestComplete(r, STATUS_INVALID_HANDLE);
        return;
    }
    U *input = nullptr;
    auto st = WdfRequestRetrieveInputBuffer(r, sizeof(U), reinterpret_cast<void **>(&input), nullptr);
    if (!NT_SUCCESS(st) || *input >= 2) {
        WdfRequestComplete(r, NT_SUCCESS(st) ? STATUS_INVALID_PARAMETER : st);
        return;
    }
    auto &h = hub(WdfIoQueueGetDevice(q));
    U w = *input;
    Controller *d = nullptr;
    if (code == EPII2CSPB_LEASE_ACQUIRE) {
        {
            Guard lock(h.files);
            if (!lf->reserve(w)) st = STATUS_DEVICE_BUSY;
        }
        if (NT_SUCCESS(st)) {
            st = acquireLease(h, w, d);
            Guard lock(h.files);
            if (lf->commit(w, d))
                d = nullptr;
            else
                st = STATUS_FILE_CLOSED;
        }
    } else {
        Guard lock(h.files);
        d = lf->take(w);
        if (!d) st = STATUS_INVALID_DEVICE_STATE;
    }
    // Also undo a successful wake if cleanup raced the blocking acquire.
    if (d) releaseLease(h, w, d);
    WdfRequestComplete(r, st);
}
void diagCleanup(WDFFILEOBJECT file) {
    auto *lf = leaseFile(file);
    auto &h = hub(WdfFileObjectGetDevice(file));
    Controller *drop[2];
    {
        Guard lock(h.files);
        lf->closed = true;
        for (U w = 0; w < 2; ++w) drop[w] = lf->take(w);
    }
    for (U w = 0; w < 2; ++w)
        if (drop[w]) releaseLease(h, w, drop[w]);
}
NTSTATUS publish(WDFDEVICE dev, Controller &d) {
    auto &h = hub(dev);
    Guard guard(h.mutex);
    U idx = d.desc->slot / 2;
    auto &entry = h.ports[idx];
    if (entry) return STATUS_DEVICE_BUSY;
    if (!h.diag) {
        DECLARE_CONST_UNICODE_STRING(name, SPB_DIAG_NAME);
        DECLARE_CONST_UNICODE_STRING(link, SPB_DIAG_LINK);
        auto init = WdfControlDeviceInitAllocate(WdfDeviceGetDriver(dev), &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
        if (!init) return STATUS_INSUFFICIENT_RESOURCES;
        WdfDeviceInitSetIoType(init, WdfDeviceIoBuffered);
        WDF_FILEOBJECT_CONFIG fileCfg;
        WDF_FILEOBJECT_CONFIG_INIT(&fileCfg, nullptr, diagCleanup, diagCleanup);
        WDF_OBJECT_ATTRIBUTES fileAttr;
        WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&fileAttr, LeaseFile);
        WdfDeviceInitSetFileObjectConfig(init, &fileCfg, &fileAttr);
        WDF_OBJECT_ATTRIBUTES attr;
        WDF_OBJECT_ATTRIBUTES_INIT(&attr);
        attr.ExecutionLevel = WdfExecutionLevelPassive;
        auto st = WdfDeviceInitAssignName(init, &name);
        WDFDEVICE diag = nullptr;
        if (NT_SUCCESS(st)) st = WdfDeviceCreate(&init, &attr, &diag);
        if (init) WdfDeviceInitFree(init);
        if (!NT_SUCCESS(st)) return st;
        WDF_IO_QUEUE_CONFIG cfg;
        // Parallel dispatch prevents head-of-line deadlock between concurrent acquire/wake and release.
        WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&cfg, WdfIoQueueDispatchParallel);
        cfg.PowerManaged = WdfFalse;
        cfg.EvtIoDeviceControl = control;
        cfg.EvtIoInternalDeviceControl = diagInternalControl;
        st = WdfIoQueueCreate(diag, &cfg, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
        if (NT_SUCCESS(st)) st = WdfDeviceCreateSymbolicLink(diag, &link);
        if (!NT_SUCCESS(st)) {
            WdfObjectDelete(diag);
            return st;
        }
        WdfControlFinishInitializing(diag);
        h.diag = diag;
    }
    ExReInitializeRundownProtection(&h.rundown[idx]);
    h.removing[idx] = false;
    h.leaving[idx] = false;
    entry = &d;
    d.published = true;
    return STATUS_SUCCESS;
}
NTSTATUS enter(WDFDEVICE dev, WDF_POWER_DEVICE_STATE) {
    auto &d = *get(dev);
    Guard guard(d.gate);
    auto c = d.lease();
    if (!c.acquire()) return STATUS_DEVICE_NOT_READY;
    bool ok = d.engine.quiesce(d.bus().se, c);
    c.release(false);
    d.bus().quarantine = !ok;
    return ok ? STATUS_SUCCESS : STATUS_DEVICE_NOT_READY;
}
// KMDF can register PoFx after the first interrupt-enable callback.
// Rendezvous without waiting in either callback. Subsequent D0 entries
// can reuse the registration until KMDF explicitly withdraws it.
NTSTATUS admit(Controller &d) {
    if (!d.entered || !d.pepInfo.pofx_registered || d.online) return STATUS_SUCCESS;
    if (!d.lease().ready()) return STATUS_DEVICE_NOT_READY;
    if (!d.desc->wrapper) {
        Lease audio{d.hw, d.hw.buses[1],
                    qup::kActiveQupSocProfile.ses[qup::kActiveQupSocProfile.audioI2cSeSlot], 2};
        if (!audio.ready()) return STATUS_DEVICE_NOT_READY;
    }
    auto st = d.hw.power.publish(d.desc->wrapper, d.pepInfo);
    d.online = NT_SUCCESS(st);
    return st;
}
NTSTATUS registered(WDFDEVICE dev, POHANDLE handle) {
    auto &d = *get(dev);
    Guard guard(d.gate);
    d.pepInfo.pofx_registered = handle != nullptr;
    d.pepInfo.pofx_status = handle ? 0 : pep::unavailable;
    return handle ? admit(d) : STATUS_DEVICE_NOT_READY;
}
void unregistering(WDFDEVICE dev, POHANDLE) {
    auto &d = *get(dev);
    Guard guard(d.gate);
    d.pepInfo.pofx_registered = 0;
    d.online = false;
    if (d.desc && d.hw.power.published)
        d.pepInfo.pofx_status = U(d.hw.power.withdraw(d.desc->wrapper));
}
NTSTATUS online(WDFDEVICE dev, WDF_POWER_DEVICE_STATE) {
    auto &d = *get(dev);
    Guard guard(d.gate);
    d.entered = true;
    return admit(d);
}
NTSTATUS leave(WDFDEVICE dev, WDF_POWER_DEVICE_STATE targetState) {
    auto &d = *get(dev);
    bool markedLeaving = false;
    U leaveIdx = 0;
    if (d.desc) {
        auto &h = hub(dev);
        Guard m(h.mutex);
        U idx = d.desc->slot / 2;
        if (h.ports[idx] == &d) {
            if (targetState == WdfPowerDeviceD3Final)
                h.removing[idx] = true;
            h.leaving[idx] = true;
            markedLeaving = true;
            leaveIdx = idx;
        }
    }
    Guard guard(d.gate);
    d.entered = d.online = false;
    unlockBus(d);
    auto st = d.hw.power.withdraw(d.desc->wrapper);
    if (markedLeaving) {
        auto &h = hub(dev);
        Guard m(h.mutex);
        h.leaving[leaveIdx] = false;
    }
    return st;
}
NTSTATUS release(WDFDEVICE dev, WDFCMRESLIST) {
    auto &d = *get(dev);
    if (d.published) {
        auto &h = hub(dev);
        U idx = d.desc->slot / 2;
        {
            Guard guard(h.mutex);
            h.removing[idx] = true;
        }
        ExWaitForRundownProtectionRelease(&h.rundown[idx]);
        WDFDEVICE remove = nullptr;
        {
            Guard guard(h.mutex);
            h.ports[idx] = nullptr;
            d.published = false;
            if (!h.ports[0] && !h.ports[1]) {
                remove = h.diag;
                h.diag = nullptr;
            }
        }
        if (remove) WdfObjectDelete(remove);
    }
    WdfWorkItemFlush(d.work);
    WdfTimerStop(d.watchdog, TRUE);
    Guard guard(d.gate);
    if (d.irq) {
        WdfObjectDelete(d.irq);
        d.irq = nullptr;
    }
    if (d.desc) {
        auto &b = d.bus();
        for (auto &pin : b.pin) pin.close();
        b.se.close();
    }
    for (auto &a : d.hw.ahb) a.close();
    d.hw.cores.close();
    d.hw.vote.close();
    if (d.desc && d.hw.power.published) {
        auto st = d.hw.power.withdraw(d.desc->wrapper);
        if (!NT_SUCCESS(st)) return st;
    }
    d.hw.power.close();
    d.hw.locks.close();
    d.entered = d.online = false;
    d.desc = nullptr;
    return STATUS_SUCCESS;
}
NTSTATUS prepare(WDFDEVICE dev, WDFCMRESLIST raw, WDFCMRESLIST translated) {
    auto &d = *get(dev);
    const int expected = d.expected;
    NTSTATUS st;
    PCM_PARTIAL_RESOURCE_DESCRIPTOR ir = nullptr, it = nullptr;
    uint64_t base = 0;
    for (ULONG i = 0; i < WdfCmResourceListGetCount(translated); ++i) {
        auto r = WdfCmResourceListGetDescriptor(raw, i);
        auto t = WdfCmResourceListGetDescriptor(translated, i);
        if (!r || !t) return STATUS_NOT_SUPPORTED;
        if (t->Type == CmResourceTypeMemory && t->u.Memory.Length >= qup::kActiveQupSocProfile.pageSize &&
            ULONGLONG(t->u.Memory.Start.QuadPart) == qup::kActiveQupSocProfile.ses[expected].se_phys) {
            if (base) return STATUS_NOT_SUPPORTED;
            base = ULONGLONG(t->u.Memory.Start.QuadPart);
        }
        if (t->Type == CmResourceTypeInterrupt && r->Type == CmResourceTypeInterrupt &&
            r->u.Interrupt.Vector == qup::kActiveQupSocProfile.ses[expected].gsi) {
            if (ir) return STATUS_NOT_SUPPORTED;
            ir = r;
            it = t;
        }
    }
    if (!ir || spbfifo::slot(base, ir->u.Interrupt.Vector) != expected)
        return STATUS_NOT_SUPPORTED;
    const auto &soc = qup::kActiveQupSocProfile;
    d.desc = &soc.ses[expected];
    auto &b = d.bus();
    auto &hw = d.hw;
    auto w = d.desc->wrapper;
    if (!hw.power.open() || !hw.locks.open() || !hw.vote.map() ||
        !hw.cores.map(soc.gccCoresPagePa) ||
        !hw.ahb[w].map(soc.gccBase + soc.wrappers[w].ahb_page_off) || !b.se.map(base))
        return STATUS_INSUFFICIENT_RESOURCES;
    for (U i = 0; i < 2; ++i)
        if (!b.pin[i].map(soc.tlmmBase + d.desc->pins[i] * soc.pageSize))
            return STATUS_INSUFFICIENT_RESOURCES;
    WDF_INTERRUPT_CONFIG ic;
    WDF_INTERRUPT_CONFIG_INIT(&ic, isr, dpc);
    ic.InterruptRaw = ir;
    ic.InterruptTranslated = it;
    ic.AutomaticSerialization = FALSE;
    st = WdfInterruptCreate(dev, &ic, WDF_NO_OBJECT_ATTRIBUTES, &d.irq);
    return NT_SUCCESS(st) ? publish(dev, d) : st;
}
NTSTATUS add(WDFDRIVER, PWDFDEVICE_INIT init) {
    auto st = SpbDeviceInitConfig(init);
    if (!NT_SUCCESS(st)) return st;
    WDF_PNPPOWER_EVENT_CALLBACKS power;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&power);
    power.EvtDevicePrepareHardware = prepare;
    power.EvtDeviceReleaseHardware = release;
    power.EvtDeviceD0Entry = enter;
    power.EvtDeviceD0EntryPostInterruptsEnabled = online;
    power.EvtDeviceD0ExitPreInterruptsDisabled = leave;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &power);
    WDF_OBJECT_ATTRIBUTES a;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&a, Controller);
    a.ExecutionLevel = WdfExecutionLevelPassive;
    WDFDEVICE dev;
    st = WdfDeviceCreate(&init, &a, &dev);
    if (!NT_SUCCESS(st)) return st;
    auto &d = *get(dev);
    d.dev = dev;
    WDF_DEVICE_PROPERTY_DATA prop;
    WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &DEVPKEY_Device_InstanceId);
    WCHAR id[128] = {};
    ULONG bytes = 0;
    DEVPROPTYPE type = 0;
    st = WdfDeviceQueryPropertyEx(dev, &prop, sizeof(id), id, &bytes, &type);
    if (!NT_SUCCESS(st) || type != DEVPROP_TYPE_STRING || bytes < 2 || bytes > sizeof(id) || bytes % sizeof(WCHAR) ||
        id[bytes / sizeof(WCHAR) - 1]) return STATUS_NOT_SUPPORTED;
    UNICODE_STRING actual;
    RtlInitUnicodeString(&actual, id);
    UNICODE_STRING i2c2, ic10;
    RtlInitUnicodeString(&i2c2, qup::kActiveQupSocProfile.pepConsumers[U(pep::Node::I2C2)].instance_id);
    RtlInitUnicodeString(&ic10, qup::kActiveQupSocProfile.pepConsumers[U(pep::Node::IC10)].instance_id);
    int expected = RtlEqualUnicodeString(&actual, &i2c2, TRUE) ? int(qup::kActiveQupSocProfile.sharedI2cSeSlot) :
                   RtlEqualUnicodeString(&actual, &ic10, TRUE) ? int(qup::kActiveQupSocProfile.nfcI2cSeSlot) : -1;
    if (expected < 0) return STATUS_NOT_SUPPORTED;
    d.expected = expected;
    st = pep::registerNode(dev, expected ? pep::Node::IC10 : pep::Node::I2C2, d.pepInfo);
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
    KeInitializeEvent(&d.event, SynchronizationEvent, FALSE);
    WDF_OBJECT_ATTRIBUTES_INIT(&a);
    a.ParentObject = dev;
    st = WdfWaitLockCreate(&a, &d.gate);
    if (NT_SUCCESS(st)) st = WdfWaitLockCreate(&a, &d.hw.lock);
    if (!NT_SUCCESS(st)) return st;
    WDF_WORKITEM_CONFIG work;
    WDF_WORKITEM_CONFIG_INIT(&work, run);
    work.AutomaticSerialization = FALSE;
    st = WdfWorkItemCreate(&work, &a, &d.work);
    if (!NT_SUCCESS(st)) return st;
    WDF_TIMER_CONFIG timer;
    WDF_TIMER_CONFIG_INIT(&timer, expire);
    timer.AutomaticSerialization = FALSE;
    a.ExecutionLevel = WdfExecutionLevelPassive;
    st = WdfTimerCreate(&timer, &a, &d.watchdog);
    if (!NT_SUCCESS(st)) return st;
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
    if (!NT_SUCCESS(st)) return st;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&a, Target);
    SpbControllerSetTargetAttributes(dev, &a);
    SpbControllerSetIoOtherCallback(dev, other, nullptr);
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
    if (!NT_SUCCESS(st)) return st;
    auto *h = registry(driver);
    ExInitializeRundownProtection(&h->rundown[0]);
    ExInitializeRundownProtection(&h->rundown[1]);
    WDF_OBJECT_ATTRIBUTES_INIT(&a);
    a.ParentObject = driver;
    st = WdfWaitLockCreate(&a, &h->mutex);
    if (!NT_SUCCESS(st)) return st;
    return WdfWaitLockCreate(&a, &h->files);
}
