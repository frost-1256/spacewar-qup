// SPDX-License-Identifier: MIT
// Independent open-source SM7325 GENI UART driver based on reverse engineering.
#include <ntddk.h>
#include <wdf.h>
#include <ntstrsafe.h>
#include <initguid.h>
#include <ntddser.h>
#include <devpkey.h>
#include "../core/qup_geni_core.hxx"
#include "../core/vote_bank.hxx"
#include "../core/geni_uart.hxx"
#include "../core/uart_pofx.hxx"
namespace {
using namespace uart;
struct Page {
    PULONG base;
    bool map(uint64_t pa) {
        PHYSICAL_ADDRESS addr;
        addr.QuadPart = pa;
        base = static_cast<PULONG>(MmMapIoSpaceEx(addr, PAGE_SIZE, PAGE_READWRITE | PAGE_NOCACHE));
        return base != nullptr;
    }
    void close() {
        if (base)
            MmUnmapIoSpace(base, PAGE_SIZE);
        base = nullptr;
    }
    U read(U off = 0) { return READ_REGISTER_ULONG(base + (off & 4095) / 4); }
    void write(U off, U v) { WRITE_REGISTER_ULONG(base + (off & 4095) / 4, v); }
    void stall() { KeStallExecutionProcessor(1); }
};
struct Clocks {
    pep::Fx fx;
    Page root, core, pin[4];
    qup::VotePage vote;
    const qup::SeDescriptor *d;
    Stage failure;
    bool map(const qup::SeDescriptor &descriptor) {
        d = &descriptor;
        if (!vote.map() || !root.map(0x117000) || !core.map(0x123000))
            return false;
        for (U i = 0; i < d->pin_count; i++)
            if (!pin[i].map(qup::kTlmmBase + d->pins[i] * 4096u))
                return false;
        return true;
    }
    bool pins(bool active) {
        bool ok = true;
        for (U i = 0; i < d->pin_count; i++) {
            U before = pin[i].read();
            if (before == ~0u) {
                ok = false;
                continue;
            }
            U desired = (before & ~0x3ffu) | pinCtl(d->local_se == 7, i, active);
            pin[i].write(0, desired);
            if (pin[i].read() != desired)
                ok = false;
        }
        return ok;
    }
    bool release() {
        fx.release();
        return true;
    }
    void close() {
        release();
        fx.close();
        for (auto &p : pin)
            p.close();
        root.close();
        core.close();
        vote.close();
    }
    bool alive() {
        if (!fx.info.f0_active || !qup::wrapperReady(vote, core, 0, d->vote_mask))
            return false;
        U m = root.read(4), s = root.read(8);
        return (!(m >> 31) || (m & 2)) && (!(s >> 31) || (s & 2)) &&
               !((core.read() | core.read(8) | root.read(d->se_cbcr_off)) >> 31) &&
               !(root.read(d->se_cmd_rcgr_off) & 0x80000001);
    }
    bool acquire() {
        failure = Stage::VoteLock;
        if (!fx.acquire()) return false;
        failure = Stage::ClockTimeout;
        for (U i = 0; i < 2000; ++i) {
            if (alive()) {
                root.stall();
                if (alive())
                    return true;
            }
            root.stall();
        }
        release();
        return false;
    }
    bool set(const Rate &a) {
        if (!fx.set(a.root)) return false;
        // PEP acknowledgement is not an RCG UPDATE completion barrier.
        // Only poll GCC while the SE is masked and RX is stopped.
        for (U i = 0; i < 200; ++i) {
            if (alive()) return true;
            root.stall();
        }
        return false;
    }
};
struct Pending {
    WDFREQUEST req;
    Byte *buf;
    U length, pos;
    uint64_t end, last;
    U interval;
    bool immediate, first;
};
struct Device {
    Port port;
    Page se;
    Clocks clocks;
    WDFINTERRUPT irq, wake;
    WDFTIMER timer;
    WDFQUEUE reads, writes;
    WDFWAITLOCK config;
    KSPIN_LOCK spin;
    Pending read, write, wait, counter;
    uint64_t counterTarget;
    bool single;
    volatile LONG wakeArmed;
    SERIAL_TIMEOUTS timeouts;
    SERIAL_CHARS chars;
    SERIAL_HANDFLOW hand;
    ULONG modem;
    U mi, si;
    IrqBudget budget;
    EPIUART_REGS history;
    bool pendingIrq;
    bool accept, handoff, moving, link, opened, resume, paused, failed;
    volatile LONG wakeCount;
};
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(Device, context)
struct Guard {
    Device &d;
    KIRQL old;
    explicit Guard(Device &device) : d(device) { KeAcquireSpinLock(&d.spin, &old); }
    ~Guard() { KeReleaseSpinLock(&d.spin, old); }
};
struct Passive {
    Device &d;
    explicit Passive(Device &device) : d(device) { WdfWaitLockAcquire(d.config, nullptr); }
    ~Passive() { WdfWaitLockRelease(d.config); }
};
uint64_t now() { return KeQueryInterruptTime() / 10000; }
struct Done {
    struct Entry {
        WDFREQUEST r;
        NTSTATUS status;
        U n;
    };
    Entry items[4];
    U used;
    void finish(Pending &p, NTSTATUS status, U n) {
        if (!p.req || WdfRequestUnmarkCancelable(p.req) == STATUS_CANCELLED)
            return;
        items[used++] = {p.req, status, n};
        p = {};
    }
    void complete() {
        for (U i = 0; i < used; i++)
            WdfRequestCompleteWithInformation(items[i].r, items[i].status, items[i].n);
    }
};
Device &from(WDFREQUEST r) { return *context(WdfIoQueueGetDevice(WdfRequestGetIoQueue(r))); }
// Called under Guard. Hold the interrupt lock only for handoff, never while
// polling CANCEL/ABORT. Preserve pending work from the other sequencer.
bool purgeLocked(Device &d, bool rx) {
    if (d.moving)
        return false;
    WdfInterruptAcquireLock(d.irq);
    const bool resume = d.accept;
    d.accept = false;
    if (rx)
        d.si = 0;
    else
        d.mi &= ~(txFaults | txWatermark | 1u);
    if (d.port.stats.clock && d.clocks.alive()) {
        d.se.write(0xe1c, 0);
        (void)d.se.read(0xe1c);
    }
    d.handoff = true;
    WdfInterruptReleaseLock(d.irq);
    bool ok = d.port.purgeChecked(d.se, d.clocks, rx);
    WdfInterruptAcquireLock(d.irq);
    d.handoff = false;
    d.accept = ok && resume && d.port.stats.clock && d.clocks.alive();
    if (d.accept)
        d.se.write(0xe1c, pioIrqs);
    else if (resume)
        ok = false;
    WdfInterruptReleaseLock(d.irq);
    if (!ok)
        d.failed = true;
    return ok;
}
void cancel(WDFREQUEST r) {
    auto &d = from(r);
    {
        Guard lock(d);
        if (d.write.req == r) {
            if (!d.moving && !purgeLocked(d, false))
                d.failed = true;
            d.write = {};
        }
        if (d.read.req == r)
            d.read = {};
        if (d.wait.req == r)
            d.wait = {};
        if (d.counter.req == r)
            d.counter = {};
    }
    WdfRequestComplete(r, STATUS_CANCELLED);
}
void stopRequest(WDFQUEUE, WDFREQUEST r, ULONG) {
    auto &d = from(r);
    Done done = {};
    {
        Guard lock(d);
        if (d.write.req == r) {
            if (!d.moving && !purgeLocked(d, false))
                d.failed = true;
            done.finish(d.write, STATUS_CANCELLED, 0);
        }
        if (d.read.req == r)
            done.finish(d.read, STATUS_CANCELLED, 0);
        if (d.wait.req == r)
            done.finish(d.wait, STATUS_CANCELLED, 0);
        if (d.counter.req == r)
            done.finish(d.counter, STATUS_CANCELLED, 0);
    }
    done.complete();
}
// The ISR masks routing while the DPC owns the FIFO. Snapshots are transferred
// under the interrupt lock. Completion and ring state use the lower-level spin lock.
BOOLEAN isr(WDFINTERRUPT irq, ULONG) {
    auto &d = *context(WdfInterruptGetDevice(irq));
    // During the passive handoff routing is already masked and flushed.
    // A delayed GIC delivery must not race the final VOTE2 release.
    if (d.handoff)
        return TRUE;
    if (!d.clocks.alive()) {
        // No SE access with a missing parent. Queue only one outstanding fault.
        ++d.history.lost;
        if (d.accept && !d.pendingIrq) {
            d.pendingIrq = true;
            WdfInterruptQueueDpcForIsr(irq);
        }
        return TRUE;
    }
    if (!d.accept) {
        // The GSI is exclusive. Acknowledge even if the inherited source is
        // disabled locally. Do not queue work for a closed port.
        Port::ackIdle(d.se);
        return TRUE;
    }
    d.se.write(0xe1c, 0);
    (void)d.se.read(0xe1c);
    U m = d.se.read(0x610) & d.se.read(0x614), s = d.se.read(0x640) & d.se.read(0x644);
    d.pendingIrq = true;
    d.history.last_m = m;
    d.history.last_s = s;
    if (!(m | s)) ++d.history.empty;
    d.mi |= m;
    d.si |= s;
    if (s)
        d.se.write(0x648, s);
    if (m)
        d.se.write(0x618, m);
    (void)d.se.read(0xe1c);
    WdfInterruptQueueDpcForIsr(irq);
    return TRUE;
}
void pump(Device &d) {
    Done done = {};
    {
        Guard lock(d);
        if (d.moving)
            return;
        auto &p = d.port;
        auto &se = d.se;
        if (!p.stats.clock) {
            // A private clock-off must not suspend the client's wall-clock timeout.
            auto &r = d.read;
            auto t = now();
            if (r.req) {
                U n = p.pop(se, r.buf + r.pos, r.length - r.pos);
                r.pos += n;
                if (n)
                    r.last = t;
                if (r.pos == r.length || r.immediate || (r.first && r.pos))
                    done.finish(r, STATUS_SUCCESS, r.pos);
                else if ((r.end && t >= r.end) || (r.pos && r.interval && t - r.last >= r.interval))
                    done.finish(r, STATUS_TIMEOUT, r.pos);
            }
            if (d.counter.req && d.counter.end && t >= d.counter.end)
                done.finish(d.counter, STATUS_SERIAL_COUNTER_TIMEOUT, 0);
            if ((r.req && (r.end || (r.pos && r.interval))) || (d.counter.req && d.counter.end))
                WdfTimerStart(d.timer, WDF_REL_TIMEOUT_IN_MS(2));
        } else if (!d.clocks.alive()) {
            WdfInterruptAcquireLock(d.irq);
            d.accept = false;
            d.pendingIrq = false;
            WdfInterruptReleaseLock(d.irq);
            d.failed = true;
            d.single = false;
            done.finish(d.write, STATUS_DEVICE_POWER_FAILURE, 0);
            done.finish(d.read, STATUS_DEVICE_POWER_FAILURE, 0);
            done.finish(d.wait, STATUS_DEVICE_POWER_FAILURE, 0);
            done.finish(d.counter, STATUS_DEVICE_POWER_FAILURE, 0);
        } else {
            WdfInterruptAcquireLock(d.irq);
            U m = d.mi, s = d.si;
            const bool delivered = d.pendingIrq;
            d.pendingIrq = false;
            d.mi = d.si = 0;
            WdfInterruptReleaseLock(d.irq);
            if (delivered) ++p.stats.irq;
            const auto priorRx = p.stats.rx, priorTx = p.stats.tx;
            const U priorPos = d.write.pos;
            d.history.last_fifo = se.read(0x804);
            bool valid = !(s || (d.history.last_fifo & 0x1ffffff)) || p.drain(se, s);
            p.cts(se);
            auto t = now();
            auto &w = d.write;
            if (d.single && (m & (txFaults | 1u))) {
                d.single = false;
                if (m & 1)
                    p.finished(1);
                else {
                    p.fault(4);
                    done.finish(d.counter, STATUS_IO_DEVICE_ERROR, 0);
                }
                m &= ~(txFaults | 1u);
            }
            if (d.counter.req) {
                if (w.req)
                    done.finish(d.counter, STATUS_SERIAL_MORE_WRITES, 0);
                else if (p.stats.rx >= d.counterTarget)
                    done.finish(d.counter, STATUS_SUCCESS, 0);
                else if (d.counter.end && t >= d.counter.end)
                    done.finish(d.counter, STATUS_SERIAL_COUNTER_TIMEOUT, 0);
            }
            if (w.req && !d.single) {
                if (!w.pos)
                    m &= ~(txFaults | 1u);
                if ((m & txFaults) || d.failed) {
                    p.fault(4);
                    if (!purgeLocked(d, false))
                        d.failed = true;
                    done.finish(w, STATUS_IO_DEVICE_ERROR, 0);
                } else if (m & 1) {
                    if (w.pos == w.length) {
                        p.finished(w.pos);
                        done.finish(w, STATUS_SUCCESS, w.pos);
                    } else
                        done.finish(w, STATUS_IO_DEVICE_ERROR, 0);
                } else if (w.end && t >= w.end) {
                    if (!purgeLocked(d, false))
                        d.failed = true;
                    done.finish(w, STATUS_TIMEOUT, 0);
                } else if (!d.paused) {
                    if (!w.pos)
                        p.start(se, w.length);
                    p.fill(se, w.buf, w.length, w.pos);
                }
            }
            auto &r = d.read;
            if (r.req) {
                U n = p.pop(se, r.buf + r.pos, r.length - r.pos);
                r.pos += n;
                if (n)
                    r.last = t;
                if (r.pos == r.length || r.immediate || (r.first && r.pos))
                    done.finish(r, STATUS_SUCCESS, r.pos);
                else if ((r.end && t >= r.end) || (r.pos && r.interval && t - r.last >= r.interval))
                    done.finish(r, STATUS_TIMEOUT, r.pos);
            }
            if (d.wait.req && (p.events & p.mask)) {
                *reinterpret_cast<ULONG *>(d.wait.buf) = p.take();
                done.finish(d.wait, STATUS_SUCCESS, 4);
            }
            const bool progress = priorRx != p.stats.rx || priorTx != p.stats.tx || priorPos != w.pos;
            if (delivered || !valid) {
                const bool permit = d.budget.allow(t, progress, valid);
                WdfInterruptAcquireLock(d.irq);
                const bool live = d.clocks.alive();
                if (!permit || !live || d.failed) {
                    d.accept = false;
                    d.failed = true;
                    d.single = false;
                    if (live) Port::silence(se);
                } else if (d.accept && !d.pendingIrq) {
                    se.write(0xe1c, pioIrqs);
                }
                WdfInterruptReleaseLock(d.irq);
                if (d.failed) {
                    done.finish(d.write, STATUS_IO_DEVICE_ERROR, 0);
                    done.finish(d.read, STATUS_IO_DEVICE_ERROR, 0);
                    done.finish(d.wait, STATUS_IO_DEVICE_ERROR, 0);
                    done.finish(d.counter, STATUS_IO_DEVICE_ERROR, 0);
                }
            }
            if (d.write.req || d.read.req || d.wait.req || d.counter.req || d.single)
                WdfTimerStart(d.timer, WDF_REL_TIMEOUT_IN_MS(2));
        }
    }
    done.complete();
}
void dpc(WDFINTERRUPT irq, WDFOBJECT) { pump(*context(WdfInterruptGetDevice(irq))); }
void timeout(WDFTIMER timer) { pump(*context(static_cast<WDFDEVICE>(WdfTimerGetParentObject(timer)))); }
void submit(WDFQUEUE q, WDFREQUEST req, size_t size) {
    auto &d = *context(WdfIoQueueGetDevice(q));
    bool tx = q == d.writes;
    if (!size || size > 0xffffff) {
        WdfRequestComplete(req, size ? STATUS_INVALID_PARAMETER : STATUS_SUCCESS);
        return;
    }
    void *buffer = nullptr;
    NTSTATUS status = tx ? WdfRequestRetrieveInputBuffer(req, size, &buffer, nullptr)
                         : WdfRequestRetrieveOutputBuffer(req, size, &buffer, nullptr);
    if (NT_SUCCESS(status)) {
        Guard lock(d);
        if (d.moving || d.failed || (!d.port.stats.clock && tx))
            status = STATUS_DEVICE_NOT_READY;
        else {
            auto &a = tx ? d.write : d.read;
            auto &t = d.timeouts;
            U mul = tx ? t.WriteTotalTimeoutMultiplier : t.ReadTotalTimeoutMultiplier;
            U c = tx ? t.WriteTotalTimeoutConstant : t.ReadTotalTimeoutConstant;
            a = {};
            a.req = req;
            a.buf = static_cast<Byte *>(buffer);
            a.length = U(size);
            if (!tx) {
                a.immediate = t.ReadIntervalTimeout == MAXULONG && !mul && !c;
                a.first = t.ReadIntervalTimeout == MAXULONG && mul == MAXULONG && c && c != MAXULONG;
                if (a.first)
                    mul = 0;
                a.interval = t.ReadIntervalTimeout == MAXULONG ? 0 : t.ReadIntervalTimeout;
            }
            if (c || mul)
                a.end = now() + c + size * mul;
            status = WdfRequestMarkCancelableEx(req, cancel);
            if (!NT_SUCCESS(status))
                a = {};
        }
    }
    if (!NT_SUCCESS(status))
        WdfRequestComplete(req, status);
    else
        pump(d);
}
// The passive configuration lock serializes D0, private power, wake and line changes.
// Only the short handoff uses the interrupt lock. No section access at elevated IRQL.
NTSTATUS switchPort(Device &d, U state, const Line *line = nullptr, int loop = -1) {
    const auto drainDeadline = now() + 500;
    for (;;) {
        {
            Guard g(d);
            if (!d.write.req && !d.single) {
                d.moving = true;
                break;
            }
        }
        if (now() >= drainDeadline)
            return static_cast<NTSTATUS>(Stage::DrainTimeout);
        LARGE_INTEGER delay;
        delay.QuadPart = -10000;
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
    WdfInterruptAcquireLock(d.irq);
    d.accept = false;
    bool lost = d.port.stats.clock && !d.clocks.alive();
    if (d.port.stats.clock && !lost) {
        d.se.write(0xe1c, 0);
        (void)d.se.read(0xe1c);
    }
    d.mi = d.si = 0;
    d.pendingIrq = false;
    d.budget.consecutive = 0;
    d.handoff = true;
    WdfInterruptReleaseLock(d.irq);
    auto &p = d.port;
    if (lost) {
        d.clocks.pins(false);
        d.clocks.release();
        p.state = 16;
        p.stats.clock = 0;
    }
    bool ok = true;
    if (d.failed && p.stats.clock)
        ok = p.power(d.se, d.clocks, 8);
    if (ok) {
        if ((line || loop >= 0) && p.stats.clock)
            ok = p.reconfigure(d.se, d.clocks, line ? *line : p.line,
                               loop >= 0 ? U(loop) : p.stats.loopback);
        else {
            if (line)
                p.line = *line;
            if (loop >= 0)
                p.stats.loopback = U(loop);
            ok = p.power(d.se, d.clocks, state);
        }
    }
    {
        Guard g(d);
        WdfInterruptAcquireLock(d.irq);
        d.handoff = false;
        if (ok && state == 1 && !d.clocks.alive())
            ok = p.fail(Stage::FinalClock);
        d.accept = ok && state == 1 && d.resume && d.opened && p.stats.clock != 0;
        InterlockedExchange(&d.wakeArmed, p.state == 8 && d.opened ? 1 : 0);
        if (d.accept)
            d.se.write(0xe1c, pioIrqs);
        WdfInterruptReleaseLock(d.irq);
        d.moving = false;
        d.failed = !ok;
    }
    if (ok && d.resume)
        pump(d);
    return ok ? STATUS_SUCCESS : static_cast<NTSTATUS>(p.stage);
}
BOOLEAN gpioWake(WDFINTERRUPT irq, ULONG) {
    auto &d = *context(WdfInterruptGetDevice(irq));
    if (!InterlockedExchange(&d.wakeArmed, 0))
        return TRUE;
    InterlockedIncrement(&d.wakeCount);
    WdfInterruptQueueWorkItemForIsr(irq);
    return TRUE;
}
void wakeWork(WDFINTERRUPT irq, WDFOBJECT) {
    auto &d = *context(WdfInterruptGetDevice(irq));
    Passive lock(d);
    if (d.opened && d.resume && d.port.state == 8)
        (void)switchPort(d, 1);
}

template <class T> bool input(WDFREQUEST r, T &value) {
    PVOID buf = nullptr;
    if (!NT_SUCCESS(WdfRequestRetrieveInputBuffer(r, sizeof(T), &buf, nullptr)))
        return false;
    value = *static_cast<T *>(buf);
    return true;
}
template <class T> NTSTATUS output(WDFREQUEST r, const T &value, size_t &count) {
    PVOID buf = nullptr;
    NTSTATUS status = WdfRequestRetrieveOutputBuffer(r, sizeof(T), &buf, nullptr);
    if (NT_SUCCESS(status)) {
        *static_cast<T *>(buf) = value;
        count = sizeof(T);
    }
    return status;
}
NTSTATUS control(Device &d, WDFREQUEST r, ULONG code, size_t &count, Done &done) {
    auto &p = d.port;
    auto &s = p.stats;
    Line line = p.line;
    ULONG v = 0;
    switch (code) {
    case EPIUART_ON:
    case EPIUART_OFF:
    case EPIUART_PARK:
        return switchPort(d, code == EPIUART_ON ? 1 : code == EPIUART_OFF ? 8 : 16);
    case IOCTL_EPIUART_SET_LOOPBACK:
        if (s.se != 5)
            return STATUS_NOT_SUPPORTED;
        if (!input(r, v) || v > 1)
            return STATUS_INVALID_PARAMETER;
        return switchPort(d, 1, nullptr, int(v));
    case IOCTL_SERIAL_SET_BAUD_RATE: {
        Rate a = {};
        if (!input(r, v) || !rate(v, a) || pep::uartIndex(a.root) == ~0u)
            return STATUS_INVALID_PARAMETER;
        line.baud = v;
        return switchPort(d, 1, &line);
    }
    case IOCTL_SERIAL_SET_LINE_CONTROL: {
        SERIAL_LINE_CONTROL c = {};
        if (!input(r, c) || c.WordLength < 5 || c.WordLength > 8 || c.StopBits > 2 || c.Parity > 2)
            return STATUS_INVALID_PARAMETER;
        line.bits = c.WordLength;
        line.stop = c.StopBits;
        line.parity = c.Parity;
        return switchPort(d, 1, &line);
    }
    case IOCTL_SERIAL_SET_HANDFLOW: {
        SERIAL_HANDFLOW h = {};
        if (!input(r, h))
            return STATUS_BUFFER_TOO_SMALL;
        if (h.FlowReplace & (SERIAL_AUTO_TRANSMIT | SERIAL_AUTO_RECEIVE))
            return STATUS_NOT_SUPPORTED;
        line.flow = s.se == 7 && (h.ControlHandShake & SERIAL_CTS_HANDSHAKE);
        NTSTATUS st = switchPort(d, 1, &line);
        if (!NT_SUCCESS(st))
            return st;
        Guard lock(d);
        if (!d.clocks.alive())
            return STATUS_DEVICE_POWER_FAILURE;
        d.hand = h;
        p.manual = (h.FlowReplace & SERIAL_RTS_MASK) == SERIAL_RTS_HANDSHAKE ? 0
                   : (h.FlowReplace & SERIAL_RTS_CONTROL)                    ? 0x80000001
                                                                             : 0x80000002;
        p.flow(d.se);
        return STATUS_SUCCESS;
    }
    case IOCTL_SERIAL_RESET_DEVICE:
    case IOCTL_SERIAL_APPLY_DEFAULT_CONFIGURATION:
        line = {115200, 8, 0, 0, s.se == 7};
        return switchPort(d, 1, &line);
    case IOCTL_SERIAL_PURGE: {
        if (!input(r, v) || !v || (v & ~15u))
            return STATUS_INVALID_PARAMETER;
        if (v & 1)
            WdfIoQueuePurgeSynchronously(d.writes);
        if (v & 2)
            WdfIoQueuePurgeSynchronously(d.reads);
        NTSTATUS result = STATUS_SUCCESS;
        {
            Guard lock(d);
            if ((v & 5) && d.counter.req)
                done.finish(d.counter, STATUS_CANCELLED, 0);
            if (v & 4) {
                d.single = false;
                if (!purgeLocked(d, false))
                    result = STATUS_IO_DEVICE_ERROR;
                done.finish(d.write, STATUS_CANCELLED, 0);
            }
            if ((v & 8) && NT_SUCCESS(result) && !purgeLocked(d, true))
                result = STATUS_IO_DEVICE_ERROR;
            if (d.failed)
                result = STATUS_IO_DEVICE_ERROR;
        }
        // New requests must not enter between queue cancellation and FIFO reset.
        if (v & 1)
            WdfIoQueueStart(d.writes);
        if (v & 2)
            WdfIoQueueStart(d.reads);
        return result;
    }
    }
    Guard lock(d);
    if (s.clock && code != IOCTL_EPIUART_DIAG && code != QUP_POWER_INFO && code != IOCTL_EPIUART_REGS && !d.clocks.alive())
        return STATUS_DEVICE_POWER_FAILURE;
    switch (code) {
    case IOCTL_EPIUART_REGS: {
        auto &c = d.clocks;
        WdfInterruptAcquireLock(d.irq);
        auto regs = d.history;
        regs.trips = d.budget.trips;
        const U cmd = c.d->se_cmd_rcgr_off;
        regs.cmd_rcgr = c.root.read(cmd);
        regs.cfg_rcgr = c.root.read(cmd + 4);
        regs.m = c.root.read(cmd + 8);
        regs.n = c.root.read(cmd + 12);
        regs.d = c.root.read(cmd + 16);
        regs.cbcr = c.root.read(c.d->se_cbcr_off);
        snapshotSerial(d.se, !d.moving && s.clock && c.alive(), regs);
        WdfInterruptReleaseLock(d.irq);
        return output(r, regs, count);
    }
    case QUP_POWER_INFO: return output(r, d.clocks.fx.info, count);
    case IOCTL_EPIUART_DIAG: {
        auto diag = s;
        diag.vote = d.clocks.vote.read(8);
        diag.wakes = U(d.wakeCount);
        return output(r, diag, count);
    }
    case IOCTL_SERIAL_GET_BAUD_RATE:
        return output(r, line.baud, count);
    case IOCTL_SERIAL_GET_LINE_CONTROL: {
        SERIAL_LINE_CONTROL c = {Byte(line.stop), Byte(line.parity), Byte(line.bits)};
        return output(r, c, count);
    }
    case IOCTL_SERIAL_GET_TIMEOUTS:
        return output(r, d.timeouts, count);
    case IOCTL_SERIAL_SET_TIMEOUTS: {
        SERIAL_TIMEOUTS t = {};
        if (!input(r, t))
            return STATUS_BUFFER_TOO_SMALL;
        if (t.ReadIntervalTimeout == MAXULONG && t.ReadTotalTimeoutMultiplier == MAXULONG &&
            t.ReadTotalTimeoutConstant == MAXULONG)
            return STATUS_INVALID_PARAMETER;
        d.timeouts = t;
        break;
    }
    case IOCTL_SERIAL_GET_CHARS:
        return output(r, d.chars, count);
    case IOCTL_SERIAL_SET_CHARS:
        if (!input(r, d.chars))
            return STATUS_BUFFER_TOO_SMALL;
        p.eventChar = d.chars.EventChar;
        break;
    case IOCTL_SERIAL_GET_HANDFLOW:
        return output(r, d.hand, count);
    case IOCTL_SERIAL_SET_QUEUE_SIZE: {
        SERIAL_QUEUE_SIZE q = {};
        if (!input(r, q))
            return STATUS_BUFFER_TOO_SMALL;
        if (q.InSize > capacity || q.OutSize > 0xffffff)
            return STATUS_INSUFFICIENT_RESOURCES;
        break;
    }
    case IOCTL_SERIAL_GET_WAIT_MASK:
        return output(r, p.mask, count);
    case IOCTL_SERIAL_SET_WAIT_MASK:
        if (!input(r, v))
            return STATUS_BUFFER_TOO_SMALL;
        if (v & ~0x1fffu)
            return STATUS_INVALID_PARAMETER;
        if (d.wait.req) {
            *reinterpret_cast<ULONG *>(d.wait.buf) = 0;
            done.finish(d.wait, STATUS_SUCCESS, 4);
        }
        p.setMask(v);
        break;
    case IOCTL_SERIAL_WAIT_ON_MASK: {
        if (!p.mask || d.wait.req)
            return STATUS_INVALID_PARAMETER;
        void *buf = nullptr;
        if (!NT_SUCCESS(WdfRequestRetrieveOutputBuffer(r, 4, &buf, nullptr)))
            return STATUS_BUFFER_TOO_SMALL;
        if (p.events & p.mask)
            return output(r, p.take(), count);
        d.wait.req = r;
        d.wait.buf = static_cast<Byte *>(buf);
        NTSTATUS st = WdfRequestMarkCancelableEx(r, cancel);
        if (!NT_SUCCESS(st)) {
            d.wait = {};
            return st;
        }
        WdfTimerStart(d.timer, WDF_REL_TIMEOUT_IN_MS(2));
        return STATUS_PENDING;
    }
    case IOCTL_SERIAL_GET_MODEMSTATUS:
        if (s.clock)
            p.cts(d.se);
        v = s.cts ? SERIAL_CTS_STATE : 0;
        return output(r, v, count);
    case IOCTL_SERIAL_GET_DTRRTS:
    case IOCTL_SERIAL_GET_MODEM_CONTROL:
        return output(r, d.modem, count);
    case IOCTL_SERIAL_SET_MODEM_CONTROL:
        if (!input(r, v))
            return STATUS_BUFFER_TOO_SMALL;
        d.modem = v;
        if (s.clock)
            p.rts(d.se, (v & 2) != 0);
        break;
    case IOCTL_SERIAL_SET_DTR:
        d.modem |= 1;
        break;
    case IOCTL_SERIAL_CLR_DTR:
        d.modem &= ~1u;
        break;
    case IOCTL_SERIAL_SET_RTS:
    case IOCTL_SERIAL_CLR_RTS: {
        bool ready = code == IOCTL_SERIAL_SET_RTS;
        d.modem = (d.modem & ~2u) | (ready ? 2u : 0u);
        p.manual = ready ? 0x80000001 : 0x80000002;
        if (s.clock)
            p.flow(d.se);
        break;
    }
    case IOCTL_SERIAL_SET_XOFF:
    case IOCTL_SERIAL_SET_XON:
        d.paused = code == IOCTL_SERIAL_SET_XOFF;
        break;
    case IOCTL_SERIAL_GET_COMMSTATUS: {
        SERIAL_STATUS c = {};
        c.Errors = s.errors;
        c.AmountInInQueue = p.count;
        c.AmountInOutQueue = d.write.length - d.write.pos;
        if (d.paused)
            c.HoldReasons = SERIAL_TX_WAITING_FOR_XON;
        NTSTATUS st = output(r, c, count);
        if (NT_SUCCESS(st))
            s.errors = 0;
        return st;
    }
    case IOCTL_SERIAL_GET_STATS: {
        SERIALPERF_STATS perf = {ULONG(s.rx), ULONG(s.tx), s.framing, s.overrun, 0, s.parity};
        return output(r, perf, count);
    }
    case IOCTL_SERIAL_CLEAR_STATS:
        if (d.counter.req)
            return STATUS_DEVICE_BUSY;
        s.tx = s.rx = s.overrun = s.framing = s.parity = 0;
        break;
    case IOCTL_SERIAL_GET_PROPERTIES: {
        SERIAL_COMMPROP prop = {};
        prop.PacketLength = sizeof(prop);
        prop.PacketVersion = 2;
        prop.ServiceMask = SERIAL_SP_SERIALCOMM;
        prop.MaxTxQueue = prop.CurrentTxQueue = 0xffffff;
        prop.MaxRxQueue = prop.CurrentRxQueue = capacity;
        prop.MaxBaud = SERIAL_BAUD_USER;
        prop.ProvSubType = SERIAL_SP_RS232;
        prop.ProvCapabilities = SERIAL_PCF_PARITY_CHECK | SERIAL_PCF_TOTALTIMEOUTS |
                                SERIAL_PCF_INTTIMEOUTS | (s.se == 7 ? SERIAL_PCF_RTSCTS : 0);
        prop.SettableParams = 0x1f;
        prop.SettableBaud = SERIAL_BAUD_USER | 0x7ffff;
        prop.SettableData = 15;
        prop.SettableStopParity = 0x707;
        return output(r, prop, count);
    }
    case IOCTL_SERIAL_CONFIG_SIZE:
        v = sizeof(SERIALCONFIG);
        return output(r, v, count);
    case IOCTL_SERIAL_GET_COMMCONFIG: {
        SERIALCONFIG cfg = {};
        cfg.Size = sizeof(cfg);
        cfg.Version = 1;
        cfg.SubType = SERIAL_SP_RS232;
        return output(r, cfg, count);
    }
    case IOCTL_SERIAL_SET_COMMCONFIG: {
        SERIALCONFIG cfg = {};
        if (!input(r, cfg) || cfg.ProviderSize)
            return STATUS_INVALID_PARAMETER;
        break;
    }
    case IOCTL_SERIAL_SET_BREAK_ON:
    case IOCTL_SERIAL_SET_BREAK_OFF:
        if (!s.clock || d.write.req)
            return STATUS_DEVICE_BUSY;
        d.se.write(0x600, code == IOCTL_SERIAL_SET_BREAK_ON ? 0x20000000 : 0x28000000);
        break;
    case IOCTL_SERIAL_IMMEDIATE_CHAR:
    case IOCTL_SERIAL_XOFF_COUNTER: {
        Byte b = 0;
        SERIAL_XOFF_COUNTER xoff = {};
        bool counter = code == IOCTL_SERIAL_XOFF_COUNTER;
        if (counter) {
            if (!input(r, xoff) || xoff.Counter <= 0)
                return STATUS_INVALID_PARAMETER;
            b = xoff.XoffChar;
        } else if (!input(r, b))
            return STATUS_BUFFER_TOO_SMALL;
        if (!s.clock || d.write.req || d.single || (d.se.read(0x40) & 1))
            return STATUS_DEVICE_BUSY;
        if (counter) {
            if (d.counter.req)
                done.finish(d.counter, STATUS_SERIAL_MORE_WRITES, 0);
            if (d.counter.req)
                return STATUS_DEVICE_BUSY;
            d.counter.req = r;
            d.counterTarget = s.rx + U(xoff.Counter);
            d.counter.end = xoff.Timeout ? now() + xoff.Timeout : 0;
            NTSTATUS st = WdfRequestMarkCancelableEx(r, cancel);
            if (!NT_SUCCESS(st)) {
                d.counter = {};
                return st;
            }
        }
        d.single = true;
        p.start(d.se, 1);
        U pos = 0;
        p.fill(d.se, &b, 1, pos);
        WdfTimerStart(d.timer, WDF_REL_TIMEOUT_IN_MS(2));
        return counter ? STATUS_PENDING : STATUS_SUCCESS;
    }
    case IOCTL_SERIAL_SET_FIFO_CONTROL: {
        if (!input(r, v))
            return STATUS_BUFFER_TOO_SMALL;
        if (v & ~0xc7u)
            return STATUS_NOT_SUPPORTED;
        if ((v & 2) && !purgeLocked(d, true))
            return STATUS_IO_DEVICE_ERROR;
        if (v & 4) {
            if (!purgeLocked(d, false))
                return STATUS_IO_DEVICE_ERROR;
            d.single = false;
            done.finish(d.write, STATUS_CANCELLED, 0);
            done.finish(d.counter, STATUS_CANCELLED, 0);
        }
        const U triggers[] = {1, p.depth / 4, p.depth / 2, p.depth - 2};
        p.watermark = triggers[v >> 6];
        if (s.clock)
            d.se.write(0x810, p.watermark);
        break;
    }
    case IOCTL_SERIAL_LSRMST_INSERT: {
        Byte escape = 0;
        if (!input(r, escape))
            return STATUS_BUFFER_TOO_SMALL;
        if (escape && (escape == d.chars.XonChar || escape == d.chars.XoffChar))
            return STATUS_INVALID_PARAMETER;
        p.escape = escape;
        break;
    }

    case IOCTL_SERIAL_SET_INTERVAL_TIMER_RESOLUTION:
        // Reserved for the serial class extension in ntddser.h. No such class is bound.
        return STATUS_NOT_SUPPORTED;
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    return STATUS_SUCCESS;
}
void ioctl(WDFQUEUE q, WDFREQUEST req, size_t, size_t, ULONG code) {
    auto &d = *context(WdfIoQueueGetDevice(q));
    Done done = {};
    size_t n = 0;
    NTSTATUS status;
    {
        Passive lock(d);
        status = control(d, req, code, n, done);
    }
    done.complete();
    if (status != STATUS_PENDING)
        WdfRequestCompleteWithInformation(req, status, n);
}

void create(WDFDEVICE device, WDFREQUEST req, WDFFILEOBJECT) {
    auto &d = *context(device);
    NTSTATUS status;
    {
        Passive lock(d);
        d.opened = true;
        status = d.resume ? switchPort(d, 1) : STATUS_DEVICE_NOT_READY;
        d.opened = NT_SUCCESS(status);
    }
    if (!NT_SUCCESS(status))
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "EpiUart open failed %08lx\n", ULONG(status));
    WdfRequestComplete(req, status);
}
void cleanup(WDFFILEOBJECT file) {
    auto &d = *context(WdfFileObjectGetDevice(file));
    Passive configLock(d);
    d.opened = false;
    if (d.resume) {
        WdfIoQueuePurgeSynchronously(d.writes);
        WdfIoQueuePurgeSynchronously(d.reads);
        NTSTATUS parked = switchPort(d, 16);
        if (!NT_SUCCESS(parked)) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "EpiUart park failed %08lx\n", ULONG(parked));
            Guard guard(d);
            WdfInterruptAcquireLock(d.irq);
            d.accept = false;
            if (d.clocks.alive())
                Port::silence(d.se);
            d.mi = d.si = 0;
            WdfInterruptReleaseLock(d.irq);
            d.failed = true;
        }
        WdfIoQueueStart(d.writes);
        WdfIoQueueStart(d.reads);
    }
    Done done = {};
    {
        Guard lock(d);
        done.finish(d.wait, STATUS_CANCELLED, 0);
        done.finish(d.counter, STATUS_CANCELLED, 0);
        d.port.stats.loopback = 0;
        d.port.setMask(0);
        d.port.escape = 0;
        d.port.head = d.port.count = d.port.stats.queued = 0;
        d.paused = false;
    }
    done.complete();
}
// D0Entry runs before KMDF connects the level-triggered GSI. No interrupt
// locks or ISR acknowledgements are available during this handoff.
NTSTATUS enterPreIrq(WDFDEVICE device, WDF_POWER_DEVICE_STATE) {
    auto &d = *context(device);
    Passive lock(d);
    d.handoff = d.accept = d.resume = false;
    d.mi = d.si = 0;
    d.port.stats.clock = 0;
    d.port.state = 16;
    d.clocks.fx.enter();
    if (d.port.prepareSilent(d.se, d.clocks)) return STATUS_SUCCESS;
    d.clocks.fx.exit();
    return STATUS_DEVICE_NOT_READY;
}
NTSTATUS disableIrq(WDFINTERRUPT irq, WDFDEVICE device) {
    UNREFERENCED_PARAMETER(irq);
    auto &d = *context(device);
    d.accept = false;
    if (d.clocks.alive())
        Port::silence(d.se);
    return STATUS_SUCCESS;
}
NTSTATUS enter(WDFDEVICE device, WDF_POWER_DEVICE_STATE) {
    auto &d = *context(device);
    Passive lock(d);
    d.resume = true;
    return d.opened ? switchPort(d, 1) : STATUS_SUCCESS;
}
NTSTATUS leave(WDFDEVICE device, WDF_POWER_DEVICE_STATE) {
    auto &d = *context(device);
    Passive lock(d);
    d.resume = false;
    WdfTimerStop(d.timer, TRUE);
    return switchPort(d, 16);
}
NTSTATUS poweredOff(WDFDEVICE device,WDF_POWER_DEVICE_STATE) {
    context(device)->clocks.fx.exit();
    return STATUS_SUCCESS;
}
NTSTATUS release(WDFDEVICE device, WDFCMRESLIST) {
    auto &d = *context(device);
    WdfTimerStop(d.timer, TRUE);
    d.moving = true;
    if (d.wake) {
        WdfObjectDelete(d.wake);
        d.wake = nullptr;
    }
    if (d.irq) {
        WdfObjectDelete(d.irq);
        d.irq = nullptr;
    }
    d.se.close();
    d.clocks.close();
    d.port.state = 16;
    d.port.stats.clock = 0;
    d.accept = false;
    return STATUS_SUCCESS;
}
NTSTATUS linkPort(WDFDEVICE device, Device &d) {
    if (d.link)
        return STATUS_SUCCESS;
    WCHAR buffer[32] = {};
    UNICODE_STRING name;
    RtlInitEmptyUnicodeString(&name, buffer, sizeof(buffer));
    WDFKEY key;
    if (NT_SUCCESS(WdfDeviceOpenRegistryKey(device, PLUGPLAY_REGKEY_DEVICE, KEY_READ,
                                            WDF_NO_OBJECT_ATTRIBUTES, &key))) {
        DECLARE_CONST_UNICODE_STRING(value, L"PortName");
        if (!NT_SUCCESS(WdfRegistryQueryUnicodeString(key, &value, nullptr, &name)))
            name.Length = 0;
        WdfRegistryClose(key);
    }
    if (!name.Length)
        RtlInitUnicodeString(&name, d.port.stats.se == 5 ? L"COM1" : L"COM2");
    DECLARE_CONST_UNICODE_STRING(prefix, L"COM");
    if (name.Length <= 6 || !RtlPrefixUnicodeString(&prefix, &name, TRUE))
        return STATUS_INVALID_PARAMETER;
    for (U i = 3; i < U(name.Length) / 2; i++)
        if (name.Buffer[i] < L'0' || name.Buffer[i] > L'9')
            return STATUS_INVALID_PARAMETER;
    WCHAR path[64];
    UNICODE_STRING link;
    RtlInitEmptyUnicodeString(&link, path, sizeof(path));
    NTSTATUS status = RtlUnicodeStringPrintf(&link, L"\\DosDevices\\%wZ", &name);
    if (NT_SUCCESS(status))
        status = WdfDeviceCreateSymbolicLink(device, &link);
    d.link = NT_SUCCESS(status);
    return status;
}
NTSTATUS prepare(WDFDEVICE device, WDFCMRESLIST raw, WDFCMRESLIST translated) {
    auto &d = *context(device);
    const qup::SeDescriptor *desc = nullptr;
    ULONG irq = MAXULONG, wake = MAXULONG;
    for (ULONG i = 0; i < WdfCmResourceListGetCount(translated); ++i) {
        auto r = WdfCmResourceListGetDescriptor(raw, i),
             t = WdfCmResourceListGetDescriptor(translated, i);
        if (!r || !t)
            return STATUS_DEVICE_CONFIGURATION_ERROR;
        if (t->Type == CmResourceTypeMemory && t->u.Memory.Length >= 0x4000) {
            for (U slot = 4; slot <= 5; slot++) {
                auto candidate = qup::FindSe(slot);
                if (ULONGLONG(t->u.Memory.Start.QuadPart) == candidate->se_phys) {
                    if (desc)
                        return STATUS_DEVICE_CONFIGURATION_ERROR;
                    desc = candidate;
                }
            }
        }
        if (t->Type == CmResourceTypeInterrupt && r->Type == CmResourceTypeInterrupt) {
            if (r->u.Interrupt.Vector == 638 || r->u.Interrupt.Vector == 640)
                irq = i;
            else if (t->Flags & CM_RESOURCE_INTERRUPT_LATCHED)
                wake = i;
        }
    }
    if (!desc || irq == MAXULONG ||
        WdfCmResourceListGetDescriptor(raw, irq)->u.Interrupt.Vector != desc->gsi)
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    d.moving = false;
    if (d.clocks.fx.node != (desc->local_se == 7 ? pep::Node::UAR8 : pep::Node::UARD))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    auto pepStatus = d.clocks.fx.setup(device);
    if (!NT_SUCCESS(pepStatus)) return pepStatus;
    d.port.init(desc->local_se == 7);
    d.hand.ControlHandShake = d.port.line.flow ? SERIAL_CTS_HANDSHAKE : 0;
    d.hand.FlowReplace = d.port.line.flow ? SERIAL_RTS_HANDSHAKE : SERIAL_RTS_CONTROL;
    d.chars.XonChar = 17;
    d.chars.XoffChar = 19;
    if (!d.se.map(desc->se_phys) || !d.clocks.map(*desc))
        return STATUS_INSUFFICIENT_RESOURCES;
    WDF_INTERRUPT_CONFIG ic;
    WDF_INTERRUPT_CONFIG_INIT(&ic, isr, dpc);
    ic.EvtInterruptDisable = disableIrq;
    ic.InterruptRaw = WdfCmResourceListGetDescriptor(raw, irq);
    ic.InterruptTranslated = WdfCmResourceListGetDescriptor(translated, irq);
    NTSTATUS status = WdfInterruptCreate(device, &ic, WDF_NO_OBJECT_ATTRIBUTES, &d.irq);
    if (!NT_SUCCESS(status))
        return status;
    if (wake != MAXULONG && desc->local_se == 7) {
        auto wr = WdfCmResourceListGetDescriptor(raw, wake);
        auto wt = WdfCmResourceListGetDescriptor(translated, wake);
        WDF_INTERRUPT_CONFIG_INIT(&ic, gpioWake, nullptr);
        ic.PassiveHandling = (wt->u.Interrupt.Level == PASSIVE_LEVEL) ? TRUE : FALSE;
        ic.EvtInterruptWorkItem = wakeWork;
        ic.InterruptRaw = wr;
        ic.InterruptTranslated = wt;
        status = WdfInterruptCreate(device, &ic, WDF_NO_OBJECT_ATTRIBUTES, &d.wake);
        if (!NT_SUCCESS(status)) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                       "EpiUart: wake WdfInterruptCreate failed 0x%08X (rawF=0x%X trF=0x%X lvl=%lu)\n",
                       status, wr->Flags, wt->Flags, wt->u.Interrupt.Level);
            // Retry with alternate IRQL handling if framework rejected passive/DIRQL mismatch.
            WDF_INTERRUPT_CONFIG_INIT(&ic, gpioWake, nullptr);
            ic.PassiveHandling = (wt->u.Interrupt.Level == PASSIVE_LEVEL) ? FALSE : TRUE;
            ic.EvtInterruptWorkItem = wakeWork;
            ic.InterruptRaw = wr;
            ic.InterruptTranslated = wt;
            status = WdfInterruptCreate(device, &ic, WDF_NO_OBJECT_ATTRIBUTES, &d.wake);
            if (!NT_SUCCESS(status)) {
                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                           "EpiUart: wake WdfInterruptCreate retry failed 0x%08X (continuing without GPIO wake)\n",
                           status);
                d.wake = nullptr;
            }
        }
    }
    return linkPort(device, d);
}
NTSTATUS add(WDFDRIVER, PWDFDEVICE_INIT init) {
    WdfDeviceInitSetExclusive(init, TRUE);
    WdfDeviceInitSetDeviceType(init, FILE_DEVICE_SERIAL_PORT);
    WdfDeviceInitSetIoType(init, WdfDeviceIoBuffered);
    NTSTATUS status = WdfDeviceInitAssignName(init, nullptr);
    if (!NT_SUCCESS(status))
        return status;
    WDF_FILEOBJECT_CONFIG file;
    WDF_FILEOBJECT_CONFIG_INIT(&file, create, nullptr, cleanup);
    WdfDeviceInitSetFileObjectConfig(init, &file, WDF_NO_OBJECT_ATTRIBUTES);
    WDF_PNPPOWER_EVENT_CALLBACKS power;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&power);
    power.EvtDevicePrepareHardware = prepare;
    power.EvtDeviceReleaseHardware = release;
    power.EvtDeviceD0Entry = enterPreIrq;
    power.EvtDeviceD0EntryPostInterruptsEnabled = enter;
    power.EvtDeviceD0ExitPreInterruptsDisabled = leave;
    power.EvtDeviceD0Exit = poweredOff;
    WdfDeviceInitSetPnpPowerEventCallbacks(init, &power);
    WDF_OBJECT_ATTRIBUTES attr;
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attr, Device);
    attr.ExecutionLevel = WdfExecutionLevelPassive;
    WDFDEVICE device;
    status = WdfDeviceCreate(&init, &attr, &device);
    if (!NT_SUCCESS(status))
        return status;
    auto &d = *context(device);
    WDF_DEVICE_PROPERTY_DATA prop;
    WDF_DEVICE_PROPERTY_DATA_INIT(&prop, &DEVPKEY_Device_InstanceId);
    WCHAR id[128]{};
    ULONG bytes = 0;
    DEVPROPTYPE type = 0;
    status = WdfDeviceQueryPropertyEx(device, &prop, sizeof(id), id, &bytes, &type);
    if (!NT_SUCCESS(status) || type != DEVPROP_TYPE_STRING || bytes < 2 || bytes > sizeof(id) ||
        bytes % sizeof(WCHAR) || id[bytes / 2 - 1]) return STATUS_NOT_SUPPORTED;
    auto &fx = d.clocks.fx;
    if (!_wcsicmp(id, L"ACPI\\QCOM0A16\\6")) fx.node = pep::Node::UARD;
    else if (!_wcsicmp(id, L"ACPI\\QCOM0A16\\8")) fx.node = pep::Node::UAR8;
    else return STATUS_NOT_SUPPORTED;
    status = pep::registerNode(device, fx.node, fx.info);
    if (!NT_SUCCESS(status)) return status;
    KeInitializeSpinLock(&d.spin);
    WDF_OBJECT_ATTRIBUTES_INIT(&attr);
    attr.ParentObject = device;
    status = WdfWaitLockCreate(&attr, &d.config);
    if (!NT_SUCCESS(status))
        return status;
    WDF_TIMER_CONFIG timer;
    WDF_TIMER_CONFIG_INIT(&timer, timeout);
    timer.AutomaticSerialization = FALSE;
    status = WdfTimerCreate(&timer, &attr, &d.timer);
    if (!NT_SUCCESS(status))
        return status;
    WDF_IO_QUEUE_CONFIG q;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&q, WdfIoQueueDispatchParallel);
    q.EvtIoDeviceControl = ioctl;
    q.EvtIoStop = stopRequest;
    status = WdfIoQueueCreate(device, &q, WDF_NO_OBJECT_ATTRIBUTES, WDF_NO_HANDLE);
    if (!NT_SUCCESS(status))
        return status;
    for (U i = 0; i < 2; i++) {
        WDF_IO_QUEUE_CONFIG_INIT(&q, WdfIoQueueDispatchSequential);
        q.EvtIoStop = stopRequest;
        if (i)
            q.EvtIoWrite = submit;
        else
            q.EvtIoRead = submit;
        auto out = i ? &d.writes : &d.reads;
        status = WdfIoQueueCreate(device, &q, WDF_NO_OBJECT_ATTRIBUTES, out);
        if (!NT_SUCCESS(status))
            return status;
        status = WdfDeviceConfigureRequestDispatching(device, *out,
                                                      i ? WdfRequestTypeWrite : WdfRequestTypeRead);
        if (!NT_SUCCESS(status))
            return status;
    }
    return WdfDeviceCreateDeviceInterface(device, &GUID_DEVINTERFACE_COMPORT, nullptr);
}
} // namespace
extern "C" DRIVER_INITIALIZE DriverEntry;
extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING path) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, add);
    return WdfDriverCreate(driver, path, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
