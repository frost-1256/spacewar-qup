// SPDX-License-Identifier: MIT
#pragma once
#include "qup_geni_core.hxx"
#include "vote_bank.hxx"
#include "bus_lock.hxx"
namespace i2chw {
using namespace geni;
struct Page {
    PULONG p;
    bool map(uint64_t address) {
        PHYSICAL_ADDRESS pa;
        pa.QuadPart = address;
        p = (PULONG)MmMapIoSpaceEx(pa, 4096, PAGE_READWRITE | PAGE_NOCACHE);
        return p != nullptr;
    }
    void stall() { KeStallExecutionProcessor(2); }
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
    qup::BusLock locks;
    Page vote, cores, ahb[2];
    Bus buses[3];
};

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
    int32_t token;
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
        if (switched && ready()) {
            bus.se.write(0xe1c, 0);
            (void)bus.se.read(0xe1c);
        }
        if (switched && restore)
            for (U i = 0; i < 2; i++)
                bus.pin[i].write(0, saved[i]);
        Guard g(dev.lock);
        if (bus.voted && dev.votes.change(dev.vote, d.vote_mask, false))
            bus.voted = false;
        dev.locks.release(d.global_se, token);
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
        if (!dev.locks.acquire(d.global_se, token))
            return false;
        {
            Guard g(dev.lock);
            // A timed-out release still owns its reference. Reuse it on retry.
            if (!bus.voted && !dev.votes.change(dev.vote, d.vote_mask, true)) {
                dev.locks.release(d.global_se, token);
                return false;
            }
            bus.voted = true;
        }
        for (U i = 0; i < 1000; i++) {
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
} // namespace i2chw
