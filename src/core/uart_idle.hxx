// SPDX-License-Identifier: MIT
// Host-testable inactivity idle-park policy for wake-capable GENI UART (UAR8).
#pragma once
#include <stdint.h>
namespace uart {
constexpr uint32_t kIdleParkMs = 1000u;
struct IdlePolicy {
    uint64_t lastActivityMs;
    uint32_t timeoutMs;
    uint32_t autoParkCount;
    uint32_t wakeTxCount;
    bool autoParked;
    bool inProgress;
    void init(uint64_t nowMs, uint32_t parkMs = kIdleParkMs) {
        lastActivityMs = nowMs;
        timeoutMs = parkMs ? parkMs : kIdleParkMs;
        autoParkCount = 0;
        wakeTxCount = 0;
        autoParked = false;
        inProgress = false;
    }
    void touch(uint64_t nowMs) { lastActivityMs = nowMs; }
    // Returns 0 when eligible to auto-park right now, >0 for ms remaining until eligible,
    // or UINT32_MAX when ineligible (no wake IRQ, closed, suspended, busy, paused, failed).
    uint32_t evaluate(uint64_t nowMs, bool hasWake, bool opened, bool resume, bool failed, bool moving,
                      uint32_t state, bool txActive, bool singleActive, bool paused, uint32_t rxWords,
                      bool txBusy) const {
        if (!hasWake || !opened || !resume || failed || moving || state != 1 || autoParked || inProgress ||
            txActive || singleActive || paused || rxWords || txBusy)
            return ~0u;
        const uint64_t elapsed = nowMs >= lastActivityMs ? nowMs - lastActivityMs : 0;
        if (elapsed >= timeoutMs)
            return 0;
        return uint32_t(timeoutMs - elapsed);
    }
    void onParkComplete(bool ok) {
        inProgress = false;
        if (ok) {
            autoParked = true;
            ++autoParkCount;
        }
    }
    void onActive(uint64_t nowMs, bool explicitChange) {
        (void)explicitChange;
        autoParked = false;
        inProgress = false;
        lastActivityMs = nowMs;
    }
    void onExplicitOff() {
        autoParked = false;
        inProgress = false;
    }
    bool shouldWakeForTx(bool hasWake, bool opened, bool resume, bool failed, uint32_t state) const {
        return hasWake && opened && resume && !failed && ((autoParked && state == 8) || inProgress);
    }
    bool shouldWakeForIoctl(bool hasWake, bool opened, bool resume, bool failed, uint32_t state) const {
        return hasWake && opened && resume && !failed && autoParked && state == 8;
    }
    bool shouldWakeForSetWaitMask(bool hasWake, bool opened, bool resume, bool failed, uint32_t state,
                                  uint32_t mask) const {
        return mask != 0 && shouldWakeForIoctl(hasWake, opened, resume, failed, state);
    }
    bool shouldDeferRead(bool hasWake, bool opened, bool resume, bool failed) const {
        return hasWake && opened && resume && !failed && inProgress;
    }
    // Returns true if an explicit OFF failure should wedge the port as failed.
    // Transient TxBusy while clocks remain live must not permanently wedge power management.
    static bool shouldFailOnOffError(bool ok, bool txBusy, bool clockAlive) {
        return !ok && !(txBusy && clockAlive);
    }
};
// Selects the GPIO wake interrupt index on UAR8 (SE 7). Prefers a latched
// extra interrupt, but also accepts a level-triggered extra interrupt so a
// non-latched ACPI GPIO wake resource is never silently dropped.
struct WakeIrqChoice {
    uint32_t index;
    bool found;
    bool latched;
};
inline WakeIrqChoice pickWakeIrq(bool isBt, uint32_t currentIdx, bool currentLatched,
                                 uint32_t candidateIdx, bool candidateLatched) {
    if (!isBt)
        return {currentIdx, currentIdx != ~0u, currentLatched};
    if (currentIdx == ~0u || (!currentLatched && candidateLatched))
        return {candidateIdx, true, candidateLatched};
    return {currentIdx, true, currentLatched};
}
inline bool shouldSignalWakeEvent1(uint32_t waitMask) {
    return (waitMask & 0x800u) != 0;
}
inline bool needsPollTimer(bool writeActive, bool singleActive, bool readActive, uint64_t readEnd,
                           uint32_t readPos, uint32_t readInterval, bool counterActive,
                           uint64_t counterEnd) {
    return writeActive || singleActive || (readActive && (readEnd != 0 || (readPos != 0 && readInterval != 0))) ||
           (counterActive && counterEnd != 0);
}
} // namespace uart
