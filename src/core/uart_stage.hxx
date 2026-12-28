// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
namespace uart {
// Customer NTSTATUS values. No change to the version 1 IOCTL layouts.
enum class Stage : uint32_t {
    Unknown = 0xe0e10000u,
    DrainTimeout = 0xe0e10001u,
    BadRate = 0xe0e10002u,
    VoteLock = 0xe0e10003u,
    VoteRepair = 0xe0e10004u,
    ClockTimeout = 0xe0e10005u,
    ClockLost = 0xe0e10006u,
    Protocol = 0xe0e10007u,
    FifoDisabled = 0xe0e10008u,
    FifoGeometry = 0xe0e10009u,
    StopRx = 0xe0e1000au,
    StopTx = 0xe0e1000bu,
    StaleRx = 0xe0e1000cu,
    MaskReadback = 0xe0e1000du,
    RootProgram = 0xe0e1000eu,
    RootLost = 0xe0e1000fu,
    PinActivate = 0xe0e10010u,
    LineFormat = 0xe0e10011u,
    DividerM = 0xe0e10012u,
    DividerS = 0xe0e10013u,
    RxStart = 0xe0e10014u,
    FinalClock = 0xe0e10015u,
    TxBusy = 0xe0e10016u,
    PinPark = 0xe0e10017u,
    VoteRelease = 0xe0e10018u,
    Revalidate = 0xe0e10019u,
    Reconfigure = 0xe0e1001au,
    PinClockLost = 0xe0e1001bu,
};
#ifndef _KERNEL_MODE
inline const wchar_t *stageName(uint32_t status) {
    switch (static_cast<Stage>(status)) {
    case Stage::Unknown: return L"Unknown";
    case Stage::DrainTimeout: return L"DrainTimeout";
    case Stage::BadRate: return L"BadRate";
    case Stage::VoteLock: return L"VoteLock";
    case Stage::VoteRepair: return L"VoteRepair";
    case Stage::ClockTimeout: return L"ClockTimeout";
    case Stage::ClockLost: return L"ClockLost";
    case Stage::Protocol: return L"Protocol";
    case Stage::FifoDisabled: return L"FifoDisabled";
    case Stage::FifoGeometry: return L"FifoGeometry";
    case Stage::StopRx: return L"StopRx";
    case Stage::StopTx: return L"StopTx";
    case Stage::StaleRx: return L"StaleRx";
    case Stage::MaskReadback: return L"MaskReadback";
    case Stage::RootProgram: return L"RootProgram";
    case Stage::RootLost: return L"RootLost";
    case Stage::PinActivate: return L"PinActivate";
    case Stage::LineFormat: return L"LineFormat";
    case Stage::DividerM: return L"DividerM";
    case Stage::DividerS: return L"DividerS";
    case Stage::RxStart: return L"RxStart";
    case Stage::FinalClock: return L"FinalClock";
    case Stage::TxBusy: return L"TxBusy";
    case Stage::PinPark: return L"PinPark";
    case Stage::VoteRelease: return L"VoteRelease";
    case Stage::Revalidate: return L"Revalidate";
    case Stage::Reconfigure: return L"Reconfigure";
    case Stage::PinClockLost: return L"PinClockLost";
    default: return L"system";
    }
}
#endif
} // namespace uart
