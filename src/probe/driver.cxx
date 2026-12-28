// SPDX-License-Identifier: MIT
// EpiQupProbe.sys - Strictly read-only Stage 0A / Stage 0B diagnostic KMDF driver
// for Nothing Phone (1) "spacewar" (SM7325) QUPv3 GENI bring-up.
//
// Safety invariants:
// - ZERO register writes anywhere in this driver.
// - Every MmMapIoSpaceEx uses PAGE_READONLY | PAGE_NOCACHE (hardware-enforced RO).
// - Zero raw/arbitrary-address IOCTLs; strictly allowlisted offsets only.
// - Stage 0A NEVER maps or reads any QUP SE MMIO register.
// - Stage 0B re-evaluates all Stage 0A GCC gates before any SE MMIO read and refuses
//   if any gate fails; stops after +0x68/+0x64 unless +0x64 == 0 and protocol != 0.

#include <ntddk.h>
#include <wdf.h>
#include <wdmsec.h>

#include "../core/qup_geni_core.hxx"
#include "../epiqup_probe_ioctl.h"

namespace {

// Safe read-only single-page mapper.
class RoIoMap {
public:
    RoIoMap() noexcept = default;
    ~RoIoMap() noexcept { Reset(); }

    RoIoMap(const RoIoMap&) = delete;
    RoIoMap& operator=(const RoIoMap&) = delete;

    bool Map(uint64_t phys_aligned, SIZE_T len, bool writable = false) noexcept {
        Reset();
        if ((phys_aligned & (qup::kPageSize - 1U)) != 0ULL || len == 0 || (len & (qup::kPageSize - 1U)) != 0) {
            return false;
        }
        PHYSICAL_ADDRESS pa{};
        pa.QuadPart = static_cast<LONGLONG>(phys_aligned);
        const ULONG prot = writable ? (PAGE_READWRITE | PAGE_NOCACHE) : (PAGE_READONLY | PAGE_NOCACHE);
        base_ = MmMapIoSpaceEx(pa, len, prot);
        if (base_ == nullptr) {
            return false;
        }
        len_ = len;
        writable_ = writable;
        return true;
    }

    void Reset() noexcept {
        if (base_ != nullptr) {
            MmUnmapIoSpace(base_, len_);
            base_ = nullptr;
            len_ = 0;
            writable_ = false;
        }
    }

    uint32_t Read32(uint32_t off) const noexcept {
        if (base_ == nullptr || (off & 3U) != 0U || static_cast<SIZE_T>(off) + sizeof(uint32_t) > len_) {
            return 0xFFFFFFFFU;
        }
        auto* reg = reinterpret_cast<volatile ULONG*>(static_cast<uint8_t*>(base_) + off);
        return static_cast<uint32_t>(READ_REGISTER_ULONG(reg));
    }

    bool Write32(uint32_t off, uint32_t val) const noexcept {
        if (!writable_ || base_ == nullptr || (off & 3U) != 0U || static_cast<SIZE_T>(off) + sizeof(uint32_t) > len_) {
            return false;
        }
        auto* reg = reinterpret_cast<volatile ULONG*>(static_cast<uint8_t*>(base_) + off);
        WRITE_REGISTER_ULONG(reg, static_cast<ULONG>(val));
        KeMemoryBarrier();
        return true;
    }

private:
    PVOID base_ = nullptr;
    SIZE_T len_ = 0;
    bool writable_ = false;
};

struct GccPages {
    RoIoMap vote;   // 0x00152000 (vote1 @ +0x000, vote2 @ +0x008)
    RoIoMap qup0;   // 0x00117000 (wrapper0 AHB + QUP0 SE CBCR/RCG)
    RoIoMap qup1;   // 0x00118000 (wrapper1 AHB + QUP1 SE CBCR/RCG)
    RoIoMap cores;  // 0x00123000 (wrapper0/1 core & core-2x CBCR)

    bool MapAll(bool vote_writable = false) noexcept {
        return vote.Map(qup::kGccBase + 0x00052000ULL, qup::kPageSize, vote_writable) &&
               qup0.Map(qup::kGccBase + 0x00017000ULL, qup::kPageSize, false) &&
               qup1.Map(qup::kGccBase + 0x00018000ULL, qup::kPageSize, false) &&
               cores.Map(qup::kGccBase + 0x00023000ULL, qup::kPageSize, false);
    }

    const RoIoMap& SePage(uint32_t wrapper) const noexcept {
        return (wrapper == 0U) ? qup0 : qup1;
    }

    qup::WrapperCbcrSample ReadWrapper(uint32_t w) const noexcept {
        const auto& info = qup::kWrappers[w];
        const auto& ahb_page = SePage(w);
        qup::WrapperCbcrSample s{};
        s.m_ahb   = ahb_page.Read32(info.m_ahb_cbcr & 0xFFFU);
        s.s_ahb   = ahb_page.Read32(info.s_ahb_cbcr & 0xFFFU);
        s.core    = cores.Read32(info.core_cbcr & 0xFFFU);
        s.core_2x = cores.Read32(info.core_2x_cbcr & 0xFFFU);
        return s;
    }

    qup::SeRcgSample ReadSe(const qup::SeDescriptor& d) const noexcept {
        const auto& p = SePage(d.wrapper);
        const uint32_t cmd_off = d.se_cmd_rcgr_off & 0xFFFU;
        qup::SeRcgSample s{};
        s.se_cbcr    = p.Read32(d.se_cbcr_off & 0xFFFU);
        s.cmd        = p.Read32(cmd_off);
        s.cfg        = p.Read32(cmd_off + 0x04U);
        s.m          = p.Read32(cmd_off + 0x08U);
        s.n          = p.Read32(cmd_off + 0x0CU);
        s.d          = p.Read32(cmd_off + 0x10U);
        s.dfs_status = p.Read32(cmd_off + 0x14U);
        if ((s.dfs_status & 1U) != 0U) {
            const uint32_t lvl = (s.dfs_status >> 1U) & 0xFU;
            s.dfs_cfg = p.Read32(cmd_off + 0x1CU + lvl * 4U);
            s.dfs_m   = p.Read32(cmd_off + 0x5CU + lvl * 4U);
            s.dfs_n   = p.Read32(cmd_off + 0x9CU + lvl * 4U);
        }
        return s;
    }
};

void ReadTlmmPins(const qup::SeDescriptor& d, EPIQUP_SE_GCC_SNAPSHOT& out) noexcept {
    out.pin_count = d.pin_count;
    for (uint32_t i = 0U; i < d.pin_count && i < 4U; ++i) {
        out.pin_nums[i] = d.pins[i];
        RoIoMap pin_map;
        const uint64_t pin_pa = qup::kTlmmBase + static_cast<uint64_t>(d.pins[i]) * qup::kPageSize;
        if (pin_map.Map(pin_pa, qup::kPageSize)) {
            out.pin_ctl[i] = pin_map.Read32(0x000U);
            out.pin_io[i]  = pin_map.Read32(0x004U);
        } else {
            out.pin_ctl[i] = 0xFFFFFFFFU;
            out.pin_io[i]  = 0xFFFFFFFFU;
        }
    }
}

NTSTATUS HandleStage0A(EPIQUP_STAGE0A_OUT& out) noexcept {
    RtlZeroMemory(&out, sizeof(out));
    out.abi_version = EPIQUP_PROBE_ABI_VERSION;
    out.struct_size = sizeof(out);

    GccPages gcc;
    if (!gcc.MapAll()) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Sample 1
    out.vote1_s1 = gcc.vote.Read32(0x000U);
    out.vote2_s1 = gcc.vote.Read32(0x008U);
    const qup::WrapperCbcrSample w0_s1 = gcc.ReadWrapper(0U);
    const qup::WrapperCbcrSample w1_s1 = gcc.ReadWrapper(1U);
    qup::SeRcgSample se_s1[qup::kSeCount]{};
    for (uint32_t i = 0U; i < qup::kSeCount; ++i) {
        se_s1[i] = gcc.ReadSe(qup::kAllowlistedSes[i]);
    }

    KeStallExecutionProcessor(50U); // 50 us gap to detect transient clock toggling

    // Sample 2
    out.vote1_s2 = gcc.vote.Read32(0x000U);
    out.vote2_s2 = gcc.vote.Read32(0x008U);
    const qup::WrapperCbcrSample w0_s2 = gcc.ReadWrapper(0U);
    const qup::WrapperCbcrSample w1_s2 = gcc.ReadWrapper(1U);
    qup::SeRcgSample se_s2[qup::kSeCount]{};
    for (uint32_t i = 0U; i < qup::kSeCount; ++i) {
        se_s2[i] = gcc.ReadSe(qup::kAllowlistedSes[i]);
    }

    const qup::WrapperCbcrSample ws1[2] = { w0_s1, w1_s1 };
    const qup::WrapperCbcrSample ws2[2] = { w0_s2, w1_s2 };
    for (uint32_t w = 0U; w < 2U; ++w) {
        out.wrappers[w].m_ahb_s1   = ws1[w].m_ahb;
        out.wrappers[w].s_ahb_s1   = ws1[w].s_ahb;
        out.wrappers[w].core_s1    = ws1[w].core;
        out.wrappers[w].core_2x_s1 = ws1[w].core_2x;
        out.wrappers[w].m_ahb_s2   = ws2[w].m_ahb;
        out.wrappers[w].s_ahb_s2   = ws2[w].s_ahb;
        out.wrappers[w].core_s2    = ws2[w].core;
        out.wrappers[w].core_2x_s2 = ws2[w].core_2x;
    }

    for (uint32_t i = 0U; i < qup::kSeCount; ++i) {
        const auto& d = qup::kAllowlistedSes[i];
        auto& dst = out.ses[i];
        dst.slot          = d.slot;
        dst.wrapper       = d.wrapper;
        dst.local_se      = d.local_se;
        dst.global_se     = d.global_se;
        dst.vote_mask     = d.vote_mask;
        dst.gate_flags    = qup::EvaluateStage0AGates(
            d, out.vote2_s1, out.vote2_s2, ws1[d.wrapper], ws2[d.wrapper], se_s1[i], se_s2[i]);
        dst.se_cbcr_s1    = se_s1[i].se_cbcr;
        dst.se_cbcr_s2    = se_s2[i].se_cbcr;
        dst.cmd_s1        = se_s1[i].cmd;
        dst.cmd_s2        = se_s2[i].cmd;
        dst.cfg_s1        = se_s1[i].cfg;
        dst.cfg_s2        = se_s2[i].cfg;
        dst.m_reg         = se_s2[i].m;
        dst.n_reg         = se_s2[i].n;
        dst.d_reg         = se_s2[i].d;
        dst.dfs_status_s1 = se_s1[i].dfs_status;
        dst.dfs_status_s2 = se_s2[i].dfs_status;
        dst.dfs_cfg       = se_s2[i].dfs_cfg;
        dst.dfs_m         = se_s2[i].dfs_m;
        dst.dfs_n         = se_s2[i].dfs_n;
        dst.decoded_rate_hz = qup::DecodeSeRateHz(se_s2[i]);
        ReadTlmmPins(d, dst);
    }

    return STATUS_SUCCESS;
}

struct ScopedTempVote {
    const RoIoMap* vote_page = nullptr;
    uint32_t before = 0U;
    uint32_t added = 0U;

    bool Acquire(const RoIoMap& vp, uint32_t mask) noexcept {
        vote_page = &vp;
        before = vp.Read32(0x008U);
        added = mask & ~before;
        if (added != 0U) {
            if (!vp.Write32(0x008U, before | added)) {
                added = 0U;
                return false;
            }
        }
        return true;
    }

    void Release() noexcept {
        if (vote_page != nullptr && added != 0U) {
            const uint32_t cur = vote_page->Read32(0x008U);
            (void)vote_page->Write32(0x008U, cur & ~added);
            added = 0U;
        }
    }

    ~ScopedTempVote() noexcept { Release(); }
};

NTSTATUS HandleStage0BVoteTest(const EPIQUP_STAGE0B_IN& in, EPIQUP_VOTE_TEST_OUT& out) noexcept {
    RtlZeroMemory(&out, sizeof(out));
    out.abi_version = EPIQUP_PROBE_ABI_VERSION;
    out.struct_size = sizeof(out);
    out.se_slot     = in.se_slot;

    if (in.abi_version != EPIQUP_PROBE_ABI_VERSION ||
        (in.flags & (EPIQUP_FLAG_CONFIRM_READ | EPIQUP_FLAG_TEMP_VOTE)) !=
        (EPIQUP_FLAG_CONFIRM_READ | EPIQUP_FLAG_TEMP_VOTE)) {
        return STATUS_INVALID_PARAMETER;
    }

    const qup::SeDescriptor* desc = qup::FindSe(in.se_slot);
    if (desc == nullptr || !qup::IsAllowedSePhys(desc->se_phys)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (desc->shared != 0U && (in.flags & EPIQUP_FLAG_ALLOW_SHARED) == 0U) {
        return STATUS_ACCESS_DENIED;
    }

    out.vote_mask = desc->vote_mask;

    GccPages gcc;
    if (!gcc.MapAll(/*vote_writable=*/true)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ScopedTempVote tv;
    if (!tv.Acquire(gcc.vote, desc->vote_mask)) {
        return STATUS_UNSUCCESSFUL;
    }
    out.vote2_before = tv.before;
    out.vote2_added  = tv.added;

    uint32_t polls = 0U;
    uint32_t gate = 0xFFFFFFFFU;
    qup::WrapperCbcrSample w_s2{};
    qup::SeRcgSample se_s2{};
    uint32_t v2_during = 0U;
    const bool allow_hwcg = (in.flags & EPIQUP_FLAG_ALLOW_HWCG_AHB) != 0U;

    for (polls = 1U; polls <= 100U; ++polls) {
        KeStallExecutionProcessor(50U);
        const uint32_t v1 = gcc.vote.Read32(0x008U);
        const auto w1 = gcc.ReadWrapper(desc->wrapper);
        const auto s1 = gcc.ReadSe(*desc);
        KeStallExecutionProcessor(20U);
        v2_during = gcc.vote.Read32(0x008U);
        w_s2 = gcc.ReadWrapper(desc->wrapper);
        se_s2 = gcc.ReadSe(*desc);
        gate = qup::EvaluateStage0AGates(*desc, v1, v2_during, w1, w_s2, s1, se_s2);
        if (qup::Stage0BAllowed(gate, allow_hwcg)) {
            break;
        }
    }

    out.vote2_during      = v2_during;
    out.polls_taken       = polls;
    out.gate_flags_during = gate;
    out.m_ahb_during      = w_s2.m_ahb;
    out.s_ahb_during      = w_s2.s_ahb;
    out.core_during       = w_s2.core;
    out.core_2x_during    = w_s2.core_2x;
    out.se_cbcr_during    = se_s2.se_cbcr;
    out.cmd_during        = se_s2.cmd;
    out.cfg_during        = se_s2.cfg;
    out.dfs_status_during = se_s2.dfs_status;
    out.decoded_rate_hz   = qup::DecodeSeRateHz(se_s2);

    tv.Release();
    KeStallExecutionProcessor(50U);
    out.vote2_after = gcc.vote.Read32(0x008U);
    return STATUS_SUCCESS;
}

NTSTATUS HandleStage0B(const EPIQUP_STAGE0B_IN& in, EPIQUP_STAGE0B_OUT& out) noexcept {
    RtlZeroMemory(&out, sizeof(out));
    out.abi_version = EPIQUP_PROBE_ABI_VERSION;
    out.struct_size = sizeof(out);
    out.se_slot     = in.se_slot;

    if (in.abi_version != EPIQUP_PROBE_ABI_VERSION ||
        (in.flags & EPIQUP_FLAG_CONFIRM_READ) == 0U) {
        return STATUS_INVALID_PARAMETER;
    }

    const qup::SeDescriptor* desc = qup::FindSe(in.se_slot);
    if (desc == nullptr || !qup::IsAllowedSePhys(desc->se_phys)) {
        return STATUS_INVALID_PARAMETER;
    }

    // Refuse shared 0.1 unless explicitly acknowledged.
    if (desc->shared != 0U && (in.flags & EPIQUP_FLAG_ALLOW_SHARED) == 0U) {
        return STATUS_ACCESS_DENIED;
    }

    const bool use_temp_vote = (in.flags & EPIQUP_FLAG_TEMP_VOTE) != 0U;
    const bool allow_hwcg_ahb = (in.flags & EPIQUP_FLAG_ALLOW_HWCG_AHB) != 0U;

    GccPages gcc;
    if (!gcc.MapAll(/*vote_writable=*/use_temp_vote)) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    ScopedTempVote tv;
    if (use_temp_vote) {
        if (!tv.Acquire(gcc.vote, desc->vote_mask)) {
            return STATUS_UNSUCCESSFUL;
        }
    }

    // Re-verify full Stage 0A gate immediately before any SE MMIO read.
    const uint32_t max_tries = use_temp_vote ? 100U : 1U;
    uint32_t vote2_s2 = 0U;
    for (uint32_t attempt = 0U; attempt < max_tries; ++attempt) {
        if (use_temp_vote) {
            KeStallExecutionProcessor(50U);
        }
        const uint32_t vote2_s1 = gcc.vote.Read32(0x008U);
        const qup::WrapperCbcrSample w_s1 = gcc.ReadWrapper(desc->wrapper);
        const qup::SeRcgSample se_s1 = gcc.ReadSe(*desc);
        KeStallExecutionProcessor(50U);
        vote2_s2 = gcc.vote.Read32(0x008U);
        const qup::WrapperCbcrSample w_s2 = gcc.ReadWrapper(desc->wrapper);
        const qup::SeRcgSample se_s2 = gcc.ReadSe(*desc);

        out.vote2_before = vote2_s2;
        out.gate_flags = qup::EvaluateStage0AGates(*desc, vote2_s1, vote2_s2, w_s1, w_s2, se_s1, se_s2);
        if (qup::Stage0BAllowed(out.gate_flags, allow_hwcg_ahb)) {
            break;
        }
    }

    if (!qup::Stage0BAllowed(out.gate_flags, allow_hwcg_ahb)) {
        tv.Release();
        out.vote2_after = gcc.vote.Read32(0x008U);
        return STATUS_SUCCESS; // Returned cleanly with se_mmio_read_done == 0 and gate_flags populated
    }

    RoIoMap se_map;
    if (!se_map.Map(desc->se_phys, qup::kSeRegionSize, false)) {
        tv.Release();
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Spec §8 Stage 0B order: read +0x68 (protocol/fw) first, then +0x64 (FIFO disable) once.
    out.geni_fw_revision_ro  = se_map.Read32(qup::kGeniFwRevisionRo);
    out.geni_if_fifo_disable = se_map.Read32(qup::kGeniIfFifoDisableRo);
    out.se_mmio_read_done    = 1U;

    const uint32_t proto = qup::DecodeProtocol(out.geni_fw_revision_ro);
    if (out.geni_fw_revision_ro != 0xFFFFFFFFU &&
        out.geni_if_fifo_disable == 0U &&
        proto != qup::kProtoNone) {
        out.geni_fw_s_revision  = se_map.Read32(qup::kGeniFwSRevisionRo);
        out.geni_status         = se_map.Read32(qup::kGeniStatus);
        out.se_hw_param_0       = se_map.Read32(qup::kGeniSeHwParam0);
        out.se_hw_param_1       = se_map.Read32(qup::kGeniSeHwParam1);
        out.se_dma_mode_en      = se_map.Read32(qup::kGeniDmaModeEn);
        out.geni_ios            = se_map.Read32(qup::kGeniIos);
        out.fifo_regs_read_done = 1U;
    }

    se_map.Reset();
    tv.Release();
    out.vote2_after = gcc.vote.Read32(0x008U);
    return STATUS_SUCCESS;
}

VOID EvtIoDeviceControl(
    WDFQUEUE,
    WDFREQUEST request,
    size_t out_len,
    size_t in_len,
    ULONG ioctl) {
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    size_t bytes = 0;

    if (ioctl == IOCTL_EPIQUP_STAGE0A_SNAPSHOT) {
        EPIQUP_STAGE0A_OUT* out_buf = nullptr;
        if (out_len < sizeof(EPIQUP_STAGE0A_OUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = WdfRequestRetrieveOutputBuffer(request, sizeof(EPIQUP_STAGE0A_OUT), reinterpret_cast<PVOID*>(&out_buf), nullptr);
            if (NT_SUCCESS(status)) {
                status = HandleStage0A(*out_buf);
                if (NT_SUCCESS(status)) {
                    bytes = sizeof(EPIQUP_STAGE0A_OUT);
                }
            }
        }
    } else if (ioctl == IOCTL_EPIQUP_STAGE0B_SE_PROBE) {
        EPIQUP_STAGE0B_IN* in_buf = nullptr;
        EPIQUP_STAGE0B_OUT* out_buf = nullptr;
        if (in_len < sizeof(EPIQUP_STAGE0B_IN) || out_len < sizeof(EPIQUP_STAGE0B_OUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = WdfRequestRetrieveInputBuffer(request, sizeof(EPIQUP_STAGE0B_IN), reinterpret_cast<PVOID*>(&in_buf), nullptr);
            if (NT_SUCCESS(status)) {
                status = WdfRequestRetrieveOutputBuffer(request, sizeof(EPIQUP_STAGE0B_OUT), reinterpret_cast<PVOID*>(&out_buf), nullptr);
            }
            if (NT_SUCCESS(status)) {
                EPIQUP_STAGE0B_IN req_copy = *in_buf;
                status = HandleStage0B(req_copy, *out_buf);
                if (NT_SUCCESS(status)) {
                    bytes = sizeof(EPIQUP_STAGE0B_OUT);
                }
            }
        }
    } else if (ioctl == IOCTL_EPIQUP_STAGE0B_VOTE_TEST) {
        EPIQUP_STAGE0B_IN* in_buf = nullptr;
        EPIQUP_VOTE_TEST_OUT* out_buf = nullptr;
        if (in_len < sizeof(EPIQUP_STAGE0B_IN) || out_len < sizeof(EPIQUP_VOTE_TEST_OUT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            status = WdfRequestRetrieveInputBuffer(request, sizeof(EPIQUP_STAGE0B_IN), reinterpret_cast<PVOID*>(&in_buf), nullptr);
            if (NT_SUCCESS(status)) {
                status = WdfRequestRetrieveOutputBuffer(request, sizeof(EPIQUP_VOTE_TEST_OUT), reinterpret_cast<PVOID*>(&out_buf), nullptr);
            }
            if (NT_SUCCESS(status)) {
                EPIQUP_STAGE0B_IN req_copy = *in_buf;
                status = HandleStage0BVoteTest(req_copy, *out_buf);
                if (NT_SUCCESS(status)) {
                    bytes = sizeof(EPIQUP_VOTE_TEST_OUT);
                }
            }
        }
    }

    WdfRequestCompleteWithInformation(request, status, bytes);
}

NTSTATUS EvtDeviceAdd(WDFDRIVER, PWDFDEVICE_INIT dev_init) {
    DECLARE_CONST_UNICODE_STRING(dev_name, EPIQUP_PROBE_DEVICE_NAME);
    DECLARE_CONST_UNICODE_STRING(dos_name, EPIQUP_PROBE_DOS_NAME);

    NTSTATUS status = WdfDeviceInitAssignName(dev_init, &dev_name);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfDeviceInitAssignSDDLString(dev_init, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WdfDeviceInitSetDeviceType(dev_init, FILE_DEVICE_EPIQUP_PROBE);
    WdfDeviceInitSetExclusive(dev_init, FALSE);

    WDFDEVICE device = nullptr;
    status = WdfDeviceCreate(&dev_init, WDF_NO_OBJECT_ATTRIBUTES, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = WdfDeviceCreateSymbolicLink(device, &dos_name);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    WDF_IO_QUEUE_CONFIG qcfg;
    WDF_IO_QUEUE_CONFIG_INIT_DEFAULT_QUEUE(&qcfg, WdfIoQueueDispatchSequential);
    qcfg.EvtIoDeviceControl = EvtIoDeviceControl;

    WDF_OBJECT_ATTRIBUTES qattr;
    WDF_OBJECT_ATTRIBUTES_INIT(&qattr);
    qattr.ExecutionLevel = WdfExecutionLevelPassive;

    WDFQUEUE queue = nullptr;
    return WdfIoQueueCreate(device, &qcfg, &qattr, &queue);
}

} // namespace

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT driver_obj, PUNICODE_STRING reg_path) {
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDeviceAdd);
    return WdfDriverCreate(driver_obj, reg_path, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
