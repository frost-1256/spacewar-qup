// SPDX-License-Identifier: MIT
#pragma once
#include <stdint.h>
// Include ntddk.h or windows.h + winioctl.h first.
#define EPII2C_ABI_VERSION 1u
#define EPII2C_FLAG_RESTORE_PINS 1u
#define EPII2C_DEVICE L"\\Device\\EpiI2c"
#define EPII2C_LINK L"\\DosDevices\\EpiI2c"
#define IOCTL_EPII2C_GET_INFO                                                                      \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_EPII2C_TRANSFER                                                                      \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_EPII2C_RESET_BUS                                                                     \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_WRITE_ACCESS)
enum EPII2C_RESULT {
    EPII2C_OK,
    EPII2C_NACK,
    EPII2C_PROTOCOL,
    EPII2C_ARB_LOST,
    EPII2C_FIFO_ERR,
    EPII2C_TIMEOUT,
    EPII2C_STUCK_LINES,
    EPII2C_CLOCK_FAIL,
    EPII2C_BAD_PARAM,
    EPII2C_QUARANTINED
};
typedef struct {
    uint32_t abi_version, bus_id, addr7, speed_khz, flags, write_len, read_len;
    uint8_t write_buf[256];
    // Output fields. Only consume read_buf on OK.
    uint8_t read_buf[256];
    uint32_t result_code, elapsed_us, ios_before, ios_after, m_irq_raw;
} EPII2C_TRANSFER;
typedef struct {
    uint32_t abi_version, bus_id, result_code;
} EPII2C_RESET;
typedef struct {
    uint64_t ok, nack, err, timeout;
    uint32_t last_error, avg_us, max_us, quarantined, pin_ctl[2], vote2, se_cbcr, cmd, dfs;
} EPII2C_BUS_INFO;
// GET_INFO takes no input. Transfer and reset use same-sized input/output.
typedef struct {
    uint32_t abi_version, driver_version[4], reserved;
    EPII2C_BUS_INFO bus[3];
} EPII2C_INFO;
#ifdef __cplusplus
static_assert(sizeof(EPII2C_TRANSFER) == 560 && sizeof(EPII2C_RESET) == 12 &&
              sizeof(EPII2C_INFO) == 240);
#endif
