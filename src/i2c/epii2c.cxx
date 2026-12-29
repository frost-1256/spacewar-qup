// SPDX-License-Identifier: MIT
#include <windows.h>
#include <winioctl.h>
#include <cstdio>
#include <cstring>
#include "../core/geni_i2c.hxx"
#include "../core/pep_print.hxx"
using namespace geni;
static const char *names[] = {"0.1", "0.2", "1.1"};
static bool number(const char *s, U base, U &out) {
    if (base == 16 && !strncmp(s, "0x", 2))
        s += 2;
    if (!*s || strspn(s, base == 16 ? "0123456789abcdefABCDEF" : "0123456789") != strlen(s))
        return false;
    out = strtoul(s, nullptr, base);
    return out < 0xffffffff;
}
static bool parse(int argc, char **argv, Transfer &x) {
    if (argc < 5)
        return false;
    while (x.bus_id < 3 && strcmp(argv[2], names[x.bus_id]))
        ++x.bus_id;
    if (!number(argv[3], 16, x.addr7))
        return false;
    for (int i = 4; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--keep-pins"))
            x.flags = 0;
        else if (!strcmp(a, "--speed")) {
            if (++i == argc || !number(argv[i], 10, x.speed_khz) || !x.speed_khz)
                return false;
        } else if (!strncmp(a, "r:", 2) && !x.read_len) {
            if (!number(a + 2, 10, x.read_len) || !x.read_len)
                return false;
        } else if (!strncmp(a, "w:", 2) && !x.write_len) {
            a += 2;
            size_t len = strlen(a);
            if (!len || len > 512 || len % 2)
                return false;
            while (*a) {
                char pair[] = {a[0], a[1], 0};
                U v;
                if (!number(pair, 16, v))
                    return false;
                x.write_buf[x.write_len++] = uint8_t(v);
                a += 2;
            }
        } else
            return false;
    }
    return valid(x);
}
static bool sendTransfer(HANDLE h, Transfer &x) {
    DWORD got;
    if (!DeviceIoControl(h, IOCTL_EPII2C_TRANSFER, &x, sizeof(x), &x, sizeof(x), &got, nullptr) ||
        got != sizeof(x)) {
        printf("Transfer IOCTL failed %lu\n", GetLastError());
        return false;
    }
    printf("%s addr=0x%02X result=%u elapsed_us=%u irq=%08X ios=%X/%X", names[x.bus_id], x.addr7,
           x.result_code, x.elapsed_us, x.m_irq_raw, x.ios_before, x.ios_after);
    if (!x.result_code)
        for (U i = 0; i < x.read_len; i++)
            printf(" %02X", x.read_buf[i]);
    puts("");
    return !x.result_code;
}
static bool info(HANDLE h) {
    EPII2C_INFO v = {};
    DWORD got;
    if (!DeviceIoControl(h, IOCTL_EPII2C_GET_INFO, nullptr, 0, &v, sizeof(v), &got, nullptr) ||
        got != sizeof(v) || v.abi_version != 1) {
        printf("Info failed %lu\n", GetLastError());
        return false;
    }
    printPower(h);
    auto p = v.driver_version;
    printf("EpiI2c %u.%u.%u.%u ABI %u\n", p[0], p[1], p[2], p[3], v.abi_version);
    for (U i = 0; i < 3; i++) {
        auto &b = v.bus[i];
        printf("%s ok=%llu nack=%llu err=%llu timeout=%llu last=%u avg_us=%u max_us=%u "
               "quarantine=%u pins=%X/%X vote=%X cbcr=%X cmd=%X dfs=%X\n",
               names[i], b.ok, b.nack, b.err, b.timeout, b.last_error, b.avg_us, b.max_us,
               b.quarantined, b.pin_ctl[0], b.pin_ctl[1], b.vote2, b.se_cbcr, b.cmd, b.dfs);
    }
    return true;
}
int main(int argc, char **argv) {
    Transfer x = {};
    x.abi_version = 1;
    x.speed_khz = 400;
    x.flags = EPII2C_FLAG_RESTORE_PINS;
    bool tfa = argc == 2 && !strcmp(argv[1], "tfa-id"),
         glyph = argc == 2 && !strcmp(argv[1], "glyph-id"),
         show = argc == 2 && !strcmp(argv[1], "info");
    if (!show && !glyph && !tfa && (argc < 2 || strcmp(argv[1], "xfer") || !parse(argc, argv, x))) {
        puts("epii2c info | tfa-id | glyph-id | xfer <0.1|0.2|1.1> <hex-addr> [w:<hex>] [r:<len>] "
             "[--speed 100|400|1000] [--keep-pins]");
        return 2;
    }
    HANDLE h = CreateFileW(L"\\\\.\\EpiI2c", GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        printf("Open failed %lu\n", GetLastError());
        return 1;
    }
    bool ok = true;
    if (show)
        ok = info(h);
    else if (tfa || glyph) {
        x.bus_id = tfa ? 1 : 0;
        x.write_len = 1;
        x.read_len = tfa ? 2 : 1;
        for (int i = 0; i < (tfa ? 2 : 3); i++) {
            x.addr7 = tfa ? 0x34 + i : i == 2 ? 0x42 : 0x20;
            x.write_buf[0] = tfa ? 3 : i == 0 ? 0x70 : 0;
            printf("reg=%02X ", x.write_buf[0]);
            if (!sendTransfer(h, x))
                ok = false;
            else if (tfa && (x.read_buf[0] != 11 || x.read_buf[1] != 0x73)) {
                puts("Expected 0x0B73");
                ok = false;
            }
        }
    } else
        ok = sendTransfer(h, x);
    CloseHandle(h);
    return ok ? 0 : 1;
}
