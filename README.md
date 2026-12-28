# spacewar-qup

Independent open-source **Qualcomm QUPv3 GENI** bus drivers (`I²C`, `UART`, `SPI`) for **Nothing Phone (1)** (`spacewar` / `SM7325`) on **Windows 11 ARM64**, based on reverse engineering and mainline Linux (`sm7325` / `kodiak` / `sc7280`) hardware descriptions.

## Live-Proven Silicon Status (2026-12-28)

| Serial Engine | MMIO | Mode (`+0x64`) | Status | Peripherals |
|---|---|---|---|---|
| **QUP0 SE1 (`0.1`)** | `0x00984000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2c v1.0.0.1`)** | **AW21018** (`0x20` Glyph, `912 µs` full frame, `329 µs` avg), **FSA4480** (`0x42` ID `0xF1`), PM8008, RTC6226 |
| **QUP0 SE2 (`0.2`)** | `0x00988000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2c v1.0.0.1`)** | Dual **TFA9873** (`0x34`/`0x35` rev `0x0B73`, `285 µs` avg) |
| **QUP1 SE1 (`1.1`)** | `0x00A84000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (Stage 0B)** | **sn-nci** (`0x28` NFC) |
| **QUP0 SE5 (`0.5`)** | `0x00994000` | `0x0` **FIFO** (`FW 0x0204` UART, 7.3728 MHz) | **PLANNED (Stage 2)** | Debug UART (`UARD`) |
| **QUP0 SE7 (`0.7`)** | `0x0099C000` | `0x0` **FIFO** (`FW 0x0204` UART, 48 MHz, 32×32 RX) | **PLANNED (Stage 2)** | **WCN6750 Bluetooth HCI UART** (`UAR8` + private clock IOCTLs `0x001B00CC`/`0x001B00D0`) |
| **QUP1 SE5 (`1.5`)** | `0x00A94000` | `0x1` **GPI-DMA ONLY** (`FW 0x0102` SPI, 48 MHz DFS) | **PLANNED (Stage 3)** | **FT3680** Touch SPI (`SP14`) |

*(QUP1 SE6 `0x00A98000` is the under-display Goodix fingerprint sensor and is strictly excluded from all allowlists.)*

## Components

- **`src/core/qup_geni_core.hxx`**: Header-only SM7325 QUPv3 allowlist, GCC APCS vote bank (`0x00152008`) & RCG2/DFS integer frequency decoder, Stage 0A/0B safety gates, and 4×8-bit FIFO packing helpers. Zero mutable globals, zero floating-point arithmetic.
- **`src/core/geni_i2c.hxx`**: Header-only GENI I²C FIFO transaction engine (100 / 400 / 1000 kHz, repeated-START `STOP_STRETCH`, >32-byte multi-refill TX/RX up to 256 B, `GP1` NACK / `GP3` protocol / `GP4` arbitration / `FORCE_DEFAULT` / cancel-abort-quarantine recovery, per-bus 7-bit address allowlist, non-owned GCC vote preservation).
- **`src/i2c/` (`EpiI2c.sys` + `epii2c.exe`)**: KMDF 1.31 hardware GENI I²C controller (`\Device\EpiI2c`, ABI v1), consumed live at 400 kHz by [`spacewar-glyph`](https://github.com/frost-1256/spacewar-glyph) (`v1.0.0.5+`) and [`spacewar-audio`](https://github.com/frost-1256/spacewar-audio) (`v1.1.0.2+`) to eliminate TLMM bit-banging.
- **`src/probe/` (`EpiQupProbe.sys` + `epiqup-probe.exe`)**: Strictly allowlisted Stage 0A/0B diagnostic probe (`PAGE_READONLY | PAGE_NOCACHE` SE mappings, dual-sample GCC clock/DFS stability check).

## Build & Host Tests

```cmd
:: Run x64 ASan host tests (fake-MMIO GENI I2C simulator + core gates)
tests\build_host_tests.cmd

:: Build & test-sign ARM64 drivers and CLIs inside EWDK
set CERT=<your-test-cert-sha1-thumbprint>
src\build_epiqup.cmd
```

## License

MIT License — see [LICENSE](LICENSE). Not affiliated with Nothing Technology Limited or Qualcomm.
