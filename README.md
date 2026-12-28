# spacewar-qup

Independent open-source **Qualcomm QUPv3 GENI** bus drivers (`I²C`, `UART`, `SPI`) for **Nothing Phone (1)** (`spacewar` / `SM7325`) on **Windows 11 ARM64**, based on reverse engineering and mainline Linux (`sm7325` / `kodiak` / `sc7280`) hardware descriptions.

## Live-Proven Silicon Status (2026-12-28)

| Serial Engine | MMIO | Mode (`+0x64`) | Status | Peripherals |
|---|---|---|---|---|
| **QUP0 SE1 (`0.1`)** | `0x00984000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2c v1.0.0.4` + `EpiI2cSpb v1.0.0.1` GSI 634)** | **AW21018** (`0x20` Glyph, `0x02`), **FSA4480** (`0x42`, `0xF1`), PM8008, RTC6226 — SpbCx interrupt-driven (`483 µs` avg, `irq=0→6`) coexisting via `BusLock` with root `\Device\EpiI2c` |
| **QUP0 SE2 (`0.2`)** | `0x00988000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2c v1.0.0.4`)** | Dual **TFA9873** (`0x34`/`0x35` rev `0x0B73`, `285–327 µs`) |
| **QUP1 SE1 (`1.1`)** | `0x00A84000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2cSpb v1.0.0.1` GSI 386)** | **sn-nci** (`0x28` NFC `IC10`) — SpbCx interrupt-driven (`408 µs`, GIC 386 verified) |
| **QUP0 SE5 (`0.5`)** | `0x00994000` | `0x0` **FIFO** (`FW 0x0204` UART, 7.3728–51.2 MHz RCG2) | **PROVEN Stage 2A (`EpiUart v1.0.0.5`)** | Debug UART (`UARD` / `COM1`): 64 KiB loopback at `115.2k` (`11.2 KB/s`), `3.0 Mbps` (`291.6 KB/s`), `3.2 Mbps` (`310.9 KB/s`), `clock-cycle` (`0x001B00CC`/`0x001B00D0`), `step-reopen` — 0 overrun/framing/parity errors |
| **QUP0 SE7 (`0.7`)** | `0x0099C000` | `0x0` **FIFO** (`FW 0x0204` UART, 48 MHz, 32×32 RX) | **PROVEN Stage 2B (`EpiUart v1.0.0.5`)** | **WCN6750 Bluetooth HCI UART** (`UAR8` / `COM2`): live `qcuart7325.sys` replacement — WCN6750 FW download, `Bluetooth Radio` + BLE HID (`HHKB-Hybrid_2`, `ELECOM shellpha`) enumeration, concurrent `COM1` 3 Mbps + `EpiI2c` coexistence with 0 errors |
| **QUP1 SE5 (`1.5`)** | `0x00A94000` | `0x1` **GPI-DMA ONLY** (`FW 0x0102` SPI, 48 MHz DFS) | **PLANNED (Stage 3)** | **FT3680** Touch SPI (`SP14`) |

*(QUP1 SE6 `0x00A98000` is the under-display Goodix fingerprint sensor and is strictly excluded from all allowlists.)*

## Components

- **`src/core/qup_geni_core.hxx`**: Header-only SM7325 QUPv3 allowlist, GCC APCS vote bank (`0x00152008`) & RCG2/DFS integer frequency decoder, Stage 0A/0B safety gates, and 4×8-bit FIFO packing helpers. Zero mutable globals, zero floating-point arithmetic.
- **`src/core/vote_bank.hxx`**: Cross-driver serialized `GCC VOTE2` (`0x00152008`) ownership (`\Device\EpiQupVote2_v1`, 136-byte ABI v1 shared section) with two-step SE/wrapper (`0x03C0`) release and borrowed-vote preservation for concurrent `EpiI2c` + `EpiUart` operation.
- **`src/core/bus_lock.hxx`**: Cross-driver per-global-SE bus lock (`\Device\EpiQupBusLock_v1`) serializing hardware SE access between `EpiI2c` (`ROOT\SYSTEM\0005`) and `EpiI2cSpb` (`ACPI\QCOM0A10`).
- **`src/core/geni_i2c.hxx` & `src/core/geni_i2c_irq.hxx`**: Header-only GENI I²C FIFO transaction engines (100 / 400 / 1000 kHz, repeated-START `STOP_STRETCH`, >32-byte multi-refill TX/RX up to 256 B, interrupt-driven M-IRQ state machine, `GP1` NACK / `GP3` protocol / `GP4` arbitration / cancel-abort-quarantine recovery, strict per-bus 7-bit address allowlist).
- **`src/core/geni_uart.hxx` & `src/core/uart_stage.hxx`**: Header-only GENI UART PIO engine (16x oversampling, 110 bps – 3.2 Mbps exact 300 MHz GPLL0-even MND RCG2 programming, pre-interrupt quiescence, idle ISR protection, 32 KiB RX ring, CTS/RFR flow control, stage-specific diagnostic NTSTATUS `0xE0E10001`–`0xE0E1001B`).
- **`src/i2c_spb/` (`EpiI2cSpb.sys` + `epii2c-spb-test.exe`)**: KMDF 1.31 + **SpbCx 1.1** interrupt-driven GENI I²C controller (`ACPI\QCOM0A10\2` GSI 634 & `ACPI\QCOM0A10\A` GSI 386, `v1.0.0.1`) replacing `qci2c7325.sys` on active Spacewar I²C buses while strictly rejecting disabled DTS siblings (`\4`, `\9`, `\B`) with zero MMIO access.
- **`src/i2c/` (`EpiI2c.sys` + `epii2c.exe`)**: KMDF 1.31 hardware GENI I²C controller (`\Device\EpiI2c`, ABI v1, `v1.0.0.4`), consumed live at 400 kHz by [`spacewar-glyph`](https://github.com/frost-1256/spacewar-glyph) (`v1.0.0.5+`) and [`spacewar-audio`](https://github.com/frost-1256/spacewar-audio) (`v1.1.0.2+`) to eliminate TLMM bit-banging.
- **`src/uart/` (`EpiUart.sys` + `epiuart-test.exe`)**: Direct KMDF 1.31 GENI UART PIO driver (`ACPI\QCOM0A16`, `GUID_DEVINTERFACE_COMPORT`, `v1.0.0.5`) replacing `qcuart7325.sys` on both `COM1` (`0.5`) and Bluetooth `COM2` (`0.7`), implementing standard `IOCTL_SERIAL_*` + Bluetooth private power IOCTLs (`0x001B00CC` / `0x001B00D0` / `0x001B00C8`) and granular flushed CLI diagnostics (`info`, `step-reopen`, `step-loopback`, `step-baud`, `step-purge`, `step-txrx`, `loopback`, `clock-cycle`).
- **`src/probe/` (`EpiQupProbe.sys` + `epiqup-probe.exe`)**: Strictly allowlisted Stage 0A/0B diagnostic probe (`PAGE_READONLY | PAGE_NOCACHE` SE mappings, dual-sample GCC clock/DFS stability check).

## Build & Host Tests

```cmd
:: Run x64 ASan host tests (core gates + fake-MMIO GENI I2C & GENI UART simulators)
tests\build_host_tests.cmd

:: Build & test-sign ARM64 drivers and CLIs inside EWDK
set CERT=<your-test-cert-sha1-thumbprint>
src\build_epiqup.cmd
```

## License

MIT License — see [LICENSE](LICENSE). Not affiliated with Nothing Technology Limited or Qualcomm.
