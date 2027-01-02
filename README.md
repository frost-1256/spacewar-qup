# spacewar-qup

Independent open-source **Qualcomm QUPv3 GENI** bus drivers (`I²C`, `UART`, `GPI DMA`, `SPI`) for **Nothing Phone (1)** (`spacewar` / `SM7325`) on **Windows 11 ARM64**, based on reverse engineering and mainline Linux (`sm7325` / `kodiak` / `sc7280`) hardware descriptions.

All three active QUPv3 bus protocols (**I²C + SpbCx**, **UART PIO + Bluetooth HCI**, and **GPI DMA + SPI SpbCx**) are **100% open-source and live-proven on silicon** across cold boot with stock `qci2c7325`, `qcuart7325`, `qcgpi7325`, and `qcspi7325` completely removed from the Driver Store.

## Live-Proven Silicon Status (Windows 11 ARM64 22H2 & 26H2 `26300.10253`)

| Serial Engine | MMIO | Mode (`+0x64`) | Status | Peripherals |
|---|---|---|---|---|
| **QUP0 SE1 (`0.1`)** | `0x00984000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2c v1.0.0.9` + `EpiI2cSpb v1.0.0.11` GSI 634)** | **AW21018** (`0x20` Glyph, `0x02`), **FSA4480** (`0x42`, `0xF1`), PM8008, RTC6226 — SpbCx interrupt-driven + independent `AeoB`/KMDF `PoFx` wrapper lease (`BusLock` shared with `\Device\EpiI2c`) |
| **QUP0 SE2 (`0.2`)** | `0x00988000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2c v1.0.0.9`)** | Dual **TFA9873** (`0x34`/`0x35` rev `0x0B73`, `285–327 µs`) — powered via `I2C2` `AeoB` Audio `gcc_qupv3_wrap0_s2_clk` + QUP0 wrapper lease |
| **QUP1 SE1 (`1.1`)** | `0x00A84000` | `0x0` **FIFO** (`FW 0x0303` I²C, 19.2 MHz DFS) | **PROVEN (`EpiI2cSpb v1.0.0.11` GSI 386)** | **sn-nci** (`0x28` NFC `IC10`, 560 B NCI transfers) — SpbCx interrupt-driven (`408 µs`, GIC 386 verified) + QUP1 wrapper lease provider & `AeoB` clock for TZ SPI14 Goodix UDFPS |
| **QUP0 SE5 (`0.5`)** | `0x00994000` | `0x0` **FIFO** (`FW 0x0204` UART, 7.3728–100 MHz `PoFx` P-states) | **PROVEN (`EpiUart v1.0.0.11`)** | Debug UART (`UARD` / `COM1`): all 8 live gates (`info`, `step-reopen`, `rate-check`, `loopback 115200 256B`, `loopback 3M 256B/4KiB/64KiB`, `clock-cycle`), 0 overrun/framing/parity errors |
| **QUP0 SE7 (`0.7`)** | `0x0099C000` | `0x0` **FIFO** (`FW 0x0204` UART, 48 MHz, 32×32 RX) | **PROVEN (`EpiUart v1.0.0.11`)** | **WCN6750 Bluetooth HCI UART** (`UAR8` / `COM2`): live `qcuart7325.sys` replacement — WCN6750 FW download, `Bluetooth Radio` + BLE HID enumeration, private clock IOCTLs (`0x001B00CC`/`0x001B00D0`), wake IRQ/D3 idle support |
| **QUP1 SE5 (`1.5`) + QGP1** | `0x00A94000` + `0x00A04000` | `0x1` **GPI-DMA ONLY** (`FW 0x0102` SPI, 48 MHz DFS Lv2) | **PROVEN (`EpiGpi v1.0.0.7` + `EpiSpi v1.0.0.8`)** | **FT3680** Touch SPI (`SP14`, 6 MHz Mode 0 full-duplex): live `qcgpi7325.sys` + `qcspi7325.sys` replacement — `PoFxRegisterComponentPerfStates` (`perf_idx=2` 48 MHz), `CONFIG0.D2=0x00020008` hardware DFS switch (`0x21→0x25`), D3 idle & wake leases, cold-boot verified (`>16,000` full-duplex transfers, `0` errors/timeouts, `~485–643 µs` avg) |

*(QUP1 SE6 `0x00A98000` is the TZ-protected under-display Goodix fingerprint sensor and is strictly excluded from all allowlists. Unused `QGP0` `ACPI\QCOM0A88\0` starts as a strictly passive zero-MMIO / zero-IRQ / zero-DMA stub so DSDT `I2C2._DEP = { PEP0, QGP0, MMU0 }` stays satisfied.)*

## Safety Invariants (Live-Proven)

- **Zero `GCC VOTE2` (`0x00152008`) Writes:** `qcpep7325.sys` owns 29 clocks in `0x00152008` (including 7 PCIe0/Wi-Fi clocks) under an internal non-atomic RMW lock. All 6 drivers in `spacewar-qup` map `0x00152000` strictly **`PAGE_READONLY | PAGE_NOCACHE`** (verified via ARM64 disassembly) and drive all QUP clocks and interconnects solely through independent **`AeoB`** PEP registration, KMDF `PoFx`, and `PowerLease`.
- **Zero Floating-Point in Kernel Mode:** Every `.sys` binary is checked post-link by ARM64 disassembly (`0` FP instructions).
- **Strict UART P-State Allowlist (`0..7`, max `100 MHz` / `3.0 Mbps`):** Blocks unsupported `102.4 MHz` (`3.2 Mbps`) requests that cause `qcpep7325` `BugCheck 0x14E`.

## Components

- **`src/core/qup_geni_core.hxx`**: Header-only SM7325 QUPv3 allowlist, read-only GCC vote / RCG2 / DFS integer frequency decoder, Stage 0A/0B safety gates, and 4×8-bit FIFO packing helpers.
- **`src/core/pep_aeob.hxx`, `pep_client.hxx`, `power_lease.hxx`, `uart_pofx.hxx`**: Independent clean-room `AeoB` resource-package encoder (`I2C2`, `IC10`, `UARD`, `UAR8`, `SP14` — zero stock `.bin` files), `qcpep` registration, cross-driver QUP0/QUP1 wrapper power leases, and UART `PoFx` / P-state control.
- **`src/core/bus_lock.hxx`**: Cross-driver per-global-SE bus lock (`\Device\EpiQupBusLock_v1`) serializing hardware SE access between `EpiI2c` (`ROOT\SYSTEM\0005`) and `EpiI2cSpb` (`ACPI\QCOM0A10`).
- **`src/core/geni_i2c.hxx` & `src/core/geni_i2c_irq.hxx`**: Header-only GENI I²C FIFO transaction engines (100 / 400 / 1000 kHz, repeated-START `STOP_STRETCH`, >32-byte multi-refill TX/RX up to 256 B, interrupt-driven M-IRQ state machine, strict per-bus 7-bit address allowlist).
- **`src/core/geni_uart.hxx` & `src/core/uart_stage.hxx`**: Header-only GENI UART PIO engine (16x oversampling, 110 bps – 3.0 Mbps, pre-interrupt quiescence, IRQ containment, 32 KiB RX ring, CTS/RFR flow control).
- **`src/core/geni_spi_gpi.hxx`, `gpi_ring.hxx`, `epigpi_if.h`, `spi_kmdf.hxx`**: Header-only QUP1 GPI DMA ring/TRE builder (`CONFIG0` DFS index + divider, `GO`, `DMA_W_BUFFER`, EV ring reclamation & quarantine) and KMDF `AdmitState` D0/PoFx rendezvous state machine.
- **`src/i2c_spb/` (`EpiI2cSpb.sys` + `epii2c-spb-test.exe`, `v1.0.0.11`)**: KMDF 1.31 + **SpbCx 1.1** interrupt-driven GENI I²C controller (`ACPI\QCOM0A10\2` & `\A`, up to 560 B NCI transfers for `spacewar-nfc`) + QUP0/QUP1 `PoFx` wrapper lease provider & `AeoB` clock for TZ SPI14 Goodix UDFPS.
- **`src/i2c/` (`EpiI2c.sys` + `epii2c.exe`, `v1.0.0.9`)**: KMDF 1.31 hardware GENI I²C controller (`\Device\EpiI2c`, ABI v1), consumed live at 400 kHz by [`spacewar-glyph`](https://github.com/frost-1256/spacewar-glyph) (`v1.0.0.5+`) and [`spacewar-audio`](https://github.com/frost-1256/spacewar-audio) (`v1.1.0.2+`).
- **`src/uart/` (`EpiUart.sys` + `epiuart-test.exe`, `v1.0.0.11`)**: Direct KMDF 1.31 GENI UART PIO driver (`ACPI\QCOM0A16`, `COM1` & Bluetooth `COM2`) with D3 idle & UAR8 wake IRQ support.
- **`src/gpi/` (`EpiGpi.sys`, `v1.0.0.7`)**: KMDF 1.31 QUP1 GPI DMA provider (`ACPI\QCOM0A88\1`, GPII slot 0/1, GSI 311/312) replacing `qcgpi7325.sys`, plus passive zero-MMIO `_DEP` stub on `QGP0` (`ACPI\QCOM0A88\0`) so `I2C2` enumerates cleanly.
- **`src/spi/` (`EpiSpi.sys` + `epispi-test.exe`, `v1.0.0.8`)**: KMDF 1.31 + **SpbCx 1.1** QUP1 SE5 SPI controller (`ACPI\QCOM0A0E\E`, `SP14`, `DISCOVERABLE_PSTATE` 48 MHz DFS) replacing `qcspi7325.sys` for `spacewar-ft3680`.
- **`src/probe/` (`EpiQupProbe.sys` + `epiqup-probe.exe`, `v1.0.0.3`)**: Strictly read-only allowlisted Stage 0A/0B diagnostic probe.

## Build & Host Tests

```cmd
:: Run all 6 x64 ASan host test suites (core, I2C, I2C SpbCx, UART, GPI/SPI, PEP/AeoB/PoFx)
tests\build_host_tests.cmd

:: Build & test-sign all 6 ARM64 drivers and CLIs inside EWDK
set CERT=<your-test-cert-sha1-thumbprint>
src\build_epiqup.cmd
```

## License

MIT License — see [LICENSE](LICENSE). Not affiliated with Nothing Technology Limited or Qualcomm.
