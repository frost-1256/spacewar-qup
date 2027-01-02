# spacewar-qup

Independent open-source Qualcomm QUPv3 GENI bus drivers (`I²C`, `UART`, `GPI DMA`, `SPI`) for the Nothing Phone (1) (`spacewar` / SM7325) on Windows 11 ARM64, replacing proprietary `qci2c7325`, `qcuart7325`, `qcgpi7325`, and `qcspi7325`.

## Silicon Status (Windows 11 ARM64 22H2 & 26H2 `26300.10253`)

| Serial Engine | MMIO | Mode (`+0x64`) | Driver(s) | Peripherals |
|---|---|---|---|---|
| QUP0 SE1 (`0.1`) | `0x00984000` | `0x0` FIFO (I²C `0x0303`, 19.2 MHz) | `EpiI2c v1.0.0.9`, `EpiI2cSpb v1.0.0.11` (GSI 634) | AW21018 (`0x20` Glyph), FSA4480 (`0x42`), PM8008, RTC6226 |
| QUP0 SE2 (`0.2`) | `0x00988000` | `0x0` FIFO (I²C `0x0303`, 19.2 MHz) | `EpiI2c v1.0.0.9` | Dual TFA9873 (`0x34`/`0x35` audio amps via `I2C2` `AeoB` + QUP0 lease) |
| QUP1 SE1 (`1.1`) | `0x00A84000` | `0x0` FIFO (I²C `0x0303`, 19.2 MHz) | `EpiI2cSpb v1.0.0.11` (GSI 386) | `sn-nci` (`0x28` NFC `IC10`, 560 B NCI) + QUP1 lease & `AeoB` clock for TZ SPI14 |
| QUP0 SE5 (`0.5`) | `0x00994000` | `0x0` FIFO (UART `0x0204`, 7.37–100 MHz) | `EpiUart v1.0.0.11` | Debug UART (`UARD` / `COM1`, `PoFx` P-states up to 3.0 Mbps) |
| QUP0 SE7 (`0.7`) | `0x0099C000` | `0x0` FIFO (UART `0x0204`, 48 MHz) | `EpiUart v1.0.0.11` | WCN6750 Bluetooth HCI (`UAR8` / `COM2`, clock IOCTLs `0x001B00CC`/`0x001B00D0`, D3 wake) |
| QUP1 SE5 (`1.5`) + QGP1 | `0x00A94000` + `0x00A04000` | `0x1` GPI-DMA (SPI `0x0102`, 48 MHz DFS) | `EpiGpi v1.0.0.7`, `EpiSpi v1.0.0.8` | FT3680 Touch SPI (`SP14`, 6 MHz Mode 0 full-duplex, `PoFx` P-states & D3 idle) |

*(QUP1 SE6 `0x00A98000` is the TrustZone-owned Goodix fingerprint SPI bus and is excluded from all allowlists. Unused `QGP0` `ACPI\QCOM0A88\0` runs as a passive zero-MMIO / zero-IRQ / zero-DMA stub so DSDT `I2C2._DEP = { PEP0, QGP0, MMU0 }` stays satisfied.)*

## Safety Invariants

- **Zero `GCC VOTE2` (`0x00152008`) Writes:** `qcpep7325.sys` owns 29 clocks in `0x00152008` (including 7 PCIe0/Wi-Fi clocks) under an internal non-atomic RMW lock. All 6 drivers map `0x00152000` strictly `PAGE_READONLY | PAGE_NOCACHE` and drive QUP clocks/interconnects solely through clean-room `AeoB` PEP registration, KMDF `PoFx`, and `PowerLease`.
- **Zero Floating-Point in Kernel Mode:** Every `.sys` binary is verified post-link by ARM64 disassembly (`0` FP instructions).
- **Strict UART P-State Allowlist (`0..7`, max `100 MHz` / `3.0 Mbps`):** Blocks unsupported `102.4 MHz` (`3.2 Mbps`) requests that trigger `qcpep7325` `BugCheck 0x14E`.

## Components

- **`src/core/`**: Header-only QUPv3 GENI engines and PEP helpers — SM7325 allowlist & read-only GCC/DFS decoder (`qup_geni_core.hxx`), clean-room `AeoB` encoder & wrapper leases (`pep_aeob.hxx`, `pep_client.hxx`, `power_lease.hxx`, `uart_pofx.hxx`), cross-driver SE lock `\Device\EpiQupBusLock_v1` (`bus_lock.hxx`), I²C FIFO/IRQ (`geni_i2c.hxx`, `geni_i2c_irq.hxx`), UART PIO (`geni_uart.hxx`, `uart_stage.hxx`), and GPI DMA TRE/ring engine (`geni_spi_gpi.hxx`, `gpi_ring.hxx`, `epigpi_if.h`, `spi_kmdf.hxx`).
- **`src/i2c_spb/` (`EpiI2cSpb.sys` + `epii2c-spb-test.exe`, `v1.0.0.11`)**: KMDF 1.31 + SpbCx 1.1 interrupt-driven I²C controller (`ACPI\QCOM0A10\2` & `\A`, up to 560 B NCI transfers for `spacewar-nfc`) + QUP0/QUP1 `PoFx` wrapper lease provider.
- **`src/i2c/` (`EpiI2c.sys` + `epii2c.exe`, `v1.0.0.9`)**: KMDF 1.31 direct GENI I²C controller (`\Device\EpiI2c`, ABI v1), used at 400 kHz by `spacewar-glyph` and `spacewar-audio`.
- **`src/uart/` (`EpiUart.sys` + `epiuart-test.exe`, `v1.0.0.11`)**: KMDF 1.31 GENI UART PIO driver (`ACPI\QCOM0A16`, `COM1` & Bluetooth `COM2`) with D3 idle and `UAR8` wake IRQ support.
- **`src/gpi/` (`EpiGpi.sys`, `v1.0.0.7`)**: KMDF 1.31 QUP1 GPI DMA provider (`ACPI\QCOM0A88\1`, GPII 0/1, GSI 311/312) + passive `_DEP` stub on `QGP0` (`ACPI\QCOM0A88\0`).
- **`src/spi/` (`EpiSpi.sys` + `epispi-test.exe`, `v1.0.0.8`)**: KMDF 1.31 + SpbCx 1.1 QUP1 SE5 SPI controller (`ACPI\QCOM0A0E\E`, `SP14`, 48 MHz DFS) for `spacewar-ft3680`.
- **`src/probe/` (`EpiQupProbe.sys` + `epiqup-probe.exe`, `v1.0.0.3`)**: Read-only allowlisted diagnostic probe.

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
