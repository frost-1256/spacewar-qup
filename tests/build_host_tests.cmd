@echo off
rem Builds and runs x64 ASan host tests for spacewar-qup. Never touches hardware.
setlocal
if not defined EWDK set "EWDK=H:"
call "%EWDK%\BuildEnv\SetupBuildEnv.cmd" amd64 >nul 2>&1
@echo off
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "INCLUDE=%INCLUDE%;%KIT%\Include\10.0.28000.0\ucrt;%KIT%\Include\10.0.28000.0\um;%KIT%\Include\10.0.28000.0\shared"
set "LIB=%LIB%;%KIT%\Lib\10.0.28000.0\ucrt\x64;%KIT%\Lib\10.0.28000.0\um\x64"
for %%D in ("%~dp0..") do set "ROOT=%%~fD"
set "OUT=%ROOT%\build\test\qup_core_test"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\qup_core_test.exe" "%ROOT%\tests\qup_core_test.cxx" || exit /b 1
"%OUT%\qup_core_test.exe" || exit /b 1
set "OUT=%ROOT%\build\test\geni_i2c_test"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\geni_i2c_test.exe" "%ROOT%\tests\geni_i2c_test.cxx" || exit /b 1
"%OUT%\geni_i2c_test.exe" || exit /b 1
set "OUT=%ROOT%\build\test\geni_uart_test"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\geni_uart_test.exe" "%ROOT%\tests\geni_uart_test.cxx" || exit /b 1
"%OUT%\geni_uart_test.exe" || exit /b 1
set "OUT=%ROOT%\build\test\geni_i2c_spb_test"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\geni_i2c_spb_test.exe" "%ROOT%\tests\geni_i2c_spb_test.cxx" || exit /b 1
"%OUT%\geni_i2c_spb_test.exe" || exit /b 1
set "OUT=%ROOT%\build\test\gpi_spi_test"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\gpi_spi_test.exe" "%ROOT%\tests\gpi_spi_test.cxx" || exit /b 1
"%OUT%\gpi_spi_test.exe" || exit /b 1
set "OUT=%ROOT%\build\test\pep_power_test"
if not exist "%OUT%" mkdir "%OUT%"
cl /nologo /EHsc /W4 /WX /O2 /Zi /MT /fsanitize=address /std:c++17 /permissive- /utf-8 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\pep_power_test.exe" "%ROOT%\tests\pep_power_test.cxx" || exit /b 1
"%OUT%\pep_power_test.exe" || exit /b 1
echo HOST_TESTS_OK



