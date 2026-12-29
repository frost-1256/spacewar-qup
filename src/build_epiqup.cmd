@echo off
rem Build and test-sign the probe, I2C, SpbCx I2C and UART packages for ARM64.
setlocal
if not defined EWDK set "EWDK=H:"
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER=10.0.28000.0"
set "WDF=1.31"
if not defined CERT (
  echo Set CERT to your test-signing certificate SHA-1 thumbprint ^(CurrentUser\My^).
  exit /b 1
)
set "VC="
for /d %%D in ("%EWDK%\Program Files\Microsoft Visual Studio\18\BuildTools\VC\Tools\MSVC\*") do set "VC=%%D"
if not defined VC (
  echo MSVC not found on %EWDK%
  exit /b 1
)
set "CL=" & set "_CL_=" & set "LINK=" & set "_LINK_=" & set "INCLUDE=" & set "LIB="
set "BIN=%VC%\bin\Hostx64\arm64"
set "PATH=%VC%\bin\Hostx64\x64;%PATH%"
set "SIGNTOOL=%KIT%\bin\%VER%\x64\signtool.exe"
set "INF2CAT=%KIT%\bin\%VER%\x86\inf2cat.exe"
set "INFVERIF=%KIT%\Tools\%VER%\x64\infverif.exe"
set "SRC=%~dp0"
for %%D in ("%~dp0..") do set "ROOT=%%~fD"
call :package probe EpiQupProbe epiqup-probe epiqup_probe epiqupprobe || exit /b 1
call :package i2c EpiI2c epii2c epii2c epii2c || exit /b 1
call :package uart EpiUart epiuart-test epiuart_test epiuart || exit /b 1
call :package i2c_spb EpiI2cSpb epii2c-spb-test epii2c_spb_test epii2cspb || exit /b 1
call :package gpi EpiGpi unused unused epigpi || exit /b 1
call :package spi EpiSpi epispi-test epispi_test epispi || exit /b 1
echo BUILD_OK
exit /b 0

:package
set "SPBLIB="
if /i "%~1"=="i2c_spb" set "SPBLIB=spbcxstubs.lib"
if /i "%~1"=="spi" set "SPBLIB=spbcxstubs.lib"
set "OUT=%ROOT%\build\%~1"
set "OBJ=%ROOT%\build\obj"
set "PKG=%OBJ%\package_%~1"
if not exist "%OUT%" mkdir "%OUT%"
if not exist "%PKG%" mkdir "%PKG%"
del /q "%PKG%\*" "%OUT%\%~2.sys" "%OUT%\%~2.inf" "%OUT%\%~5.cat" "%ROOT%\build\%~3.exe" >nul 2>&1

set "COMMON=/nologo /c /W4 /WX /O2 /GS /Gy /Zi /utf-8 /std:c++17 /permissive- /external:W0 /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C"

echo [1/6] compile and link %~2.sys
"%BIN%\cl.exe" %COMMON% /kernel /Zc:threadSafeInit- /forceInterlockedFunctions- ^
 /DKMDF_VERSION_MAJOR=1 /DKMDF_VERSION_MINOR=31 /DPOOL_ZERO_DOWN_LEVEL_SUPPORT=0 /DDEPRECATE_DDK_FUNCTIONS=1 ^
 /external:I "%KIT%\Include\%VER%\km\spb\1.1" /external:I "%KIT%\Include\%VER%\km" /external:I "%KIT%\Include\%VER%\km\crt" /external:I "%KIT%\Include\%VER%\shared" ^
 /external:I "%KIT%\Include\wdf\kmdf\%WDF%" /external:I "%VC%\include" ^
 /Fo"%OBJ%\%~1_driver.obj" /Fd"%OBJ%\%~2_cl.pdb" "%SRC%%~1\driver.cxx" || exit /b 1
"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /DRIVER /SUBSYSTEM:NATIVE,10.00 /VERSION:10.0 /OSVERSION:10.0 /ENTRY:FxDriverEntry ^
 /INTEGRITYCHECK /NODEFAULTLIB /INCREMENTAL:NO /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%OUT%\%~2.pdb" /OUT:"%PKG%\%~2.sys" "%OBJ%\%~1_driver.obj" /LIBPATH:"%KIT%\Lib\%VER%\km\arm64" ^
 "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfLdr.lib" "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfDriverEntry.lib" ^
 /LIBPATH:"%KIT%\Lib\%VER%\km\arm64\spb\1.1" %SPBLIB% wdmsec.lib ntoskrnl.lib hal.lib "%KIT%\Lib\%VER%\um\arm64\arm64rt.lib" BufferOverflowFastFailK.lib || exit /b 1

if "%~1"=="gpi" goto no_cli
echo [2/6] compile and link %~3.exe
"%BIN%\cl.exe" %COMMON% /EHsc /MT /external:I "%VC%\include" /external:I "%KIT%\Include\%VER%\ucrt" /external:I "%KIT%\Include\%VER%\um" ^
 /external:I "%KIT%\Include\%VER%\shared" /Fo"%OBJ%\%~1_cli.obj" /Fd"%OBJ%\%~4_cl.pdb" "%SRC%%~1\%~4.cxx" || exit /b 1
"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /SUBSYSTEM:CONSOLE,10.00 /INCREMENTAL:NO /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%OBJ%\%~3.pdb" /OUT:"%ROOT%\build\%~3.exe" "%OBJ%\%~1_cli.obj" /LIBPATH:"%VC%\lib\arm64" ^
 /LIBPATH:"%KIT%\Lib\%VER%\ucrt\arm64" /LIBPATH:"%KIT%\Lib\%VER%\um\arm64" kernel32.lib || exit /b 1

:no_cli
echo [3/6] no floating-point arithmetic in %~2.sys
"%BIN%\dumpbin.exe" /nologo /disasm:nobytes "%PKG%\%~2.sys" > "%OBJ%\%~2.asm" || exit /b 1
python "%ROOT%\tests\check_no_fp.py" "%OBJ%\%~2.asm" || exit /b 1

echo [4/6] sign and check %~2.inf
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\%~2.sys" || exit /b 1
if not "%~1"=="gpi" "%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%ROOT%\build\%~3.exe" || exit /b 1
copy /y "%SRC%%~1\%~2.inf" "%PKG%\%~2.inf" >nul || exit /b 1
"%INFVERIF%" /w /v "%PKG%\%~2.inf" || exit /b 1

echo [5/6] catalog
"%INF2CAT%" /driver:"%PKG%" /os:10_CO_ARM64,10_NI_ARM64,10_GE_ARM64 /uselocaltime || exit /b 1
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\%~5.cat" || exit /b 1

echo [6/6] copy
copy /y "%PKG%\*" "%OUT%\" >nul || exit /b 1
exit /b 0

