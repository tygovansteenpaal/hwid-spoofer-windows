@echo off
REM HWID Spoofer build script
REM Requires: Visual Studio 2022, WDK 11 (10.0.26100+)

setlocal

set WDK_INC=C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0
set WDK_LIB=C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0

echo [*] Building kernel driver...
cd driver

REM Use MSBuild with WDK project if available, otherwise manual cl.exe
where msbuild >nul 2>&1
if %ERRORLEVEL%==0 (
    echo [*] MSBuild found — create a WDK driver project and reference these sources
) else (
    echo [!] MSBuild not found
)

echo.
echo [*] Building usermode CLI...
cd ..\usermode

cl.exe /std:c++17 /W4 /EHsc /DUNICODE /D_UNICODE ^
    /I"%WDK_INC%\um" ^
    /I"%WDK_INC%\shared" ^
    main.cpp spoof_volume.cpp ^
    /link ntdll.lib ^
    /OUT:hwid-spoofer-cli.exe

if %ERRORLEVEL%==0 (
    echo [+] hwid-spoofer-cli.exe built
) else (
    echo [!] Build failed
)

cd ..
echo.
echo [*] Load driver:
echo     sc create HWIDSpoofer binPath= "%%CD%%\driver\HWIDSpoofer.sys" type= kernel start= demand
echo     sc start HWIDSpoofer
echo.
echo [*] Usage:
echo     hwid-spoofer-cli.exe --all
echo     hwid-spoofer-cli.exe --disk --smbios --mac
echo     hwid-spoofer-cli.exe --restore
