@echo off
setlocal enabledelayedexpansion
REM Build and run MoniKa's native unit tests (same toolchain lookup as build.bat).
cd /d "%~dp0..\.."

where cl >nul 2>nul
if errorlevel 1 (
  set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
  if not exist "!VSWHERE!" (
    echo [!] Could not find vswhere / VS Build Tools.
    exit /b 1
  )
  for /f "usebackq tokens=*" %%i in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSPATH=%%i"
  if not defined VSPATH (
    echo [!] VC Tools not installed.
    exit /b 1
  )
  call "!VSPATH!\VC\Auxiliary\Build\vcvars64.bat" >nul
)

if not exist x64\NativeTests mkdir x64\NativeTests
cl /nologo /std:c++17 /EHsc /O2 /W3 /WX /MD /DUNICODE /D_UNICODE ^
   tests\native\native_tests.cpp src\profile.cpp src\scanner.cpp src\oracle.cpp ^
   /Fe:x64\NativeTests\native_tests.exe /Fo:x64\NativeTests\ ^
   /link bcrypt.lib advapi32.lib
if errorlevel 1 ( echo [!] native test build failed & exit /b 1 )

x64\NativeTests\native_tests.exe
exit /b %errorlevel%
