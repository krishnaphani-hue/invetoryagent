@echo off
rem Builds and runs the portable-core tests with MSVC (no libpq needed). Run from the agent folder or this one.
set "VS="
pushd "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer" 2>nul && (
  for /f "usebackq delims=" %%i in (`.\vswhere.exe -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
  popd
)
if not defined VS (echo MSVC Build Tools not found & exit /b 1)
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d "%~dp0"
if not exist out mkdir out
cl /nologo /std:c++17 /EHsc /utf-8 /W3 core_test.cpp ..\core\agent.cpp /Fe:out\core_test.exe /Fo:out\ || exit /b 1
out\core_test.exe || exit /b 1
cl /nologo /std:c++17 /EHsc /utf-8 /W3 linux_parse_test.cpp ..\platform\linux\linux_parse.cpp /Fe:out\linux_parse_test.exe /Fo:out\ || exit /b 1
out\linux_parse_test.exe || exit /b 1
