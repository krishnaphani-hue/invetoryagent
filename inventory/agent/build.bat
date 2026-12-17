@echo off
rem Builds InventoryAgent.exe with MSVC (run from any prompt, from this folder).
rem vswhere lives under "Program Files (x86)": its ")" would end a for-loop's command early, so run it from its folder.
set "VS="
pushd "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer" 2>nul && (
  for /f "usebackq delims=" %%i in (`.\vswhere.exe -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VS=%%i"
  popd
)
if not defined VS (echo MSVC Build Tools not found & exit /b 1)
call "%VS%\VC\Auxiliary\Build\vcvars64.bat" >nul
rem PostgreSQL folder with the libpq headers: set PG beforehand to override, else the newest installed version.
if not defined PG for /f "delims=" %%d in ('dir /b /ad /o-n "%ProgramFiles%\PostgreSQL" 2^>nul') do if not defined PG if exist "%ProgramFiles%\PostgreSQL\%%d\include\libpq-fe.h" set "PG=%ProgramFiles%\PostgreSQL\%%d"
if not defined PG (echo PostgreSQL with libpq headers not found under %ProgramFiles%\PostgreSQL & exit /b 1)
echo Using PostgreSQL at %PG%
if not exist out mkdir out
cl /nologo /std:c++17 /O2 /EHsc /MT /utf-8 /W3 /DINVENTORY_POSTGRES /I"%PG%\include" core\agent.cpp platform\win\platform_win.cpp platform\win\service_win.cpp /Fe:out\InventoryAgent.exe /Fo:out\ ^
   /link /LIBPATH:"%PG%\lib" libpq.lib advapi32.lib iphlpapi.lib ws2_32.lib version.lib winhttp.lib user32.lib shell32.lib /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup /MANIFEST:EMBED /MANIFESTINPUT:InventoryAgent.manifest || exit /b 1
copy /y config.ini out\config.ini >nul
rem libpq.dll and its dependencies must sit beside the exe
for %%f in (libpq.dll libssl-3-x64.dll libcrypto-3-x64.dll libintl-9.dll libiconv-2.dll libwinpthread-1.dll zlib1.dll) do (
  if exist "%PG%\bin\%%f" copy /y "%PG%\bin\%%f" out\ >nul
)
echo Built out\InventoryAgent.exe
