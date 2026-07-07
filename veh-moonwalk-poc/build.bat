@echo off
:: Build: VEH + SilentMoonwalk PoC
:: Requires: MSVC (cl.exe) + MASM (ml64.exe) in PATH
:: Run from a "x64 Native Tools Command Prompt for VS"

echo [*] Assembling trampoline...
ml64 /c moonwalk_trampoline.asm
if errorlevel 1 (
    echo [-] MASM failed. Building without trampoline...
    cl /O2 /EHsc /W3 /Zi veh_moonwalk_poc.cpp dbghelp.lib /Fe:veh_moonwalk_poc.exe
) else (
    echo [*] Compiling C++ with trampoline...
    cl /O2 /EHsc /W3 /Zi /D_MOONWALK_ASM_LINKED ^
       veh_moonwalk_poc.cpp ^
       moonwalk_trampoline.obj ^
       dbghelp.lib ^
       /Fe:veh_moonwalk_poc.exe
)

if errorlevel 1 (
    echo [-] Build failed.
) else (
    echo [+] Built: veh_moonwalk_poc.exe
)
