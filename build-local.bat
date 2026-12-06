@echo off
chcp 65001 >nul 2>&1
setlocal DisableDelayedExpansion
set "ERRORLEVEL="
pushd "%~dp0" || exit /b 1
set "CHERE_INVOKING=1"
if not defined ARTEX_BASH set "ARTEX_BASH=D:\Git\bin\bash.exe"
if not exist "%ARTEX_BASH%" (
    echo Git Bash was not found. Set ARTEX_BASH to the full path of bash.exe. 1>&2
    popd
    exit /b 1
)
"%ARTEX_BASH%" -lc "set -o pipefail && mkdir -p data/local-bash && ./build.sh --local-bash 2>&1 | tee data/local-bash/build.log"
set "rc=%errorlevel%"
if not "%rc%"=="0" echo Build failed. Check data\local-bash\build.log for details. 1>&2
popd
exit /b %rc%
