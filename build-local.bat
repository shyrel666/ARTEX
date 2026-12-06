@echo off
chcp 65001 >nul 2>&1
setlocal EnableExtensions DisableDelayedExpansion
set "ERRORLEVEL="
set "rc=1"
set "log="
set "reason=无法进入项目目录 %~dp0"
pushd "%~dp0" || goto finish

rem Start a fresh log even if Git Bash is missing.
set "reason=无法写入 data\local-bash\build.log，请检查目录权限。"
if not exist "data\local-bash\" (
    mkdir "data\local-bash" || goto leave
)
> "data\local-bash\build.log" echo [开始构建] %date% %time% || goto leave
set "log=%~dp0data\local-bash\build.log"

set "CHERE_INVOKING=1"
if not defined ARTEX_BASH set "ARTEX_BASH=D:\Git\bin\bash.exe"
set "reason=找不到 Git Bash，请检查 ARTEX_BASH 路径 %ARTEX_BASH%"
if not exist "%ARTEX_BASH%" goto leave
set "reason=请查看上方的错误信息或本次构建日志。"
"%ARTEX_BASH%" -lc "set -o pipefail && ./build.sh --local-bash 2>&1 | tee -a data/local-bash/build.log"
set "rc=%errorlevel%"
if "%rc%"=="0" if not exist "artex-bash.exe" (
    set "rc=1"
    set "reason=构建结束后未找到 artex-bash.exe。"
)

:leave
popd
:finish
if "%rc%"=="0" (call :summary) else (call :summary 1>&2)
if defined log call :summary >> "%log%"
if /i "%~1"=="--no-pause" goto done
if defined CI goto done
rem A redirected input stream belongs to the caller. Do not consume it.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "if ([Console]::IsInputRedirected) { exit 1 }"
if errorlevel 1 goto done
echo 按任意键结束...
pause >nul
:done
exit /b %rc%

:summary
setlocal EnableDelayedExpansion
echo(
echo ============================================================
if "!rc!"=="0" (
    echo [构建成功] artex-bash.exe 已更新
    echo 双击项目根目录的 start.bat 启动新版本。
) else (
    echo [构建失败] 退出码 !rc!
    echo !reason!
)
if defined log echo 本次日志  !log!
echo ============================================================
endlocal
exit /b 0
