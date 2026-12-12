@echo off
setlocal enabledelayedexpansion
set ROOT=%~dp0
set ARCHIVE=%ROOT%archive.ignore

if not exist "%ARCHIVE%" mkdir "%ARCHIVE%"

echo Moving old/unneeded scratch files into %ARCHIVE%
echo.

call :movefile "claude102926.txt"
call :movefile "cleanup11226.bat"
call :movefile "packages\mcp\test\tmp_dbg_zzz.test.ts"
call :movefile "docs\evidence\python-stage-validation-attempt1-20261021.txt"
call :movefile "docs\evidence\python-stage-validation-attempt2-20261021.txt"
call :movefile "docs\stage-15-plan.md"
call :movefile "docs\handoff\stage-16-plan.md"
call :movefile "docs\handoff\stage-16a.md"
call :movefile "docs\handoff\stage-16b-entry.md"
call :movefile "docs\handoff\stage-16c-entry.md"
call :movefile "docs\handoff\stage-10-11-verification.md"
call :movefile "docs\python-stage-audit.md"

if exist "%ROOT%packages\airmf\" (
    call :movefile "packages\airmf.zip"
) else (
    echo SKIP  packages\airmf.zip  (packages\airmf\ not found - zip may be the only copy, not moving^)
)

echo.
echo Done. Review %ARCHIVE% and delete anything you confirm you no longer need.
goto :eof

:movefile
set "SRC=%ROOT%%~1"
if exist "%SRC%" (
    for %%F in ("%~1") do set "DEST=%ARCHIVE%\%%~nxF"
    move /Y "%SRC%" "!DEST!" >nul
    echo MOVED %~1
) else (
    echo SKIP  %~1  (not found^)
)
goto :eof
