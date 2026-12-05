@echo off
setlocal DisableDelayedExpansion
chcp 65001 >nul
pushd "%~dp0.." || exit /b 2
if exist "bin\gguf-guard-windows.exe" goto native
where cargo.exe >nul 2>nul
if errorlevel 1 goto fallback
rustc --version >nul 2>nul
if errorlevel 1 goto fallback
cargo build --bin gguf-guard --release --locked --offline
if errorlevel 1 goto fallback
cargo run --quiet --release --locked --offline -- --all-drives
goto finished
:native
"bin\gguf-guard-windows.exe" --all-drives
goto finished
:fallback
set "GGUF_GUARD_PACKAGE=%CD%"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command "$ErrorActionPreference='Stop'; try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false); Add-Type -TypeDefinition ([IO.File]::ReadAllText([IO.Path]::Combine($env:GGUF_GUARD_PACKAGE,'launchers','Hash-Only-Windows.cs'))); exit ([GgufLocalSweep]::Run([IO.Path]::Combine($env:GGUF_GUARD_PACKAGE,'src','indicators.tsv'))) } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 2 }"
:finished
set "gguf_exit=%ERRORLEVEL%"
popd
echo.
pause
exit /b %gguf_exit%
