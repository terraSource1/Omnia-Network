@echo off
chcp 65001 >nul
title Omnia-Network Server (Rust + WebApp)
echo ========================================================
echo   Avvio Server Omnia-Network su Windows
echo ========================================================
echo.

cd /d "%~dp0..\.."

:: Verifica che la toolchain Rust sia installata
cargo --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERRORE] Rust non e installato o non e presente nel PATH.
    echo Installalo da https://rustup.rs/
    echo.
    pause
    exit /b 1
)

echo [SETUP] Compilazione del server Rust (release)...
cargo build --release --manifest-path backend\Cargo.toml
if %errorlevel% neq 0 (
    echo [ERRORE] Compilazione fallita.
    pause
    exit /b 1
)

echo.
echo ========================================================
echo   Omnia-Network attivo con successo!
echo   Accesso Browser Locale:   http://localhost:8000
echo   Accesso da altri PC LAN:  http://[IP-DI-QUESTO-PC]:8000
echo ========================================================
echo.

:: Apertura automatica nel browser predefinito
start http://localhost:8000

:: Avvio del server su 0.0.0.0:8000
set OMNIA_GATEWAY_ADDR=0.0.0.0:8000
backend\target\release\omnia_backend_rust.exe
pause
