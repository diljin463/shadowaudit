@echo off
title ShadowAudit v1.0 Launcher
echo ===================================================
echo   Starting ShadowAudit Forensic Engine & Testbeds
echo ===================================================

start "ShadowMart (8001)" cmd /k ".venv\Scripts\uvicorn testbeds.shadowmart.app:app --port 8001"
start "ShadowRide (8002)" cmd /k ".venv\Scripts\uvicorn testbeds.shadowride.app:app --port 8002"
timeout /t 2 /nobreak >nul
start "ShadowAudit Core (8000)" cmd /k ".venv\Scripts\uvicorn backend.app.main:app --port 8000"

timeout /t 3 /nobreak >nul
start "" "http://127.0.0.1:8000/dashboard"

echo All 3 services launched! Close the 3 black server windows when finished.