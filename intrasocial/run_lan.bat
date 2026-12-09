@echo off
setlocal
cd /d "%~dp0"
set PYTHONPATH=%~dp0;%PYTHONPATH%
if "%INTRASOCIAL_DB_PATH%"=="" set INTRASOCIAL_DB_PATH=intrasocial.db

:: Auto-detect LAN IP if INTRASOCIAL_API_URL is not already set
if "%INTRASOCIAL_API_URL%"=="" (
    set "INTRASOCIAL_API_URL=http://127.0.0.1:8000"
    for /f "tokens=*" %%a in ('powershell -NoProfile -Command "Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike ''127.*'' -and $_.IPAddress -notlike ''169.254.*'' } | Select-Object -First 1 -ExpandProperty IPAddress" 2^>nul') do set "LAN_IP=%%a"
    if not "%LAN_IP%"=="" (
        set "INTRASOCIAL_API_URL=http://%LAN_IP%:8000"
        echo Detected LAN IP: %LAN_IP%
    ) else (
        echo WARNING: Could not detect a non-loopback LAN IP address.
        echo         Other devices on your LAN will not be able to connect.
        echo         Set INTRASOCIAL_API_URL=http://<your-lan-ip>:8000 manually.
    )
)

echo Starting IntraSocial FastAPI server on 0.0.0.0:8000...
start "IntraSocial API" cmd /c uvicorn intrasocial.api.main:app --host 0.0.0.0 --port 8000

echo Starting IntraSocial Streamlit UI on 0.0.0.0:8501...
streamlit run intrasocial/ui/app.py --server.address 0.0.0.0 --server.port 8501
