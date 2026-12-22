@echo off
setlocal
cd /d "%~dp0"

rem Python bul: 'python' yoksa 'py -3' kullan (Windows py launcher)
set "PYCMD="
where python >nul 2>nul && set "PYCMD=python"
if not defined PYCMD where py >nul 2>nul && set "PYCMD=py -3"
if not defined PYCMD (
    echo [MeshDrop] HATA: Python bulunamadi. Python 3 kurun.
    exit /b 1
)

rem venv varsa onu kullan, yoksa oluştur
if not exist "venv\Scripts\python.exe" (
    echo [MeshDrop] venv bulunamadi, olusturuluyor...
    %PYCMD% -m venv venv
    if errorlevel 1 (
        echo [MeshDrop] HATA: 'python -m venv' basarisiz. Python 3 kurulu mu?
        exit /b 1
    )
    echo [MeshDrop] Bagimliliklar kuruluyor...
    "venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt
    if errorlevel 1 (
        echo [MeshDrop] HATA: pip install basarisiz.
        exit /b 1
    )
)

echo [MeshDrop] Sunucu baslatiliyor: http://0.0.0.0:8765
"venv\Scripts\python.exe" -m uvicorn server.main:app --host 0.0.0.0 --port 8765

endlocal