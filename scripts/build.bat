@echo off
setlocal
set "RC=0"
rem Build usb-unshortcut executables: dist\usb-unshortcut.exe (GUI), dist\usb-unshortcut-cli.exe (CLI)
chcp 65001 >nul
cd /d "%~dp0.."

where python >nul 2>nul || (echo [ERROR] Python not found in PATH. & set "RC=1" & goto :end)

rem An exe that is still running (or being scanned by antivirus) cannot be overwritten.
echo [0/3] Checking previous build...
call :prepare_exe usb-unshortcut.exe || (set "RC=1" & goto :end)
call :prepare_exe usb-unshortcut-cli.exe || (set "RC=1" & goto :end)

echo [1/3] Installing build tools...
python -m pip install -q -e . pyinstaller || goto :fail

echo [2/3] Building GUI exe...
python -m PyInstaller --noconfirm --clean --onefile --windowed --name usb-unshortcut ^
  --icon src\usb_unshortcut\assets\icon.ico --paths src ^
  --collect-data sv_ttk --collect-data usb_unshortcut packaging\gui_entry.py || goto :fail

echo [3/3] Building CLI exe...
python -m PyInstaller --noconfirm --clean --onefile --console --name usb-unshortcut-cli ^
  --icon src\usb_unshortcut\assets\icon.ico --paths src ^
  --collect-data sv_ttk --collect-data usb_unshortcut packaging\cli_entry.py || goto :fail

echo.
echo [OK] Done:
dir /b dist\*.exe
echo Output folder: %CD%\dist
goto :end

:fail
set "RC=1"
echo.
echo [ERROR] Build failed. See the message above.

:end
echo.
rem CI sets NO_PAUSE=1 so the window does not wait for a key
if not defined NO_PAUSE pause
exit /b %RC%


rem ---------------------------------------------------------------------------
rem :prepare_exe NAME
rem   If NAME is running, offer to close it. Then delete dist\NAME so the build
rem   can write a new one. Returns 1 if it is still locked.
rem ---------------------------------------------------------------------------
:prepare_exe
tasklist /FI "IMAGENAME eq %~1" /NH 2>nul | find /I "%~1" >nul
if errorlevel 1 goto :prepare_delete
echo.
echo [!] %~1 is running. It must be closed before building.
rem AUTO_CLOSE=1 closes it without asking (used by CI)
if defined AUTO_CLOSE goto :prepare_kill
choice /C YN /M "    Close it now"
if errorlevel 2 (
    echo [ERROR] Close %~1 and run this script again.
    exit /b 1
)
:prepare_kill
taskkill /IM "%~1" /F >nul 2>nul
call :sleep 1

:prepare_delete
if not exist "dist\%~1" exit /b 0
for /L %%i in (1,1,5) do (
    del /f /q "dist\%~1" >nul 2>nul
    if not exist "dist\%~1" exit /b 0
    call :sleep 1
)
echo.
echo [ERROR] dist\%~1 is locked: it is still running somewhere, or antivirus is scanning it.
echo         Close it (or wait a few seconds) and run this script again.
exit /b 1

rem :sleep SECONDS  (timeout.exe fails when input is redirected, so use ping)
:sleep
ping -n %~1 127.0.0.1 >nul 2>nul
ping -n 2 127.0.0.1 >nul 2>nul
exit /b 0
