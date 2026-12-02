@echo off
setlocal
rem Build usb-unshortcut executables: dist\usb-unshortcut.exe (GUI), dist\usb-unshortcut-cli.exe (CLI)
chcp 65001 >nul
cd /d "%~dp0.."

where python >nul 2>nul || (echo [ERROR] Python not found in PATH. & goto :end)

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
echo.
echo [ERROR] Build failed. See the message above.

:end
echo.
pause
