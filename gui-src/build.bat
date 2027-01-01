@echo off
chcp 65001 >nul
cd /d "%~dp0"
where go >nul 2>nul || (echo Go не найден. Установите: winget install GoLang.Go  ^(затем откройте новое окно^) & pause & exit /b 1)
taskkill /IM ZapretGUI.exe /F >nul 2>nul
go build -mod=vendor -trimpath -ldflags "-H=windowsgui" -o ..\ZapretGUI.exe .
if errorlevel 1 (echo Ошибка сборки) else (echo Готово: ..\ZapretGUI.exe)
pause
