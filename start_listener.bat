@echo off
REM ── 验证码自动提取器 启动脚本 ──────────────────────────
REM 
REM 两种模式：
REM   start_listener.bat          → 弹窗显示日志
REM   start_listener.bat silent   → 后台静默运行（无窗口）

set PYTHON=%LOCALAPPDATA%\Programs\Python\Python314\python.exe
set PYTHONW=%LOCALAPPDATA%\Programs\Python\Python314\pythonw.exe
set SCRIPT=%~dp0verification_code_listener.py

cd /d "%~dp0"

if /i "%1"=="silent" (
    if exist "%PYTHONW%" (
        start "" "%PYTHONW%" "%SCRIPT%"
        echo.
        echo ✅ 验证码监听器已后台启动！
        echo   收到验证码后会自动复制到剪贴板，听到"嘀"声即可粘贴。
        echo   要停止：打开任务管理器 → 结束 pythonw.exe
        echo.
        timeout /t 3 >nul
        exit /b 0
    ) else (
        echo 找不到 pythonw.exe，改用命令行窗口运行...
    )
)

echo.
echo 🚀 启动验证码监听器（命令行窗口模式）...
echo   按 Ctrl+C 停止
echo.
"%PYTHON%" "%SCRIPT%"
pause
