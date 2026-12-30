# ── 验证码监听器 自启动安装脚本 ──────────────────────
# 在开始菜单启动文件夹中创建快捷方式
# 右键 → 使用 PowerShell 运行

$ErrorActionPreference = "Stop"

$startupFolder = [Environment]::GetFolderPath("Startup")
$shortcutPath = Join-Path $startupFolder "VerificationCodeListener.lnk"
$pythonwPath = Join-Path $env:LOCALAPPDATA "Programs\Python\Python314\pythonw.exe"
$scriptPath = Join-Path (Split-Path $PSCommandPath -Parent) "verification_code_listener.py"

if (-not (Test-Path $pythonwPath)) {
    Write-Host "ERROR: pythonw.exe not found: $pythonwPath" -ForegroundColor Red
    pause
    exit 1
}
if (-not (Test-Path $scriptPath)) {
    Write-Host "ERROR: script not found: $scriptPath" -ForegroundColor Red
    pause
    exit 1
}

$WshShell = New-Object -ComObject WScript.Shell
$shortcut = $WshShell.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $pythonwPath
$shortcut.Arguments = "`"$scriptPath`""
$shortcut.WorkingDirectory = Split-Path $scriptPath -Parent
$shortcut.Description = "Auto-copy verification codes to clipboard"
$shortcut.WindowStyle = 7
$shortcut.Save()

Write-Host "SUCCESS: Startup shortcut created!" -ForegroundColor Green
Write-Host "  $shortcutPath" -ForegroundColor Cyan
Write-Host ""
Write-Host "After next reboot, listener will auto-start."
Write-Host "To disable: delete the shortcut above."

$choice = Read-Host "`nStart listener now? (y/n)"
if ($choice -eq 'y') {
    Start-Process -FilePath $pythonwPath -ArgumentList "`"$scriptPath`"" -WindowStyle Hidden
    Write-Host "Listener started in background!" -ForegroundColor Green
}

pause
