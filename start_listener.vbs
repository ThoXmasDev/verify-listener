' 验证码监听器 - 静默启动脚本
' 双击运行，无命令行窗口，后台静默监听

Dim objShell, pythonwPath, scriptPath, fso

Set objShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

pythonwPath = objShell.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\Programs\Python\Python314\pythonw.exe"
scriptPath = fso.GetParentFolderName(WScript.ScriptFullName) & "\verification_code_listener.py"

If Not fso.FileExists(pythonwPath) Then
    MsgBox "Error: pythonw.exe not found" & vbCrLf & pythonwPath, 48, "Startup Error"
    WScript.Quit 1
End If

If Not fso.FileExists(scriptPath) Then
    MsgBox "Error: script not found" & vbCrLf & scriptPath, 48, "Startup Error"
    WScript.Quit 1
End If

objShell.Run """" & pythonwPath & """ """ & scriptPath & """", 0, False
