' Silent zero-console startup launcher for ArcP tray daemon mode
Option Explicit

Dim fso, shell, repoDir
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

repoDir = fso.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = repoDir
shell.Run Chr(34) & repoDir & "\run_arcp_tray.bat" & Chr(34), 0, False
