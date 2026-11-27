Option Explicit

If WScript.Arguments.Count < 2 Then WScript.Quit 1

Dim scriptPath, expectedSsid, shell, psExe, command
scriptPath = WScript.Arguments(0)
expectedSsid = WScript.Arguments(1)

If InStr(scriptPath, """") > 0 Or InStr(expectedSsid, """") > 0 Then WScript.Quit 1

Set shell = CreateObject("WScript.Shell")
psExe = shell.ExpandEnvironmentStrings("%WINDIR%") & "\System32\WindowsPowerShell\v1.0\powershell.exe"
command = """" & psExe & """ -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File """ & scriptPath & """ -ExpectedSsid """ & expectedSsid & """"

WScript.Quit shell.Run(command, 0, True)
