' Minihunt silent launcher helper.
' Runs the given batch file in a hidden window, so double-clicking
' 启动Minihunt.bat only flashes a console for a moment instead of
' keeping a cmd window open. Kept ASCII-only on purpose.

Set sh = CreateObject("WScript.Shell")
If WScript.Arguments.Count > 0 Then
  sh.Run """" & WScript.Arguments(0) & """ --hidden", 0, False
End If