' ??????????????????????
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = Left(WScript.ScriptFullName, InStrRev(WScript.ScriptFullName, "\"))
sh.CurrentDirectory = dir
nodeCmd = "node"
defaultNode = "C:\Program Files\nodejs\node.exe"
If fso.FileExists(defaultNode) Then nodeCmd = """" & defaultNode & """"
sh.Run nodeCmd & " relay.mjs", 0, False