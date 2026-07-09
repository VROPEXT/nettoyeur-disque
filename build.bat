@echo off
cd /d "%~dp0"
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe -nologo -target:winexe -codepage:65001 -out:NettoyeurDisque.exe -r:Microsoft.VisualBasic.dll Program.cs
if %errorlevel%==0 (echo Compilation OK : NettoyeurDisque.exe) else (echo ERREUR de compilation)
pause
