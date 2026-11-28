#!/bin/sh
# Builds FileWitness.exe (.NET Framework 4.5, AnyCPU) with Mono's C# compiler.
set -e
cd "$(dirname "$0")/src"
API=/usr/lib/mono/4.5-api
mkdir -p ../dist
x86_64-w64-mingw32-windres --preprocessor=cpp -i app.rc -O res -o ../obj-app.res || \
  x86_64-w64-mingw32-windres -i app.rc -O res -o ../obj-app.res
mcs -nologo -target:winexe -platform:anycpu -optimize+ -langversion:6 -nostdlib -noconfig \
  -r:$API/mscorlib.dll -r:$API/System.dll -r:$API/System.Core.dll -r:$API/System.Xml.dll \
  -r:$API/System.Windows.Forms.dll -r:$API/System.Drawing.dll \
  -win32res:../obj-app.res \
  -resource:report-template.html,FileWitness.report-template.html \
  -out:../dist/FileWitness.exe \
  Core/AuditEngine.cs Core/DemoData.cs UI/Theme.cs Windows/WinPlatform.cs Windows/Program.cs Windows/MainForm.cs
echo "Built dist/FileWitness.exe"
