#!/bin/sh
# Runs every automated test (Linux with mono, xvfb, node+acorn, python3+playwright+chrome).
set -e
cd "$(dirname "$0")"
API=/usr/lib/mono/4.5-api
OUT=/tmp/fsa-tests; rm -rf "$OUT" /tmp/FileWitness-demo; mkdir -p "$OUT"
echo "== Build";            ../build.sh
echo "== Engine tests";     mcs -nologo -out:$OUT/engine.exe ../src/Core/AuditEngine.cs ../src/Core/DemoData.cs EngineTests.cs 2>/dev/null; mono $OUT/engine.exe ../src/report-template.html $OUT
echo "== Fix tests";        mcs -nologo -out:$OUT/fix.exe ../src/Core/AuditEngine.cs FixTests.cs 2>/dev/null; mono $OUT/fix.exe ../src/report-template.html $OUT
echo "== Scenario test";    mcs -nologo -out:$OUT/harness.exe ../src/Core/AuditEngine.cs Harness.cs 2>/dev/null; mono $OUT/harness.exe $OUT/sample.html ../src/report-template.html | tail -1
echo "== IE11 / ES5 check"; NODE_PATH=/tmp/jsck/node_modules node ie11_check.js ../src/report-template.html
echo "== Browser tests";    python3 report_browser_test.py $OUT
echo "== GUI tests";        cp ../dist/FileWitness.exe $OUT/ && mcs -nologo -nostdlib -noconfig -r:$API/mscorlib.dll -r:$API/System.dll -r:$API/System.Core.dll -r:$API/System.Xml.dll -r:$API/System.Windows.Forms.dll -r:$API/System.Drawing.dll -r:$OUT/FileWitness.exe -out:$OUT/GuiTests.exe GuiTests.cs 2>/dev/null
cd $OUT && xvfb-run -a -s "-screen 0 1920x1080x24" mono GuiTests.exe 2>/dev/null | grep -E "PASS|FAIL|ERROR|TESTS"
