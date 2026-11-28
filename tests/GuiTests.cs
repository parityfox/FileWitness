// Automated GUI test: drives every view and button of the real MainForm in demo mode and records any exception.
// Build: mcs -r:FileWitness.exe -r:System.Windows.Forms.dll -r:System.Drawing.dll GuiTests.cs   Run: xvfb-run mono GuiTests.exe
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;
using FileWitness;

static class GuiTests
{
    static MainForm f;
    static int pass, fail;
    static readonly List<string> errors = new List<string>();
    static readonly BindingFlags NP = BindingFlags.NonPublic | BindingFlags.Instance;

    static void Check(bool ok, string name) { if (ok) pass++; else fail++; Console.WriteLine((ok ? "  PASS  " : "  FAIL  ") + name); }
    static T Get<T>(string field) { return (T)typeof(MainForm).GetField(field, NP).GetValue(f); }
    static void Call(string method, params object[] args) { typeof(MainForm).GetMethod(method, NP).Invoke(f, args); }
    static void Click(Control c) { typeof(Control).GetMethod("OnClick", NP).Invoke(c, new object[] { EventArgs.Empty }); }
    static bool Busy { get { return Get<int>("_busyCount") > 0; } }
    static void Shot(string name) { try { System.Diagnostics.Process.Start("import", "-window root /tmp/gui-" + name + ".png").WaitForExit(); } catch { } }

    // run each step on the UI thread, waiting for background work between steps
    static IEnumerator<int> Steps()
    {
        // ---------------------------------------------------------- dashboard
        Console.WriteLine("Dashboard");
        while (Busy) yield return 100;
        var kpi = Get<Dictionary<string, KpiTile>>("_kpi");
        var rows = Get<List<ActivityRow>>("_dashRows");
        Check(_views()["Dashboard"].Visible, "opens on Dashboard when folders are configured");
        Check(rows.Count > 0 && kpi["Activities"].Value == rows.Count.ToString("N0"), "KPI 'Activities' matches loaded rows (" + rows.Count + ")");
        Check(Get<DateTime>("_dashFrom") <= rows.Min(r => r.Time), "rows are inside the selected period");

        var periods = Get<List<Pill>>("_periodPills");
        Click(periods[1]); Click(periods[2]); Click(periods[1]);   // rapid switching (race)
        while (Busy) yield return 100;
        yield return 300;
        rows = Get<List<ActivityRow>>("_dashRows");
        var from = Get<DateTime>("_dashFrom");
        Check(Math.Abs((DateTime.Now - from).TotalHours - 168) < 1 && rows.All(r => r.Time >= from), "rapid period switching ends on the last choice (7 days)");
        Check(kpi["Activities"].Value == rows.Count.ToString("N0"), "KPIs refreshed for 7 days (" + rows.Count + " rows)");
        yield return 800; Shot("dashboard");

        var grid = Get<ActivityGrid>("_grid");
        Click(kpi["Deleted"]);
        var gridRows = (List<ActivityRow>)typeof(ActivityGrid).GetField("_rows", NP).GetValue(grid);
        Check(gridRows.Count > 0 && gridRows.All(r => r.Action == Actions.Deleted), "click Deleted tile -> grid shows only deletes");
        var chips = Get<FlowLayoutPanel>("_chipFlow");
        Click(chips.Controls.Cast<Control>().Last());   // "All"
        gridRows = (List<ActivityRow>)typeof(ActivityGrid).GetField("_rows", NP).GetValue(grid);
        Check(gridRows.Count == Math.Min(5000, rows.Count), "All chip restores every action");
        var openedChip = chips.Controls.Cast<Control>().First(c => (c.Tag as string) == Actions.Opened);
        Click(openedChip);
        gridRows = (List<ActivityRow>)typeof(ActivityGrid).GetField("_rows", NP).GetValue(grid);
        Check(!gridRows.Any(r => r.Action == Actions.Opened), "action chip toggles an action off");
        chips = Get<FlowLayoutPanel>("_chipFlow");
        Click(chips.Controls.Cast<Control>().Last());

        var topUsers = Get<BarList>("_topUsers");
        var ev = (MulticastDelegate)typeof(BarList).GetField("ItemClicked", NP).GetValue(topUsers);
        string someUser = rows[0].User;
        ev.DynamicInvoke(someUser);
        gridRows = (List<ActivityRow>)typeof(ActivityGrid).GetField("_rows", NP).GetValue(grid);
        var filterFlow = Get<FlowLayoutPanel>("_filterFlow");
        Check(gridRows.All(r => r.User == someUser) && filterFlow.Controls.Count == 1, "click a user -> filtered, filter pill shown");
        Click(filterFlow.Controls[0]);
        Check(Get<FlowLayoutPanel>("_filterFlow").Controls.Count == 0 && Get<string>("_filterUser") == null, "click filter pill -> filter cleared");
        var pathEv = (MulticastDelegate)typeof(ActivityGrid).GetField("PathClicked", NP).GetValue(grid);
        pathEv.DynamicInvoke(rows[0].Path);
        gridRows = (List<ActivityRow>)typeof(ActivityGrid).GetField("_rows", NP).GetValue(grid);
        Check(gridRows.All(r => r.Path == rows[0].Path), "click a file in the table -> file history");
        yield return 800; Shot("dashboard-filtered");
        Click(Get<FlowLayoutPanel>("_filterFlow").Controls[0]);
        var oldChip = Get<FlowLayoutPanel>("_chipFlow").Controls[0];
        for (int i = 0; i < 300; i++) Call("ApplyDashboard");
        Check(oldChip.IsDisposed && Get<FlowLayoutPanel>("_chipFlow").Controls.Count <= Actions.All.Length + 1, "300 refreshes: old chip controls disposed (no handle leak)");

        string demoDir = Path.Combine(Path.GetTempPath(), "FileWitness-demo");
        int before = Directory.Exists(demoDir) ? Directory.GetFiles(demoDir, "*.html").Length : 0;
        Call("OpenDashboardReport");
        while (Busy) yield return 100;
        var htmls = Directory.Exists(demoDir) ? Directory.GetFiles(demoDir, "*.html").OrderBy(File.GetLastWriteTime).ToList() : new List<string>();
        Check(htmls.Count == before + 1 && File.ReadAllText(htmls.Last()).Contains(rows[0].Path.Replace("\\", "\\\\")), "Open full report creates the HTML report with the rows");
        Check(File.Exists(Path.ChangeExtension(htmls.Last(), ".csv")), "...and the CSV");

        // ---------------------------------------------------------- reports
        Console.WriteLine("Reports");
        Call("ShowView", "Reports");
        Check(_views()["Reports"].Visible && Get<Card>("_logCard").Visible, "Reports view with activity log");
        var ranges = Get<List<Pill>>("_rangePills");
        var fromPicker = Get<DateTimePicker>("_from");
        for (int i = 0; i < ranges.Count; i++) Click(ranges[i]);
        Check(fromPicker.Enabled, "Custom range enables the date pickers");
        Click(ranges[3]);
        Check(!fromPicker.Enabled && Math.Abs((DateTime.Now - fromPicker.Value).TotalDays - 7) < 0.1, "7 days preset fills the dates");
        Get<TextBox>("_userFilter").Text = "anita";
        Call("GenerateReport");
        while (Busy) yield return 100;
        var recent = Get<ListBox>("_recentReports");
        Check(recent.Items.Count >= 2, "Generate report adds to Recent reports (" + recent.Items.Count + ")");
        var newest = (FileInfo)recent.Items[0];
        string txt = File.ReadAllText(newest.FullName);
        Check(txt.Contains("anita.rao") && !txt.Contains("vikram.singh"), "user filter applied to the generated report");
        Get<TextBox>("_userFilter").Text = "";
        yield return 800; Shot("reports");

        // ---------------------------------------------------------- setup
        Console.WriteLine("Setup");
        Call("ShowView", "Setup");
        var folders = Get<FolderList>("_folders");
        Check(folders.Items.Count == 4 && folders.Audited.Count == 4, "demo folders listed as audited");
        folders.Items.Add(@"E:\NewShare");
        folders.Refresh();
        Check(!folders.Audited.Contains(@"E:\NewShare"), "new folder shows 'Not applied yet'");
        Call("EnableAuditing");
        Check(folders.Audited.Contains(@"E:\NewShare"), "Enable auditing (demo) marks it audited, no changes made");
        yield return 800; Shot("setup");

        // ---------------------------------------------------------- status
        Console.WriteLine("Status");
        Call("ShowView", "Status");
        while (Busy) yield return 100;
        var status = Get<StatusList>("_statusList");
        var items = (System.Collections.IList)typeof(StatusList).GetField("_items", NP).GetValue(status);
        Check(items.Count == 4 + folders.Items.Count, "status shows policy, log, collector and every folder (" + items.Count + ")");
        Call("RunSelfTest");
        Check(Get<TextBox>("_log").Text.Contains("self-test runs only on a real server"), "self-test button handled in demo mode");
        yield return 800; Shot("status");

        // ---------------------------------------------------------- layout robustness
        Console.WriteLine("Layout");
        foreach (var v in new[] { "Dashboard", "Reports", "Setup", "Status" })
        {
            Call("ShowView", v);
            f.Size = f.MinimumSize; f.PerformLayout(); f.Refresh();
            f.Size = new Size(1920, 1080); f.PerformLayout(); f.Refresh();
            f.WindowState = FormWindowState.Maximized; f.Refresh(); f.WindowState = FormWindowState.Normal;
        }
        Check(errors.Count == 0, "resize/maximize every view without errors");
        Call("ShowView", "Dashboard");
        f.Size = new Size(1280, 860);

        // ---------------------------------------------------------- close while loading
        Console.WriteLine("Shutdown");
        Click(Get<List<Pill>>("_periodPills")[2]);
        f.Close();
        yield return 1500;
        Check(true, "closing the window during a background load");
        yield return -1;
    }

    static Dictionary<string, Control> _views() { return Get<Dictionary<string, Control>>("_views"); }

    [STAThread]
    static int Main()
    {
        Application.ThreadException += (s, e) => { errors.Add(e.Exception.ToString()); Console.WriteLine("  ERROR " + e.Exception.Message); };
        AppDomain.CurrentDomain.UnhandledException += (s, e) => { errors.Add(e.ExceptionObject.ToString()); Console.WriteLine("  ERROR " + e.ExceptionObject); };
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.EnableVisualStyles();
        f = new MainForm(true) { StartPosition = FormStartPosition.Manual, Location = new Point(0, 0), Size = new Size(1280, 860) };
        var steps = Steps();
        var timer = new Timer { Interval = 1500 };
        bool finished = false;
        timer.Tick += (s, e) =>
        {
            timer.Stop();
            try
            {
                if (!steps.MoveNext() || steps.Current < 0) { finished = true; Application.Exit(); return; }
                timer.Interval = Math.Max(50, steps.Current);
                timer.Start();
            }
            catch (Exception ex) { errors.Add(ex.ToString()); Console.WriteLine("  ERROR in step: " + (ex.InnerException ?? ex)); finished = true; Application.Exit(); }
        };
        f.Shown += (s, e) => timer.Start();
        f.FormClosed += (s, e) => { if (!finished) timer.Start(); };
        var ctx = new ApplicationContext();
        f.Show();
        Application.Run(ctx);
        Check(errors.Count == 0, "no unhandled exceptions during the whole run" + (errors.Count > 0 ? ": " + errors[0].Split('\n')[0] : ""));
        Console.WriteLine();
        Console.WriteLine(fail == 0 ? "ALL " + pass + " GUI TESTS PASSED" : fail + " FAILED, " + pass + " passed");
        return fail == 0 ? 0 : 1;
    }
}
