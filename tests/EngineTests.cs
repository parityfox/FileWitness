// Edge-case and regression tests for the audit engine (platform-neutral).
// Build/run:  mcs -out:t.exe ../src/Core/AuditEngine.cs ../src/Core/DemoData.cs EngineTests.cs && mono t.exe ../src/report-template.html outdir
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security;
using System.Text;
using FileWitness;

static class EngineTests
{
    static int pass, fail;
    static long rec = 1;
    static void Check(bool ok, string name) { if (ok) pass++; else fail++; Console.WriteLine((ok ? "  PASS  " : "  FAIL  ") + name); }

    class Items : IItemStateProvider
    {
        public Dictionary<string, ItemState> Map = new Dictionary<string, ItemState>(StringComparer.OrdinalIgnoreCase);
        public ItemState Get(string p) { ItemState s; return Map.TryGetValue(p, out s) ? s : new ItemState { Exists = true, LastWrite = DateTime.Now.AddYears(-1) }; }
    }

    static string Xml(int id, DateTime t, Dictionary<string, string> d, bool failure = false, long recordId = 0)
    {
        var data = string.Concat(d.Select(kv => "<Data Name='" + kv.Key + "'>" + SecurityElement.Escape(kv.Value) + "</Data>"));
        return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + id + "</EventID><Keywords>" +
               (failure ? "0x8010000000000000" : "0x8020000000000000") + "</Keywords><TimeCreated SystemTime='" + t.ToUniversalTime().ToString("o") +
               "'/><EventRecordID>" + (recordId > 0 ? recordId : rec++) + "</EventRecordID></System><EventData>" + data + "</EventData></Event>";
    }

    static AuditRecord Acc(string user, string path, DateTime t, int mask, string handle = "0x10", string lid = "0x1", string pid = "0x4", string proc = "")
    {
        return EventXml.Parse(Xml(4663, t, new Dictionary<string, string> {
            {"SubjectUserName", user}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", lid}, {"ObjectType", "File"}, {"ObjectName", path},
            {"HandleId", handle}, {"AccessMask", "0x" + mask.ToString("x")}, {"ProcessId", pid}, {"ProcessName", proc} }));
    }
    static AuditRecord Del(string user, string handle, DateTime t, string pid = "0x4")
    {
        return EventXml.Parse(Xml(4660, t, new Dictionary<string, string> { {"SubjectUserName", user}, {"SubjectDomainName", "CONTOSO"}, {"HandleId", handle}, {"ProcessId", pid} }));
    }
    static AuditRecord Logon(string lid, string ip, string ws, DateTime t)
    {
        return EventXml.Parse(Xml(4624, t, new Dictionary<string, string> { {"TargetLogonId", lid}, {"IpAddress", ip}, {"WorkstationName", ws}, {"LogonType", "3"} }));
    }
    static List<ActivityRow> Run(Items items, params AuditRecord[] recs)
    {
        var o = new AuditOptions();
        return Activity.Compress(new Classifier(o, items).Classify(recs), o.CollapseSeconds);
    }

    static int Main(string[] args)
    {
        string template = File.ReadAllText(args[0]);
        string outDir = args.Length > 1 ? args[1] : ".";
        Directory.CreateDirectory(outDir);
        var t0 = DateTime.Today.AddHours(10);
        var items = new Items();

        Console.WriteLine("Parsing");
        var p = EventXml.Parse(Xml(4663, t0, new Dictionary<string, string> { {"ObjectName", @"D:\a & b <c>.txt"}, {"AccessMask", "0x1"} }, false, 42));
        Check(p.Id == 4663 && p.RecordId == 42 && p.Get("ObjectName") == @"D:\a & b <c>.txt", "XML entities decoded, ids parsed");
        Check(Math.Abs((p.Time - t0).TotalSeconds) < 1, "UTC SystemTime converted to local time");
        Check(EventXml.Parse(Xml(4656, t0, new Dictionary<string, string>(), true)).Failure, "Audit Failure keyword detected");
        Check(!EventXml.Parse(Xml(4663, t0, new Dictionary<string, string>())).Failure, "Audit Success keyword detected");
        bool threw = false; try { EventXml.Parse("<Event><broken"); } catch { threw = true; }
        Check(threw, "malformed XML raises (caller skips it)");
        var noData = EventXml.Parse("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4663</EventID><EventRecordID>7</EventRecordID></System></Event>");
        Check(noData.Get("ObjectName") == "" && noData.Time == default(DateTime), "event without EventData/TimeCreated does not crash");
        Check(Util.Hex("0x10000") == 0x10000 && Util.Hex("garbage") == 0 && Util.Hex(null) == 0 && Util.Hex("  0X2 ") == 2, "hex parsing tolerant");

        Console.WriteLine("Classification");
        Check(Run(items).Count == 0, "no events -> no rows");
        Check(Run(items, noData).Count == 0, "event with no path ignored");
        var reg = EventXml.Parse(Xml(4663, t0, new Dictionary<string, string> { {"SubjectUserName", "bob"}, {"ObjectType", "Key"}, {"ObjectName", @"\REGISTRY\MACHINE\X"}, {"AccessMask", "0x1"} }));
        Check(Run(items, reg).Count == 0, "registry (non-file) objects ignored");
        Check(Run(items, Acc("SRV01$", @"D:\s\a.docx", t0, 1)).Count == 0, "computer account filtered");
        Check(Run(items, Acc("SYSTEM", @"D:\s\a.docx", t0, 1)).Count == 0, "SYSTEM filtered");
        Check(Run(items, Acc("bob", @"D:\s\~$a.docx", t0, 2)).Count == 0, "Office owner file filtered");
        Check(Run(items, Acc("bob", @"D:\s\$RECYCLE.BIN\S-1\$R1.docx", t0, 1)).Count == 0, "Recycle Bin filtered");
        Check(Run(items, Acc("bob", @"D:\s\a.docx", t0, 1, proc: @"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe", pid: "0x9c4")).Count == 0, "antivirus process filtered");
        var keepNoise = new Classifier(new AuditOptions { IncludeNoise = true }, items).Classify(new[] { Acc("SYSTEM", @"D:\s\a.docx", t0, 1) });
        Check(keepNoise.Count == 1, "IncludeNoise keeps filtered rows");

        var r1 = Run(items, Acc("bob", @"D:\s\a.docx", t0, 0x1));
        Check(r1.Count == 1 && r1[0].Action == Actions.Opened && r1[0].User == @"CONTOSO\bob" && r1[0].Process == "Network share (SMB)", "read -> Opened via SMB");
        var local = Run(items, Acc("bob", @"D:\s\a.docx", t0, 0x1, pid: "0x1a2c", proc: @"C:\Windows\explorer.exe"));
        Check(local[0].Process == "explorer.exe" && local[0].Ip == "Local (on server)", "local process recorded as on-server");
        Check(Run(items, Acc("bob", @"D:\s\a.docx", t0, 0x3))[0].Action == Actions.OpenedForEdit, "read+write without file change -> Opened for edit");
        items.Map[@"D:\s\w.docx"] = new ItemState { Exists = true, LastWrite = t0.AddSeconds(10) };
        Check(Run(items, Acc("bob", @"D:\s\w.docx", t0, 0x2))[0].Action == Actions.Modified, "write + matching modified time -> Modified");
        items.Map[@"D:\s\old.docx"] = new ItemState { Exists = true, LastWrite = t0.AddHours(5) };
        Check(Run(items, Acc("bob", @"D:\s\old.docx", t0, 0x2))[0].Action == Actions.OpenedForEdit, "write but file changed much later -> not claimed as Modified");

        items.Map[@"D:\s\gone.docx"] = new ItemState { Exists = false };
        var d1 = Run(items, Acc("bob", @"D:\s\gone.docx", t0, 0x10000, "0x50"), Del("bob", "0x50", t0.AddSeconds(1)));
        Check(d1.Count == 1 && d1[0].Action == Actions.Deleted, "delete + 4660 same handle -> Deleted");
        var d2 = Run(items, Acc("bob", @"D:\s\gone.docx", t0, 0x10000, "0x50"), Del("bob", "0x51", t0.AddSeconds(1)));
        Check(d2[0].Action == Actions.MovedRenamed, "4660 on a different handle does not confirm");
        var d3 = Run(items, Acc("bob", @"D:\s\gone.docx", t0, 0x10000, "0x50", pid: "0x4"), Del("bob", "0x50", t0.AddSeconds(1), pid: "0x99"));
        Check(d3[0].Action == Actions.MovedRenamed, "4660 from a different process does not confirm");
        items.Map[@"D:\s\a1.docx"] = new ItemState { Exists = false }; items.Map[@"D:\s\a2.docx"] = new ItemState { Exists = false };
        var reuse = Run(items, Acc("bob", @"D:\s\a1.docx", t0, 0x10000, "0x60"), Acc("bob", @"D:\s\a2.docx", t0.AddSeconds(5), 0x10000, "0x60"), Del("bob", "0x60", t0.AddSeconds(6)));
        Check(reuse.First(r => r.Path.EndsWith("a1.docx")).Action == Actions.MovedRenamed && reuse.First(r => r.Path.EndsWith("a2.docx")).Action == Actions.Deleted, "handle reuse: only the latest open is confirmed");
        var save = Run(items, Acc("bob", @"D:\s\a.docx", t0, 0x10000));
        Check(save[0].Action == Actions.Modified && save[0].Details.Contains("Office-style"), "delete-access on a file that still exists -> Office save");
        items.Map[@"D:\s\Folder"] = new ItemState { Exists = true, IsFolder = true };
        Check(Run(items, Acc("bob", @"D:\s\Folder", t0, 0x1)).Count == 0, "folder browsing hidden by default");
        Check(new Classifier(new AuditOptions { IncludeFolderBrowse = true }, items).Classify(new[] { Acc("bob", @"D:\s\Folder", t0, 0x1) })[0].Action == Actions.FolderBrowsed, "folder browsing shown when asked");
        var perm = Run(items, Acc("bob", @"D:\s\Folder", t0, 0x40000, "0x70"),
            EventXml.Parse(Xml(4670, t0.AddSeconds(1), new Dictionary<string, string> { {"SubjectUserName", "bob"}, {"SubjectDomainName", "CONTOSO"}, {"ObjectType", "File"}, {"ObjectName", @"D:\s\Folder"}, {"OldSd", "D:A"}, {"NewSd", "D:B"} })));
        Check(perm.Count == 1 && perm[0].Details == "Old: D:A  New: D:B" && perm[0].ItemType == "Folder", "permission change: 4663+4670 merged into one detailed row");
        Check(Run(items, Acc("bob", @"D:\s\a.docx", t0, 0x40000))[0].Action == Actions.PermissionsChanged, "WRITE_DAC alone still reported");
        Check(Run(items, Acc("bob", @"D:\s\a.docx", t0, 0x80000 | 0x40000))[0].Action == Actions.OwnerChanged, "take ownership wins over WRITE_DAC");
        var den = new Classifier(new AuditOptions(), items).Classify(new[] {
            EventXml.Parse(Xml(4656, t0, new Dictionary<string, string> { {"SubjectUserName", "bob"}, {"SubjectDomainName", "CONTOSO"}, {"ObjectType", "File"}, {"ObjectName", @"D:\s\p.xlsx"}, {"AccessMask", "0x10001"} }, true)),
            EventXml.Parse(Xml(4656, t0, new Dictionary<string, string> { {"SubjectUserName", "bob"}, {"SubjectDomainName", "CONTOSO"}, {"ObjectType", "File"}, {"ObjectName", @"D:\s\p.xlsx"}, {"AccessMask", "0x1"} }, false)) });
        Check(den.Count == 1 && den[0].Action == Actions.AccessDenied && den[0].Details == "Requested: Read, Delete", "only failed 4656 -> Access denied, with requested rights");

        Console.WriteLine("Client IP / workstation");
        var ip1 = Run(items, Logon("0xAA", "::ffff:10.1.2.3", "PC-7", t0.AddHours(-1)), Acc("bob", @"D:\s\a.docx", t0, 1, lid: "0xaa"));
        Check(ip1[0].Ip == "10.1.2.3" && ip1[0].Workstation == "PC-7", "IPv4-mapped IPv6 cleaned, logon id match is case-insensitive");
        var ip2 = Run(items, Logon("0xAB", "-", "-", t0.AddHours(-1)), Acc("bob", @"D:\s\a.docx", t0, 1, lid: "0xab"));
        Check(ip2[0].Ip == "" && ip2[0].Workstation == "", "'-' placeholders become blank");
        var ip3 = Run(items, Acc("bob", @"D:\s\a.docx", t0, 1, lid: "0xFFFF"));
        Check(ip3[0].Ip == "", "unknown logon id -> blank IP, no crash");

        Console.WriteLine("Merging (collapse) and filters");
        var c1 = Run(items, Acc("bob", @"D:\s\a.docx", t0, 1), Acc("bob", @"D:\s\a.docx", t0.AddSeconds(120), 1), Acc("bob", @"D:\s\a.docx", t0.AddSeconds(241), 1));
        Check(c1.Count == 2 && c1[0].Count == 2 && c1[0].LastTime == t0.AddSeconds(120), "merge window: 120 s inclusive, gap of 121 s starts a new row");
        var c2 = Run(items, Acc("bob", @"D:\s\a.docx", t0, 1), Acc("amy", @"D:\s\a.docx", t0.AddSeconds(1), 1), Acc("bob", @"D:\s\A.DOCX", t0.AddSeconds(2), 1));
        Check(c2.Count == 2, "different users stay separate; path match is case-insensitive");
        var rows = DemoData.Rows();
        Check(Activity.Filter(rows, new AuditOptions { UserFilter = @"CONTOSO\*" }).Count == rows.Count, "user wildcard filter");
        Check(Activity.Filter(rows, new AuditOptions { UserFilter = "ANITA" }).All(r => r.User.EndsWith("anita.rao")), "user filter case-insensitive partial");
        var hr = Activity.Filter(rows, new AuditOptions { PathFilter = @"D:\Shares\HR\" });
        Check(hr.Count > 0 && hr.All(r => r.Path.StartsWith(@"D:\Shares\HR\")), "folder filter with trailing backslash");
        Check(Activity.Filter(rows, new AuditOptions { PathFilter = @"D:\Shares\H*" }).Count >= hr.Count, "prefix filter (wildcard)");
        Check(Activity.Filter(rows, new AuditOptions { PathFilter = @"D:\Shares\[weird](x)" }).Count == 0, "regex special characters in filter are safe");
        Check(Activity.Filter(rows, new AuditOptions { ActionFilter = new HashSet<string> { Actions.Deleted } }).All(r => r.Action == Actions.Deleted), "action filter");
        Check(Wildcard.IsMatch("a.b", "a?b") && !Wildcard.IsMatch("ab", "a?b") && Wildcard.IsMatch(@"X\Y", @"x\*"), "wildcard ? * and backslash");

        Console.WriteLine("CSV archive");
        string arch = Path.Combine(outDir, "archive-test");
        if (Directory.Exists(arch)) Directory.Delete(arch, true);
        var tricky = new List<ActivityRow> {
            new ActivityRow { Time = t0, LastTime = t0.AddSeconds(5), User = @"CONTOSO\o""brien", Action = Actions.Modified, Path = @"D:\s\a, b ""quoted"".docx", Ip = "10.0.0.1", Workstation = "=HYPERLINK(\"x\")", Process = "SMB", Count = 3, Details = "line1\r\nline2" },
            new ActivityRow { Time = t0.AddDays(-1), LastTime = t0.AddDays(-1), User = "u", Action = Actions.Opened, Path = @"D:\s\ünïcødé 文件.txt", Count = 1 } };
        Archive.Append(arch, tricky);
        Archive.Append(arch, tricky.Take(1));
        var back = Archive.Read(arch, t0.AddDays(-2), t0.AddDays(1));
        Check(back.Count == 3, "append to existing day file keeps one header");
        var b0 = back.First(r => r.User.Contains("brien"));
        Check(b0.Path == tricky[0].Path && b0.User == tricky[0].User && b0.Count == 3 && b0.LastTime == tricky[0].LastTime, "quotes and commas survive round trip");
        Check(b0.Details == "line1 line2", "newlines flattened so one row stays one line");
        Check(b0.Workstation == tricky[0].Workstation, "archive keeps raw values (no Excel prefix)");
        Check(back.Any(r => r.Path == tricky[1].Path), "Unicode file names survive");
        Check(Archive.Read(arch, t0.AddHours(-1), t0.AddHours(1)).Count == 2, "date-range read filters by time");
        Check(Archive.Read(Path.Combine(outDir, "no-such-dir"), t0, t0).Count == 0, "missing archive folder -> empty, no crash");
        File.WriteAllText(Path.Combine(arch, "FileWitness-20000101.csv"), "\"Time\"\nbad");
        Check(Archive.Prune(arch, 30) == 1, "retention prunes old day files");
        File.WriteAllText(Path.Combine(arch, "FileWitness-" + t0.ToString("yyyyMMdd") + ".csv"), "header\n\"not a date\",x\n\n\"" + t0.ToString("yyyy-MM-dd HH:mm:ss") + "\",\"short\"\n", Encoding.UTF8);
        Check(Archive.Read(arch, t0.AddDays(-2), t0.AddDays(1)).Count >= 1, "corrupt CSV lines are skipped, not fatal");
        string rep = Path.Combine(outDir, "excel-safe.csv");
        ReportWriter.WriteCsv(tricky, rep, false, true);
        Check(File.ReadAllText(rep).Contains("\"'=HYPERLINK"), "report CSV neutralises formula injection");

        Console.WriteLine("HTML report");
        Check(ReportWriter.Json("</script><b>&\"\\\n\u2028") == "\"\\u003c/script\\u003e\\u003cb\\u003e\\u0026\\\"\\\\\\n\\u2028\"", "JSON escaping is script-safe");
        var xss = new List<ActivityRow> {
            new ActivityRow { Time = t0, LastTime = t0, User = "CONTOSO\\<img src=x onerror=alert(1)>", Action = Actions.Deleted, Path = @"D:\s\</script><script>alert('x')</script>.docx", Ip = "\"><svg onload=alert(2)>", Workstation = "PC", Process = "SMB", Count = 1, Details = "<b>bold</b>" } };
        WriteReport(xss, template, Path.Combine(outDir, "report-xss.html"), t0);
        string xh = File.ReadAllText(Path.Combine(outDir, "report-xss.html"));
        Check(!xh.Contains("</script><script>alert"), "malicious file name cannot break out of the data block");
        WriteReport(new List<ActivityRow>(), template, Path.Combine(outDir, "report-empty.html"), t0);
        WriteReport(DemoData.Rows(), template, Path.Combine(outDir, "report-demo.html"), t0.AddDays(-7));

        Console.WriteLine("Performance");
        var big = new List<AuditRecord>(200000);
        var rnd = new Random(1);
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 200000; i++)
        {
            var t = t0.AddDays(-1).AddSeconds(i * 0.4);
            big.Add(Acc("user" + rnd.Next(50), @"D:\Shares\Dept" + rnd.Next(10) + @"\File" + rnd.Next(3000) + ".xlsx", t, rnd.Next(10) < 7 ? 1 : 3, "0x" + i.ToString("x")));
        }
        double parseMs = sw.Elapsed.TotalMilliseconds;
        sw.Restart();
        var bigRows = Activity.Compress(new Classifier(new AuditOptions(), items).Classify(big), 120);
        double classifyMs = sw.Elapsed.TotalMilliseconds;
        Console.WriteLine("        200,000 events: parse " + (parseMs / 1000).ToString("N1") + " s, classify+merge " + (classifyMs / 1000).ToString("N1") + " s -> " + bigRows.Count.ToString("N0") + " rows");
        Check(classifyMs < 30000, "classifies 200k events in under 30 s");
        var big100k = bigRows.Take(100000).ToList();
        while (big100k.Count < 100000) big100k.AddRange(bigRows.Take(100000 - big100k.Count));
        sw.Restart();
        WriteReport(big100k, template, Path.Combine(outDir, "report-100k.html"), t0.AddDays(-1));
        Console.WriteLine("        100,000-row HTML report written in " + sw.Elapsed.TotalSeconds.ToString("N1") + " s (" + (new FileInfo(Path.Combine(outDir, "report-100k.html")).Length / 1048576.0).ToString("N1") + " MB)");

        Console.WriteLine();
        Console.WriteLine(fail == 0 ? "ALL " + pass + " ENGINE TESTS PASSED" : fail + " FAILED, " + pass + " passed");
        return fail == 0 ? 0 : 1;
    }

    static void WriteReport(List<ActivityRow> rows, string template, string file, DateTime from)
    {
        var meta = new Dictionary<string, string> { {"server", "TEST<script>"}, {"from", from.ToString("yyyy-MM-dd'T'HH:mm:ss")}, {"to", DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss")},
            {"generated", DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss")}, {"source", "tests"}, {"filters", ""}, {"version", "test"}, {"collapse", "120"} };
        ReportWriter.WriteHtml(rows.OrderBy(r => r.Time).ToList(), meta, template, file);
    }
}
