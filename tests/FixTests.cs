// Regression tests for the issues fixed after testing on a real server (see GitHub issues #1-#17).
// Build/run:  mcs -out:f.exe ../src/Core/AuditEngine.cs FixTests.cs && mono f.exe ../src/report-template.html outdir
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;
using FileWitness;

static class FixTests
{
    static int pass, fail;
    static long rec = 1;
    static void Check(bool ok, string name, string detail = null)
    {
        if (ok) pass++; else fail++;
        Console.WriteLine((ok ? "  PASS  " : "  FAIL  ") + name + (!ok && detail != null ? "   [" + detail + "]" : ""));
    }

    class Items : IItemStateProvider
    {
        public Dictionary<string, ItemState> Map = new Dictionary<string, ItemState>(StringComparer.OrdinalIgnoreCase);
        public ItemState Get(string p) { ItemState s; return Map.TryGetValue(p, out s) ? s : new ItemState { Exists = false }; }
    }

    static string Xml(int id, DateTime t, Dictionary<string, string> d)
    {
        var data = string.Concat(d.Select(kv => "<Data Name='" + kv.Key + "'>" + SecurityElement.Escape(kv.Value) + "</Data>"));
        return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + id + "</EventID><Keywords>0x8020000000000000</Keywords>" +
               "<TimeCreated SystemTime='" + t.ToUniversalTime().ToString("o") + "'/><EventRecordID>" + (rec++) + "</EventRecordID></System><EventData>" + data + "</EventData></Event>";
    }
    static AuditRecord Acc(string user, string path, DateTime t, int mask, string handle = "0x10", string lid = "0x1", string pid = "0x4", string proc = "")
    {
        return EventXml.Parse(Xml(4663, t, new Dictionary<string, string> {
            {"SubjectUserName", user}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", lid}, {"ObjectType", "File"}, {"ObjectName", path},
            {"HandleId", handle}, {"AccessMask", "0x" + mask.ToString("x")}, {"ProcessId", pid}, {"ProcessName", proc} }));
    }
    static AuditRecord Del(string handle, DateTime t, string pid = "0x4")
    {
        return EventXml.Parse(Xml(4660, t, new Dictionary<string, string> { {"SubjectUserName", "u"}, {"HandleId", handle}, {"ProcessId", pid} }));
    }
    static AuditRecord Logon(string lid, string ip, string ws, DateTime t, string type = "3")
    {
        return EventXml.Parse(Xml(4624, t, new Dictionary<string, string> { {"TargetLogonId", lid}, {"IpAddress", ip}, {"WorkstationName", ws}, {"LogonType", type} }));
    }
    static List<ActivityRow> Run(Items items, AuditOptions o, params AuditRecord[] recs)
    {
        return Activity.Compress(new Classifier(o, items).Classify(recs), o.CollapseSeconds);
    }
    static ActivityRow Row(string user, string path, string action = "Opened")
    {
        return new ActivityRow { Time = DateTime.Now, LastTime = DateTime.Now, User = user, Path = path, Action = action };
    }

    static int Main(string[] args)
    {
        string outDir = args.Length > 1 ? args[1] : ".";
        Directory.CreateDirectory(outDir);
        var t0 = DateTime.Today.AddHours(10);

        Console.WriteLine("#1 Collector after the Security log is cleared");
        Check(CollectorState.LogWasCleared(617638, 42), "newest record ID below the saved one -> log was cleared");
        Check(!CollectorState.LogWasCleared(617638, 855409), "newest record ID above the saved one -> normal");
        Check(!CollectorState.LogWasCleared(0, 5), "first run (nothing saved) -> normal");
        Check(!CollectorState.LogWasCleared(617638, null), "log unreadable -> no reset");
        Check(CollectorState.EventsLost(t0, t0.AddHours(2)) && !CollectorState.EventsLost(t0, t0.AddHours(-2)), "warns when the log no longer reaches back to the last run");

        Console.WriteLine("#3 Parsing keeps only the fields FileWitness uses");
        var big = EventXml.Parse(Xml(4663, t0, new Dictionary<string, string> { {"SubjectUserName", "amy"}, {"ObjectName", @"D:\a.txt"}, {"AccessList", "%%4416"}, {"ResourceAttributes", "S:AI"}, {"SubjectUserSid", "S-1-5-21-1"} }));
        Check(big.Get("SubjectUserName") == "amy" && big.Get("ObjectName") == @"D:\a.txt", "needed fields kept");
        Check(!big.Data.ContainsKey("AccessList") && !big.Data.ContainsKey("ResourceAttributes") && !big.Data.ContainsKey("SubjectUserSid"), "unused fields dropped");
        Check(big.Id == 4663 && big.RecordId > 0 && big.Time.Date == t0.Date, "event ID, record ID and time still parsed");
        Check(object.ReferenceEquals(EventXml.Parse(Xml(4663, t0, new Dictionary<string, string> { {"SubjectUserName", "amy"} })).Get("SubjectUserName"), big.Get("SubjectUserName")), "repeated values share one string");
        Check(EventXml.Parse(Xml(4663, t0, new Dictionary<string, string> { {"ObjectName", ""} })).Get("ObjectName") == "", "empty <Data/> element");

        Console.WriteLine("#4 Saved history keeps folder browsing; reports show it only when asked");
        var hist = new List<ActivityRow> { Row(@"C\u", @"D:\S", Actions.FolderBrowsed), Row(@"C\u", @"D:\S\new", Actions.FolderChanged), Row(@"C\u", @"D:\S\a.txt") };
        Check(Activity.Filter(hist, new AuditOptions()).Count == 1, "default: folder rows hidden");
        Check(Activity.Filter(hist, new AuditOptions { IncludeFolderBrowse = true }).Count == 3, "'Include folder browsing': folder rows shown");

        Console.WriteLine("#5 Folder and user filters");
        var fr = new List<ActivityRow> {
            Row(@"CONTOSO\priya", @"C:\Users\Administrator\FWHR\doc-FWHR.txt"), Row(@"CONTOSO\priya2", @"C:\Users\Administrator\FWHR2\doc-FWHR2.txt"),
            Row(@"CONTOSO\priya", @"D:\Shares\Finance\Budget.xlsx"), Row(@"CONTOSO\priya", @"D:\Shares\Finance\Budget.xlsx.bak"),
            Row(@"CONTOSO\amy", @"C:\Users\Administrator\FWHR") };
        var p1 = Activity.Filter(fr, new AuditOptions { PathFilter = @"C:\Users\Administrator\FWHR" });
        Check(p1.Count == 2 && p1.All(r => !r.Path.Contains("FWHR2")), "folder FWHR: the folder and its files, not FWHR2", string.Join(", ", p1.Select(r => r.Path)));
        Check(Activity.Filter(fr, new AuditOptions { PathFilter = @"c:\users\administrator\fwhr\" }).Count == 2, "trailing backslash and case don't matter");
        Check(Activity.Filter(fr, new AuditOptions { PathFilter = @"D:\Shares\Finance\Budget.xlsx" }).Count == 1, "file Budget.xlsx: not Budget.xlsx.bak");
        Check(Activity.Filter(fr, new AuditOptions { PathFilter = @"C:\Users\Administrator\FWHR*" }).Count == 3, "wildcard still matches by prefix");
        Check(Activity.Filter(fr, new AuditOptions { UserFilter = @"CONTOSO\priya" }).All(r => r.User == @"CONTOSO\priya"), "user CONTOSO\\priya: not priya2");
        Check(Activity.Filter(fr, new AuditOptions { UserFilter = "PRIYA" }).Count == 4, "a bare name still matches part of a user name");
        Check(Activity.Filter(fr, new AuditOptions { UserFilter = @"contoso\pri*" }).Count == 4, "user wildcard");

        Console.WriteLine("#6 Merging keeps different client computers apart");
        var two = Run(new Items { Map = { { @"D:\S\x.docx", new ItemState { Exists = true } } } }, new AuditOptions(),
            Logon("0xA", "10.0.0.1", "PC-ONE", t0.AddMinutes(-5)), Logon("0xB", "10.0.0.2", "PC-TWO", t0.AddMinutes(-5)),
            Acc("priya", @"D:\S\x.docx", t0, 0x1, "0x10", "0xA"), Acc("priya", @"D:\S\x.docx", t0.AddSeconds(30), 0x1, "0x20", "0xB"),
            Acc("priya", @"D:\S\x.docx", t0.AddSeconds(60), 0x1, "0x30", "0xA"));
        Check(two.Count == 2 && two.Any(r => r.Ip == "10.0.0.1" && r.Count == 2) && two.Any(r => r.Ip == "10.0.0.2" && r.Count == 1),
              "two PCs -> two rows, each with its own count", string.Join("; ", two.Select(r => r.Ip + " x" + r.Count)));
        var blank = Activity.Compress(new[] { new ActivityRow { Time = t0, LastTime = t0, User = "u", Action = "Opened", Path = "p", Ip = "" },
                                             new ActivityRow { Time = t0.AddSeconds(5), LastTime = t0.AddSeconds(5), User = "u", Action = "Opened", Path = "p", Ip = "10.0.0.1" } }, 120);
        Check(blank.Count == 1 && blank[0].Ip == "10.0.0.1", "unknown client still merges and takes the known IP");

        Console.WriteLine("#8 Collector task state on any Windows language");
        var en = TaskState.Parse("\"MASTER\",\"\\FileWitness-Collector\",\"19-12-2026 23:31:00\",\"Ready\",\"Interactive/Background\",\"19-12-2026 22:31:01\",\"0\",\"SYSTEM\"\r\n");
        Check(en != null && en.NextRun == "19-12-2026 23:31:00" && en.Status == "Ready" && en.LastRun == "19-12-2026 22:31:01" && en.LastResult == "0" && en.ResultOk, "English output");
        var de = TaskState.Parse("\"SRV01\",\"\\FileWitness-Collector\",\"20.12.2026 00:31:00\",\"Bereit\",\"Interaktiv/Hintergrund\",\"19.12.2026 23:31:00\",\"2147942402\",\"SYSTEM\"");
        Check(de != null && de.Status == "Bereit" && de.LastResult == "2147942402" && !de.ResultOk, "German output: read by position, failure detected");
        Check(TaskState.Parse("") == null && new TaskState { LastResult = "267011" }.ResultOk, "empty output; 'has not run yet' is fine");

        Console.WriteLine("#9 Command line: folder path ending in a backslash");
        var fa = Util.FixArgs(new[] { "/report", "/hours", "1", "/path", "C:\\Users\\Administrator\\FWHR\" /out C:\\FWTest\\rep-slash" });
        Check(string.Join("|", fa) == "/report|/hours|1|/path|C:\\Users\\Administrator\\FWHR|/out|C:\\FWTest\\rep-slash", "value and the swallowed /out are split apart", string.Join("|", fa));
        var fb = Util.FixArgs(new[] { "/path", "D:\\Shares\\HR\" /out \"C:\\My Reports\" /open" });
        Check(string.Join("|", fb) == "/path|D:\\Shares\\HR|/out|C:\\My Reports|/open", "quoted value with spaces after it", string.Join("|", fb));
        Check(string.Join("|", Util.FixArgs(new[] { "/path", "D:\\Shares\\HR", "/user", "jdoe" })) == "/path|D:\\Shares\\HR|/user|jdoe", "normal arguments unchanged");

        Console.WriteLine("#10 Saves that replace the file are not reported as deletes");
        var pref = @"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Default\Preferences";
        var rep = Run(new Items { Map = { { pref, new ItemState { Exists = true, LastWrite = t0 } } } }, new AuditOptions(),
            Acc("amy", pref, t0, 0x10000, "0x50"), Del("0x50", t0.AddMilliseconds(5)));
        Check(rep.Count == 1 && rep[0].Action == Actions.Modified && rep[0].Details.Contains("replaced"), "confirmed delete, file exists now -> Modified (replaced)", rep.Count > 0 ? rep[0].Action + " / " + rep[0].Details : "no rows");
        var gone = Run(new Items(), new AuditOptions(), Acc("amy", @"D:\S\old.txt", t0, 0x10000, "0x51"), Del("0x51", t0.AddMilliseconds(5)));
        Check(gone.Count == 1 && gone[0].Action == Actions.Deleted, "confirmed delete, file gone -> Deleted");

        Console.WriteLine("#11 Collection batches end before 'now'");
        Check(CollectorState.BatchEnd(t0) == t0.AddMinutes(-2), "batch ends 2 minutes back, so delete confirmations are complete");
        var split = Run(new Items(), new AuditOptions(), Acc("amy", @"D:\S\gone.txt", t0, 0x10000, "0x60"));
        var whole = Run(new Items(), new AuditOptions(), Acc("amy", @"D:\S\gone.txt", t0, 0x10000, "0x60"), Del("0x60", t0.AddMilliseconds(3)));
        Check(split[0].Action != whole[0].Action, "(why: without its 4660 the same delete is classified differently: " + split[0].Action + " vs " + whole[0].Action + ")");

        Console.WriteLine("#15 Noise: own activity, WER and Excel temp files");
        var noise = Run(new Items(), new AuditOptions(),
            Acc("amy", @"C:\Windows\System32\imm32.dll", t0, 0x1, "0x70", "0x1", "0x1a2c", @"C:\Program Files\FileWitness\FileWitness.exe"),
            Acc("amy", @"C:\ProgramData\Microsoft\Windows\WER\Temp\WER.0ff94c8b-aa4f.tmp.WERInternalMetadata.xml", t0, 0x2, "0x71"),
            Acc("amy", @"D:\S\5B2E1A00", t0, 0x2, "0x72"),
            Acc("amy", @"D:\S\Budget.xlsx", t0, 0x1, "0x73"),
            Acc("amy", @"D:\S\CAFEBABE.txt", t0, 0x1, "0x74"), Acc("amy", @"D:\S\Facebook", t0, 0x1, "0x75"));
        Check(noise.Count == 3 && noise.Any(r => r.Path.EndsWith("Budget.xlsx")) && noise.Any(r => r.Path.EndsWith("CAFEBABE.txt")) && noise.Any(r => r.Path.EndsWith("Facebook")),
              "own process, WER.*.tmp.* and 8-hex temp skipped; real files (incl. hex-looking names with an extension or non-hex) kept",
              string.Join(", ", noise.Select(r => Util.Leaf(r.Path))));
        Check(Run(new Items(), new AuditOptions { IncludeNoise = true }, Acc("amy", @"D:\S\5B2E1A00", t0, 0x2, "0x76")).Count == 1, "'Include temp files' shows them");
        Check(Run(new Items(), new AuditOptions { IgnoreOwnProcess = false },
            Acc("amy", @"D:\S\selftest.txt", t0, 0x1, "0x77", "0x1", "0x1a2c", @"C:\Program Files\FileWitness\FileWitness.exe")).Count == 1, "self-test sees its own operations");

        Console.WriteLine("#17 Activity in an RDP session");
        var rdp = Run(new Items(), new AuditOptions(),
            Logon("0xR", "10.8.9.103", "SAIS-MAC", t0.AddMinutes(-30), "10"), Logon("0xN", "10.0.0.7", "PC-7", t0.AddMinutes(-5), "3"),
            Acc("administrator", @"D:\S\rdp.txt", t0, 0x1, "0x80", "0xR", "0x1a2c", @"C:\Windows\explorer.exe"),
            Acc("priya", @"D:\S\share.txt", t0, 0x1, "0x81", "0xN"));
        var r1 = rdp.FirstOrDefault(r => r.Path.EndsWith("rdp.txt")); var r2 = rdp.FirstOrDefault(r => r.Path.EndsWith("share.txt"));
        Check(r1 != null && r1.Ip == "On server (RDP from 10.8.9.103)" && r1.Workstation == "SAIS-MAC", "local program in an RDP session -> 'On server (RDP from ...)'", r1 == null ? "missing" : r1.Ip);
        Check(r2 != null && r2.Ip == "10.0.0.7" && r2.Process == "Network share (SMB)", "share access keeps the client IP");
        var con = Run(new Items(), new AuditOptions(), Logon("0xC", "", "", t0.AddMinutes(-5), "2"),
            Acc("administrator", @"D:\S\console.txt", t0, 0x1, "0x82", "0xC", "0x1a2c", @"C:\Windows\notepad.exe"));
        Check(con.Count == 1 && con[0].Ip == "Local (on server)", "console session -> 'Local (on server)'");

        Console.WriteLine();
        Console.WriteLine(fail == 0 ? "ALL " + pass + " FIX TESTS PASSED" : fail + " FIX TEST(S) FAILED, " + pass + " passed");
        return fail == 0 ? 0 : 1;
    }
}
