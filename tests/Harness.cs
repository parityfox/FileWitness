// Test harness: feeds synthetic Security-log events through the real engine and writes a sample report.
// Build/run (Linux/macOS with Mono):  mcs -out:h.exe ../src/Core/AuditEngine.cs Harness.cs && mono h.exe out.html
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security;
using FileWitness;

class FakeItems : IItemStateProvider
{
    public Dictionary<string, ItemState> Map = new Dictionary<string, ItemState>(StringComparer.OrdinalIgnoreCase);
    public ItemState Get(string p)
    {
        ItemState s;
        if (Map.TryGetValue(p, out s)) return s;
        return new ItemState { Exists = true, IsFolder = Path.GetExtension(p.Replace('\\', '/')) == "", LastWrite = DateTime.Now.AddYears(-1) };
    }
}

static class Harness
{
    static long rec = 1000;
    static List<string> xml = new List<string>();
    static int fails = 0;

    static void Add(int id, DateTime t, Dictionary<string, string> d, bool failure = false)
    {
        rec++;
        var data = string.Concat(d.Select(kv => "<Data Name='" + kv.Key + "'>" + SecurityElement.Escape(kv.Value) + "</Data>"));
        xml.Add("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + id + "</EventID><Keywords>" +
                (failure ? "0x8010000000000000" : "0x8020000000000000") + "</Keywords><TimeCreated SystemTime='" + t.ToUniversalTime().ToString("o") +
                "'/><EventRecordID>" + rec + "</EventRecordID></System><EventData>" + data + "</EventData></Event>");
    }

    class U { public string n, ip, ws, lid; }

    static void Access(U u, string file, DateTime t, int mask, string handle)
    {
        Add(4663, t, new Dictionary<string, string> {
            {"SubjectUserName", u.n}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", u.lid}, {"ObjectType", "File"},
            {"ObjectName", file}, {"HandleId", handle}, {"AccessMask", "0x" + mask.ToString("x")}, {"ProcessId", "0x4"}, {"ProcessName", ""} });
    }

    static void Check(bool ok, string what) { Console.WriteLine((ok ? "  PASS  " : "  FAIL  ") + what); if (!ok) fails++; }

    static int Main(string[] args)
    {
        string outFile = args.Length > 0 ? args[0] : "sample-report.html";
        string template = File.ReadAllText(args.Length > 1 ? args[1] : "../src/report-template.html");
        var items = new FakeItems();
        var rnd = new Random(7);
        var users = new[] {
            new U{n="priya.sharma", ip="10.10.20.31", ws="FIN-LT-031", lid="0x5a1f01"},
            new U{n="rahul.mehta",  ip="10.10.20.44", ws="FIN-LT-044", lid="0x5a1f02"},
            new U{n="anita.rao",    ip="10.10.30.12", ws="HR-DT-012",  lid="0x5a1f03"},
            new U{n="vikram.singh", ip="10.10.40.7",  ws="PRJ-LT-007", lid="0x5a1f04"},
            new U{n="it.admin",     ip="10.10.1.5",   ws="IT-ADM-01",  lid="0x5a1f05"} };
        var files = new[] {
            @"D:\Shares\Finance\Budget\FY27 Budget.xlsx", @"D:\Shares\Finance\Budget\Capex Plan.xlsx",
            @"D:\Shares\Finance\Invoices\Vendor Payments Nov.xlsx", @"D:\Shares\Finance\Reports\Q2 Board Pack.pptx",
            @"D:\Shares\HR\Policies\Leave Policy 2026.docx", @"D:\Shares\HR\Payroll\Salary Revision.xlsx",
            @"D:\Shares\HR\Recruitment\Offer Letter Template.docx", @"D:\Shares\Projects\Plant\Network Design.vsdx",
            @"D:\Shares\Projects\Plant\Site Survey.pdf", @"D:\Shares\Projects\Plant\BOQ.xlsx",
            @"D:\Shares\Projects\ERP\Requirements.docx", @"D:\Shares\Common\Phone List.xlsx" };
        var start = DateTime.Today.AddDays(-2).AddHours(8);

        foreach (var u in users)
            Add(4624, start.AddMinutes(-30), new Dictionary<string, string> { {"TargetUserName", u.n}, {"TargetLogonId", u.lid}, {"LogonType", "3"}, {"IpAddress", u.ip}, {"WorkstationName", u.ws} });
        // computer account -> must be filtered
        Add(4663, start.AddMinutes(5), new Dictionary<string, string> { {"SubjectUserName", "FIN-LT-031$"}, {"SubjectDomainName", "CONTOSO"}, {"ObjectType", "File"}, {"ObjectName", files[0]}, {"HandleId", "0x1"}, {"AccessMask", "0x1"}, {"ProcessId", "0x4"} });

        int h = 0x1000;
        for (int day = 0; day < 3; day++)
            for (int i = 0; i < 70; i++)
            {
                var u = users[rnd.Next(0, 4)];
                var f = files[rnd.Next(files.Length)];
                var t = start.AddDays(day).AddMinutes(rnd.Next(0, 600));
                if (t > DateTime.Now) continue;
                h += 4; string hx = "0x" + h.ToString("x");
                int roll = rnd.Next(100);
                string dir = f.Substring(0, f.LastIndexOf('\\'));
                if (roll < 55)
                {
                    int n = rnd.Next(1, 6);
                    for (int k = 1; k <= n; k++) Access(u, f, t.AddSeconds(k * 3), 0x1, hx);
                    Access(u, dir + "\\~$" + f.Substring(f.LastIndexOf('\\') + 1), t.AddSeconds(2), 0x2, "0x9");
                }
                else if (roll < 75) Access(u, f, t, 0x3, hx);
                else if (roll < 90)
                {
                    Access(u, f, t, 0x1, hx);
                    Access(u, f, t.AddMinutes(4), 0x10000, "0x" + (h + 1).ToString("x"));
                    Access(u, dir + "\\~WRL0003.tmp", t.AddMinutes(4).AddSeconds(1), 0x10000, "0x77");
                    Add(4660, t.AddMinutes(4).AddSeconds(1), new Dictionary<string, string> { {"SubjectUserName", u.n}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", u.lid}, {"HandleId", "0x77"}, {"ProcessId", "0x4"} });
                }
                else
                {
                    Access(u, f, t, 0x3, hx);
                    items.Map[f] = new ItemState { Exists = true, LastWrite = t.AddSeconds(30) };
                }
            }

        var t0 = start.AddDays(1).AddHours(3);
        string del = @"D:\Shares\Finance\Invoices\Vendor Payments Oct.xlsx";
        items.Map[del] = new ItemState { Exists = false };
        Access(users[1], del, t0, 0x10000, "0x5001");
        Add(4660, t0.AddSeconds(1), new Dictionary<string, string> { {"SubjectUserName", "rahul.mehta"}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", users[1].lid}, {"HandleId", "0x5001"}, {"ProcessId", "0x4"} });
        string ren = @"D:\Shares\HR\Policies\WFH Policy draft.docx";
        items.Map[ren] = new ItemState { Exists = false };
        Access(users[2], ren, t0.AddHours(2), 0x10000, "0x5003");
        string pf = @"D:\Shares\HR\Payroll";
        Access(users[4], pf, t0.AddHours(4), 0x40000, "0x5004");
        Add(4670, t0.AddHours(4).AddSeconds(1), new Dictionary<string, string> { {"SubjectUserName", "it.admin"}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", users[4].lid}, {"ObjectType", "File"}, {"ObjectName", pf}, {"HandleId", "0x5004"}, {"ProcessId", "0x4"},
            {"OldSd", "D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-HR)"}, {"NewSd", "D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-HR)(A;OICI;0x1200a9;;;S-1-5-21-FIN)"} });
        Access(users[4], @"D:\Shares\Finance\Budget", t0.AddHours(4).AddMinutes(10), 0x80000, "0x5005");
        for (int k = 1; k <= 3; k++)
            Add(4656, t0.AddHours(5).AddMinutes(k), new Dictionary<string, string> { {"SubjectUserName", "vikram.singh"}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", users[3].lid}, {"ObjectType", "File"}, {"ObjectName", files[5]}, {"HandleId", "0x0"}, {"AccessMask", "0x1"}, {"ProcessId", "0x4"} }, true);

        var records = xml.Select(EventXml.Parse).ToList();
        var opts = new AuditOptions();
        var rows = Activity.Compress(new Classifier(opts, items).Classify(records), opts.CollapseSeconds);

        Console.WriteLine(xml.Count + " raw events -> " + rows.Count + " rows");
        foreach (var g in rows.GroupBy(r => r.Action).OrderByDescending(g => g.Count())) Console.WriteLine("    " + g.Key.PadRight(22) + g.Count());

        Check(!rows.Any(r => r.User.EndsWith("$")), "computer accounts filtered");
        Check(!rows.Any(r => r.Path.Contains("~$") || r.Path.Contains("~WRL")), "Office temp/lock files filtered");
        Check(rows.Any(r => r.Path == del && r.Action == Actions.Deleted), "confirmed delete detected (4663 + 4660)");
        Check(rows.Any(r => r.Path == ren && r.Action == Actions.MovedRenamed), "rename/move detected");
        Check(rows.Count(r => r.Action == Actions.PermissionsChanged) == 1 && rows.First(r => r.Action == Actions.PermissionsChanged).Details.StartsWith("Old:"), "permission change kept once, with old/new SDDL");
        Check(rows.Any(r => r.Action == Actions.PermissionsChanged && r.ItemType == "Folder"), "folder item type");
        Check(rows.Any(r => r.Action == Actions.OwnerChanged), "ownership change detected");
        Check(rows.Any(r => r.Action == Actions.AccessDenied && r.Count == 3), "3 access-denied attempts merged into one row");
        Check(rows.Any(r => r.Action == Actions.Modified && r.Details.Contains("Office-style")), "Office-style save -> Modified");
        Check(rows.Any(r => r.Action == Actions.Modified && r.Details.Contains("modified time")), "write confirmed by modified time -> Modified");
        Check(rows.Where(r => r.User.Contains("priya")).All(r => r.Ip == "10.10.20.31" && r.Workstation == "FIN-LT-031"), "client IP/workstation resolved from logon");
        Check(rows.Any(r => r.Count > 1 && r.Action == Actions.Opened), "repeated reads collapsed");

        var f1 = Activity.Filter(rows, new AuditOptions { UserFilter = "anita" });
        Check(f1.Count > 0 && f1.All(r => r.User == "CONTOSO\\anita.rao"), "user filter (partial match)");
        var f2 = Activity.Filter(rows, new AuditOptions { PathFilter = @"D:\Shares\HR" });
        Check(f2.Count > 0 && f2.All(r => r.Path.StartsWith(@"D:\Shares\HR")), "path filter (folder prefix)");

        // archive round trip
        string arch = Path.Combine(Path.GetTempPath(), "fsa-archive-test");
        if (Directory.Exists(arch)) Directory.Delete(arch, true);
        Archive.Append(arch, rows.Take(100));
        Archive.Append(arch, rows.Skip(100));
        var back = Archive.Read(arch, start.AddDays(-1), DateTime.Now.AddMinutes(1));
        Check(back.Count == rows.Count && back.Sum(r => r.Count) == rows.Sum(r => r.Count), "archive CSV round trip (" + back.Count + " rows)");
        Check(back.Any(r => r.Details.Contains("Old: D:PAI")), "CSV keeps special characters");

        var meta = new Dictionary<string, string> { {"server", "FS01"}, {"from", start.ToString("yyyy-MM-dd'T'HH:mm:ss")}, {"to", DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss")},
            {"generated", DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss")}, {"source", "SAMPLE DATA (synthetic events)"}, {"filters", ""}, {"version", "1.0.0"}, {"collapse", "120"} };
        ReportWriter.WriteHtml(rows, meta, template, outFile);
        Console.WriteLine("Wrote " + outFile);
        Console.WriteLine(fails == 0 ? "ALL CHECKS PASSED" : fails + " CHECK(S) FAILED");
        return fails == 0 ? 0 : 1;
    }
}
