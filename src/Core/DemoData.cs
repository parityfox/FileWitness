// Demo mode: realistic made-up activity so the app can be shown without a configured server.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security;

namespace FileWitness
{
    public static class DemoData
    {
        private class FakeItems : IItemStateProvider
        {
            public Dictionary<string, ItemState> Map = new Dictionary<string, ItemState>(StringComparer.OrdinalIgnoreCase);
            public ItemState Get(string p)
            {
                ItemState s;
                if (Map.TryGetValue(p, out s)) return s;
                return new ItemState { Exists = true, IsFolder = Path.GetExtension(p.Replace('\\', '/')) == "", LastWrite = DateTime.Now.AddYears(-1) };
            }
        }

        private class U { public string N, Ip, Ws, Lid; }

        public static readonly string[] Folders = { @"D:\Shares\Finance", @"D:\Shares\HR", @"D:\Shares\Projects", @"D:\Shares\Common" };

        private static List<ActivityRow> _cache;

        public static List<ActivityRow> Rows()
        {
            if (_cache != null) return _cache;
            long rec = 1000;
            var xml = new List<string>();
            Action<int, DateTime, Dictionary<string, string>, bool> add = (id, t, d, failure) =>
            {
                rec++;
                var data = string.Concat(d.Select(kv => "<Data Name='" + kv.Key + "'>" + SecurityElement.Escape(kv.Value) + "</Data>"));
                xml.Add("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>" + id + "</EventID><Keywords>" +
                        (failure ? "0x8010000000000000" : "0x8020000000000000") + "</Keywords><TimeCreated SystemTime='" + t.ToUniversalTime().ToString("o") +
                        "'/><EventRecordID>" + rec + "</EventRecordID></System><EventData>" + data + "</EventData></Event>");
            };
            Action<U, string, DateTime, int, string> access = (u, file, t, mask, handle) => add(4663, t, new Dictionary<string, string> {
                {"SubjectUserName", u.N}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", u.Lid}, {"ObjectType", "File"},
                {"ObjectName", file}, {"HandleId", handle}, {"AccessMask", "0x" + mask.ToString("x")}, {"ProcessId", "0x4"}, {"ProcessName", ""} }, false);

            var items = new FakeItems();
            var rnd = new Random(7);
            var users = new[] {
                new U{N="priya.sharma", Ip="10.10.20.31", Ws="FIN-LT-031", Lid="0x5a1f01"},
                new U{N="rahul.mehta",  Ip="10.10.20.44", Ws="FIN-LT-044", Lid="0x5a1f02"},
                new U{N="anita.rao",    Ip="10.10.30.12", Ws="HR-DT-012",  Lid="0x5a1f03"},
                new U{N="vikram.singh", Ip="10.10.40.7",  Ws="PRJ-LT-007", Lid="0x5a1f04"},
                new U{N="it.admin",     Ip="10.10.1.5",   Ws="IT-ADM-01",  Lid="0x5a1f05"} };
            var files = new[] {
                @"D:\Shares\Finance\Budget\FY27 Budget.xlsx", @"D:\Shares\Finance\Budget\Capex Plan.xlsx",
                @"D:\Shares\Finance\Invoices\Vendor Payments Nov.xlsx", @"D:\Shares\Finance\Reports\Q2 Board Pack.pptx",
                @"D:\Shares\HR\Policies\Leave Policy 2026.docx", @"D:\Shares\HR\Payroll\Salary Revision.xlsx",
                @"D:\Shares\HR\Recruitment\Offer Letter Template.docx", @"D:\Shares\Projects\Plant\Network Design.vsdx",
                @"D:\Shares\Projects\Plant\Site Survey.pdf", @"D:\Shares\Projects\Plant\BOQ.xlsx",
                @"D:\Shares\Projects\ERP\Requirements.docx", @"D:\Shares\Common\Phone List.xlsx" };
            var now = DateTime.Now;
            var start = now.Date.AddDays(-6).AddHours(8);

            foreach (var u in users)
                add(4624, start.AddMinutes(-30), new Dictionary<string, string> { {"TargetUserName", u.N}, {"TargetLogonId", u.Lid}, {"LogonType", "3"}, {"IpAddress", u.Ip}, {"WorkstationName", u.Ws} }, false);

            int h = 0x1000;
            for (int day = 0; day < 7; day++)
            {
                int perDay = (start.AddDays(day).DayOfWeek == DayOfWeek.Saturday || start.AddDays(day).DayOfWeek == DayOfWeek.Sunday) ? 12 : 70;
                for (int i = 0; i < perDay; i++)
                {
                    var u = users[rnd.Next(0, 4)];
                    var f = files[rnd.Next(files.Length)];
                    var t = start.AddDays(day).AddMinutes(rnd.Next(0, 600));
                    if (t > now) continue;
                    h += 4; string hx = "0x" + h.ToString("x");
                    int roll = rnd.Next(100);
                    string dir = f.Substring(0, f.LastIndexOf('\\'));
                    if (roll < 55)
                    {
                        int n = rnd.Next(1, 6);
                        for (int k = 1; k <= n; k++) access(u, f, t.AddSeconds(k * 3), 0x1, hx);
                        access(u, dir + "\\~$" + Util.Leaf(f), t.AddSeconds(2), 0x2, "0x9");
                    }
                    else if (roll < 75) access(u, f, t, 0x3, hx);
                    else if (roll < 90)
                    {
                        access(u, f, t, 0x1, hx);
                        access(u, f, t.AddMinutes(4), 0x10000, "0x" + (h + 1).ToString("x"));
                    }
                    else
                    {
                        access(u, f, t, 0x3, hx);
                        items.Map[f] = new ItemState { Exists = true, LastWrite = t.AddSeconds(30) };
                    }
                }
            }

            // a few important events spread over the week, most recent ones today
            int hs = 0x5000;
            Action<U, string, DateTime> delete = (u, p, t) =>
            {
                hs++; string hx = "0x" + hs.ToString("x");
                items.Map[p] = new ItemState { Exists = false };
                access(u, p, t, 0x10000, hx);
                add(4660, t.AddSeconds(1), new Dictionary<string, string> { {"SubjectUserName", u.N}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", u.Lid}, {"HandleId", hx}, {"ProcessId", "0x4"} }, false);
            };
            Action<U, string, DateTime> move = (u, p, t) => { hs++; items.Map[p] = new ItemState { Exists = false }; access(u, p, t, 0x10000, "0x" + hs.ToString("x")); };
            Func<int, int, DateTime> at = (daysAgo, hour) => { var t = now.Date.AddDays(-daysAgo).AddHours(hour).AddMinutes(rnd.Next(0, 50)); return t > now ? now.AddMinutes(-rnd.Next(5, 90)) : t; };

            delete(users[1], @"D:\Shares\Finance\Invoices\Vendor Payments Oct.xlsx", at(0, 11));
            delete(users[3], @"D:\Shares\Projects\Plant\Old Quotation v2.pdf", at(1, 15));
            delete(users[0], @"D:\Shares\Finance\Budget\Draft - do not use.xlsx", at(4, 10));
            move(users[2], @"D:\Shares\HR\Policies\WFH Policy draft.docx", at(0, 13));
            move(users[3], @"D:\Shares\Projects\ERP\Old Notes.docx", at(3, 12));
            string pf = @"D:\Shares\HR\Payroll";
            var tp = at(0, 15);
            access(users[4], pf, tp, 0x40000, "0x6001");
            add(4670, tp.AddSeconds(1), new Dictionary<string, string> { {"SubjectUserName", "it.admin"}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", users[4].Lid}, {"ObjectType", "File"}, {"ObjectName", pf}, {"HandleId", "0x6001"}, {"ProcessId", "0x4"},
                {"OldSd", "D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-HR)"}, {"NewSd", "D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-21-HR)(A;OICI;0x1200a9;;;S-1-5-21-FIN)"} }, false);
            access(users[4], @"D:\Shares\Finance\Budget", at(2, 16), 0x80000, "0x6002");
            var td = at(0, 16);
            for (int k = 1; k <= 3; k++)
                add(4656, td.AddMinutes(k), new Dictionary<string, string> { {"SubjectUserName", "vikram.singh"}, {"SubjectDomainName", "CONTOSO"}, {"SubjectLogonId", users[3].Lid}, {"ObjectType", "File"}, {"ObjectName", files[5]}, {"HandleId", "0x0"}, {"AccessMask", "0x1"}, {"ProcessId", "0x4"} }, true);

            var records = xml.Select(EventXml.Parse).ToList();
            var opts = new AuditOptions();
            _cache = Activity.Compress(new Classifier(opts, items).Classify(records), opts.CollapseSeconds);
            return _cache;
        }
    }
}
