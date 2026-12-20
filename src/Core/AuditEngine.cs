// Platform-neutral audit engine: parses Security-log event XML, classifies file activity,
// merges repeats, writes the HTML report and the CSV archive. No Windows-only APIs here.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;

namespace FileWitness
{
    public class AuditRecord
    {
        public int Id;
        public long RecordId;
        public DateTime Time;
        public bool Failure;
        public Dictionary<string, string> Data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public string Get(string key)
        {
            string v;
            return Data.TryGetValue(key, out v) && v != null ? v : "";
        }
    }

    public class ActivityRow
    {
        public DateTime Time;
        public DateTime LastTime;
        public string User = "";
        public string Action = "";
        public string ItemType = "File";
        public string Path = "";
        public string Ip = "";
        public string Workstation = "";
        public string Process = "";
        public int Count = 1;
        public string Details = "";

        internal ulong Pid;
        internal string Handle = "";
        internal bool Confirmed;

        public ActivityRow Clone() { return (ActivityRow)MemberwiseClone(); }
    }

    public static class Actions
    {
        public const string Opened = "Opened";
        public const string OpenedForEdit = "Opened for edit";
        public const string Modified = "Modified";
        public const string Deleted = "Deleted";
        public const string MovedRenamed = "Moved/Renamed";
        public const string PermissionsChanged = "Permissions changed";
        public const string OwnerChanged = "Owner changed";
        public const string AccessDenied = "Access denied";
        public const string FolderChanged = "Folder changed";
        public const string FolderBrowsed = "Folder browsed";

        public static readonly string[] All = {
            Opened, OpenedForEdit, Modified, Deleted, MovedRenamed, PermissionsChanged, OwnerChanged, AccessDenied, FolderChanged, FolderBrowsed
        };
    }

    public class ItemState
    {
        public bool Exists;
        public bool IsFolder;
        public DateTime? LastWrite;
    }

    public interface IItemStateProvider
    {
        ItemState Get(string path);
    }

    public class FileSystemItemStateProvider : IItemStateProvider
    {
        private readonly Dictionary<string, ItemState> _cache = new Dictionary<string, ItemState>(StringComparer.OrdinalIgnoreCase);

        public ItemState Get(string path)
        {
            ItemState s;
            if (_cache.TryGetValue(path, out s)) return s;
            s = new ItemState();
            try
            {
                if (Directory.Exists(path)) { s.Exists = true; s.IsFolder = true; s.LastWrite = Directory.GetLastWriteTime(path); }
                else if (File.Exists(path)) { s.Exists = true; s.LastWrite = File.GetLastWriteTime(path); }
            }
            catch { }
            _cache[path] = s;
            return s;
        }
    }

    public class AuditOptions
    {
        public bool IncludeNoise;
        public bool IncludeFolderBrowse;
        public int CollapseSeconds = 120;
        public string UserFilter;
        public string PathFilter;
        public HashSet<string> ActionFilter;

        public string[] NoiseFilePatterns = {
            "~$*", "~*.tmp", "*.tmp", "~WRL*", "~WRD*", "~RF*.TMP", "Thumbs.db", "desktop.ini", "ehthumbs.db",
            ".~lock.*#", "*.laccdb", "*.ldb", "*.crdownload", "*.partial", "*.part", ".DS_Store", "._*", "*.~*",
            "*.tmp.*"    // e.g. WER.0ff94c8b-....tmp.WERInternalMetadata.xml
        };
        /// <summary>Skip names of exactly 8 hex digits with no extension: Excel saves through such temp files (e.g. 5B2E1A00).</summary>
        public bool NoiseHexTempNames = true;
        /// <summary>Skip FileWitness's own file activity (reading its DLLs, its temp files). The self-test turns this off.</summary>
        public bool IgnoreOwnProcess = true;
        public string[] NoisePathPatterns = {
            "*\\$RECYCLE.BIN*", "*\\System Volume Information*", "*\\DfsrPrivate*", "*\\~snapshot*"
        };
        public string[] NoiseAccounts = {
            "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "DWM-*", "UMFD-*", "Window Manager*"
        };
        public string[] NoiseProcesses = {
            "MsMpEng.exe", "NisSrv.exe", "SearchProtocolHost.exe", "SearchIndexer.exe", "TiWorker.exe",
            "DFSRs.exe", "wbengine.exe", "vssvc.exe"
        };
    }

    public static class Wildcard
    {
        private static readonly Dictionary<string, Regex> Cache = new Dictionary<string, Regex>();

        public static bool IsMatch(string text, string pattern)
        {
            if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(pattern)) return false;
            Regex rx;
            lock (Cache)
            {
                if (!Cache.TryGetValue(pattern, out rx))
                {
                    string p = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                    rx = new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
                    Cache[pattern] = rx;
                }
            }
            return rx.IsMatch(text);
        }

        public static bool AnyMatch(string text, IEnumerable<string> patterns)
        {
            if (string.IsNullOrEmpty(text)) return false;
            foreach (var p in patterns) if (IsMatch(text, p)) return true;
            return false;
        }
    }

    public static class Util
    {
        public static ulong Hex(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return 0;
            var v = value.Trim();
            if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) v = v.Substring(2);
            ulong r;
            return ulong.TryParse(v, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out r) ? r : 0;
        }

        /// <summary>
        /// Repairs command-line arguments broken by a folder path that ends in a backslash. Windows reads \" as an escaped
        /// quote, so /path "C:\Shares\HR\" /out C:\Reports arrives as one argument: C:\Shares\HR" /out C:\Reports.
        /// The part before the quote is kept as the value and the rest is split back into separate arguments.
        /// </summary>
        public static string[] FixArgs(string[] args)
        {
            var result = new List<string>();
            foreach (var a in args ?? new string[0])
            {
                int q = a.IndexOf('"');
                if (q < 0) { result.Add(a); continue; }
                string value = a.Substring(0, q);
                if (value.Length > 0) result.Add(value);
                result.AddRange(SplitCommandLine(a.Substring(q + 1)));
            }
            return result.ToArray();
        }

        private static IEnumerable<string> SplitCommandLine(string s)
        {
            var sb = new StringBuilder();
            bool inQ = false, any = false;
            foreach (char c in s)
            {
                if (c == '"') { inQ = !inQ; any = true; continue; }
                if (char.IsWhiteSpace(c) && !inQ)
                {
                    if (any || sb.Length > 0) { yield return sb.ToString(); sb.Length = 0; any = false; }
                    continue;
                }
                sb.Append(c);
            }
            if (sb.Length > 0) yield return sb.ToString();
        }

        /// <summary>True for a name of exactly 8 hex digits and no extension, as Excel uses for its save temp files.</summary>
        public static bool IsHexTempName(string leaf)
        {
            if (leaf == null || leaf.Length != 8) return false;
            foreach (char c in leaf) if (!Uri.IsHexDigit(c)) return false;
            return true;
        }

        public static string Leaf(string path)
        {
            if (string.IsNullOrEmpty(path)) return "";
            int i = path.LastIndexOf('\\');
            return i >= 0 ? path.Substring(i + 1) : path;
        }
    }

    public static class EventXml
    {
        /// <summary>The only event fields FileWitness uses. Everything else (AccessList, ResourceAttributes, ...) is dropped
        /// while parsing, which keeps memory low when hundreds of thousands of events are read.</summary>
        public static readonly HashSet<string> Fields = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectName", "ObjectType", "HandleId", "AccessMask",
            "ProcessId", "ProcessName", "OldSd", "NewSd", "IpAddress", "WorkstationName", "TargetLogonId", "LogonType" };

        // Values that repeat in almost every event (user, domain, process, mask...) share one string instance.
        private static readonly HashSet<string> Pooled = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "ObjectType", "AccessMask", "ProcessId", "ProcessName", "LogonType", "TargetLogonId", "IpAddress", "WorkstationName" };
        private static readonly Dictionary<string, string> Pool = new Dictionary<string, string>(StringComparer.Ordinal);

        private static string Share(string v)
        {
            lock (Pool)
            {
                string p;
                if (Pool.TryGetValue(v, out p)) return p;
                if (Pool.Count < 200000) Pool[v] = v;
                return v;
            }
        }

        private static readonly XmlReaderSettings Settings = new XmlReaderSettings { IgnoreWhitespace = true, IgnoreComments = true, DtdProcessing = DtdProcessing.Prohibit };

        /// <summary>Parses one event's XML (as EventRecord.ToXml() returns it). Throws XmlException on malformed XML.</summary>
        public static AuditRecord Parse(string xml)
        {
            var r = new AuditRecord();
            using (var xr = XmlReader.Create(new StringReader(xml), Settings))
            {
                xr.MoveToContent();
                while (!xr.EOF)
                {
                    if (xr.NodeType == XmlNodeType.Element)
                    {
                        switch (xr.LocalName)
                        {
                            case "EventID":
                                r.Id = int.Parse(xr.ReadElementContentAsString().Trim(), CultureInfo.InvariantCulture);
                                continue;
                            case "EventRecordID":
                                r.RecordId = long.Parse(xr.ReadElementContentAsString().Trim(), CultureInfo.InvariantCulture);
                                continue;
                            case "Keywords":
                                r.Failure = (Util.Hex(xr.ReadElementContentAsString()) & 0x10000000000000UL) != 0;
                                continue;
                            case "TimeCreated":
                                var st = xr.GetAttribute("SystemTime");
                                if (!string.IsNullOrEmpty(st)) r.Time = DateTimeOffset.Parse(st, CultureInfo.InvariantCulture).LocalDateTime;
                                break;
                            case "Data":
                                string name = xr.GetAttribute("Name");
                                string value = xr.ReadElementContentAsString();
                                if (name != null && Fields.Contains(name)) r.Data[name] = Pooled.Contains(name) ? Share(value) : value;
                                continue;
                        }
                    }
                    xr.Read();
                }
            }
            return r;
        }
    }

    public class Classifier
    {
        private const ulong ReadData = 0x1, WriteData = 0x2, AppendData = 0x4, Delete = 0x10000, WriteDac = 0x40000, WriteOwner = 0x80000;
        private const string Smb = "Network share (SMB)";
        private readonly AuditOptions _o;
        private readonly IItemStateProvider _items;

        public Classifier(AuditOptions options, IItemStateProvider items) { _o = options; _items = items; }

        private class Logon { public string Ip; public string Ws; public string Type; }

        private static string AccessNames(ulong m)
        {
            var n = new List<string>();
            if ((m & 0x1) != 0) n.Add("Read");
            if ((m & 0x2) != 0) n.Add("Write");
            if ((m & 0x4) != 0) n.Add("Append");
            if ((m & 0x10000) != 0) n.Add("Delete");
            if ((m & 0x40000) != 0) n.Add("ChangePermissions");
            if ((m & 0x80000) != 0) n.Add("TakeOwnership");
            if (n.Count == 0) n.Add("0x" + m.ToString("X"));
            return string.Join(", ", n);
        }

        private bool IsNoiseAccount(string name)
        {
            if (string.IsNullOrEmpty(name) || name == "-") return true;
            if (name.EndsWith("$")) return true;
            return Wildcard.AnyMatch(name, _o.NoiseAccounts);
        }

        private ActivityRow NewRow(AuditRecord r, string action, string details, Dictionary<string, Logon> logons)
        {
            string lid = r.Get("SubjectLogonId");
            Logon lg;
            string ip = "", ws = "", type = "";
            if (lid.Length > 0 && logons.TryGetValue(lid, out lg)) { ip = lg.Ip; ws = lg.Ws; type = lg.Type; }
            string procName = r.Get("ProcessName");
            ulong pid = Util.Hex(r.Get("ProcessId"));
            string proc = (pid == 4 || procName.Length == 0 || procName == "-") ? Smb : Util.Leaf(procName);
            if (proc != Smb)
            {
                // A program running on the server itself. In a Remote Desktop session (logon type 10) the logon carries the
                // RDP client's address: say so, so it isn't read as access over the file share.
                if (type == "10") ip = ip.Length > 0 ? "On server (RDP from " + ip + ")" : "On server (RDP)";
                else if (ip.Length == 0 || type == "2" || type == "11") ip = "Local (on server)";
            }
            return new ActivityRow
            {
                Time = r.Time, LastTime = r.Time,
                User = r.Get("SubjectDomainName") + "\\" + r.Get("SubjectUserName"),
                Action = action, Path = r.Get("ObjectName"), Ip = ip, Workstation = ws, Process = proc,
                Details = details, Pid = pid, Handle = r.Get("HandleId")
            };
        }

        public List<ActivityRow> Classify(IEnumerable<AuditRecord> records)
        {
            var logons = new Dictionary<string, Logon>(StringComparer.OrdinalIgnoreCase);
            var pending = new Dictionary<string, ActivityRow>(StringComparer.OrdinalIgnoreCase);
            var rows = new List<ActivityRow>();

            foreach (var r in records.OrderBy(x => x.RecordId))
            {
                if (r.Id == 4624)
                {
                    string ip = r.Get("IpAddress");
                    if (ip == "-" || ip == "::1" || ip == "127.0.0.1") ip = "";
                    if (ip.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) ip = ip.Substring(7);
                    string ws = r.Get("WorkstationName"); if (ws == "-") ws = "";
                    string lid = r.Get("TargetLogonId");
                    if (lid.Length > 0) logons[lid] = new Logon { Ip = ip, Ws = ws, Type = r.Get("LogonType") };
                    continue;
                }
                if (r.Id == 4660)
                {
                    string key = Util.Hex(r.Get("ProcessId")) + "|" + r.Get("HandleId");
                    ActivityRow p;
                    if (pending.TryGetValue(key, out p)) { p.Confirmed = true; pending.Remove(key); }
                    continue;
                }

                string path = r.Get("ObjectName");
                string otype = r.Get("ObjectType");
                if (path.Length == 0 || (otype.Length > 0 && otype != "File")) continue;
                bool noise = IsNoiseAccount(r.Get("SubjectUserName"))
                             || Wildcard.AnyMatch(Util.Leaf(path), _o.NoiseFilePatterns)
                             || Wildcard.AnyMatch(path, _o.NoisePathPatterns)
                             || Wildcard.AnyMatch(Util.Leaf(r.Get("ProcessName")), _o.NoiseProcesses)
                             || (_o.NoiseHexTempNames && Util.IsHexTempName(Util.Leaf(path)))
                             || (_o.IgnoreOwnProcess && string.Equals(Util.Leaf(r.Get("ProcessName")), "FileWitness.exe", StringComparison.OrdinalIgnoreCase));
                if (noise && !_o.IncludeNoise) continue;

                ulong mask = Util.Hex(r.Get("AccessMask"));
                if (r.Id == 4670)
                {
                    rows.Add(NewRow(r, Actions.PermissionsChanged, "Old: " + r.Get("OldSd") + "  New: " + r.Get("NewSd"), logons));
                }
                else if (r.Id == 4656)
                {
                    if (r.Failure) rows.Add(NewRow(r, Actions.AccessDenied, "Requested: " + AccessNames(mask), logons));
                }
                else if (r.Id == 4663)
                {
                    if ((mask & WriteOwner) != 0) rows.Add(NewRow(r, Actions.OwnerChanged, "Took ownership", logons));
                    else if ((mask & WriteDac) != 0) rows.Add(NewRow(r, Actions.PermissionsChanged, "Opened with change-permissions access", logons));
                    else if ((mask & Delete) != 0)
                    {
                        var row = NewRow(r, Actions.Deleted, "", logons);
                        pending[row.Pid + "|" + row.Handle] = row;
                        rows.Add(row);
                    }
                    else if ((mask & (WriteData | AppendData)) != 0) rows.Add(NewRow(r, Actions.OpenedForEdit, "Opened with write access", logons));
                    else if ((mask & ReadData) != 0) rows.Add(NewRow(r, Actions.Opened, "", logons));
                }
            }

            // Second pass: deletes vs renames vs Office-style saves, folders, confirmed modifications
            foreach (var row in rows)
            {
                var st = _items.Get(row.Path);
                if (st.IsFolder) row.ItemType = "Folder";
                switch (row.Action)
                {
                    case Actions.Deleted:
                        // A confirmed delete of a file that exists again means it was replaced: apps that save with
                        // ReplaceFile / MoveFileEx(REPLACE_EXISTING) delete the old copy and move a new one into its place.
                        if (row.Confirmed && st.Exists && !st.IsFolder) { row.Action = Actions.Modified; row.Details = "Saved - replaced by a new copy (old file deleted, file exists now)"; }
                        else if (row.Confirmed) row.Details = "Deleted (delete confirmed by event 4660)";
                        else if (st.Exists && !st.IsFolder) { row.Action = Actions.Modified; row.Details = "Saved - file replaced by the application (Office-style save)"; }
                        else if (st.Exists) { row.Action = Actions.MovedRenamed; row.Details = "Folder opened with delete access (rename/move attempt)"; }
                        else { row.Action = Actions.MovedRenamed; row.Details = "No longer at this path: moved, renamed, or deleted to Recycle Bin"; }
                        break;
                    case Actions.OpenedForEdit:
                        if (st.IsFolder) { row.Action = Actions.FolderChanged; row.Details = "File or subfolder created inside"; }
                        else if (st.LastWrite.HasValue && st.LastWrite.Value >= row.Time.AddSeconds(-2) && st.LastWrite.Value <= row.Time.AddSeconds(_o.CollapseSeconds + 5))
                        { row.Action = Actions.Modified; row.Details = "Written - file modified time matches"; }
                        break;
                    case Actions.Opened:
                        if (st.IsFolder) { row.Action = Actions.FolderBrowsed; row.Details = "Folder listed"; }
                        break;
                }
            }

            var outRows = rows.Where(x => _o.IncludeFolderBrowse || (x.Action != Actions.FolderBrowsed && x.Action != Actions.FolderChanged)).ToList();

            // Drop the generic 4663 "Permissions changed" when a detailed 4670 exists within 10 s
            var detailed = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
            foreach (var x in outRows)
                if (x.Action == Actions.PermissionsChanged && x.Details.StartsWith("Old:")) detailed[x.User + "|" + x.Path] = x.Time;
            outRows = outRows.Where(x =>
            {
                if (x.Action != Actions.PermissionsChanged || x.Details.StartsWith("Old:")) return true;
                DateTime t;
                return !(detailed.TryGetValue(x.User + "|" + x.Path, out t) && Math.Abs((t - x.Time).TotalSeconds) <= 10);
            }).ToList();
            return outRows;
        }
    }

    public static class Activity
    {
        public static List<ActivityRow> Compress(IEnumerable<ActivityRow> rows, int windowSeconds)
        {
            var result = new List<ActivityRow>();
            // per user+action+path, the open row of each client (usually just one)
            var open = new Dictionary<string, List<ActivityRow>>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in rows.OrderBy(x => x.Time))
            {
                string key = r.User + "|" + r.Action + "|" + r.Path;
                List<ActivityRow> list;
                if (!open.TryGetValue(key, out list)) open[key] = list = new List<ActivityRow>(1);
                ActivityRow cur = null;
                for (int i = list.Count - 1; i >= 0; i--)
                    if ((r.Time - list[i].LastTime).TotalSeconds <= windowSeconds && SameClient(list[i], r)) { cur = list[i]; break; }
                if (cur != null)
                {
                    cur.Count += r.Count;
                    if (r.LastTime > cur.LastTime) cur.LastTime = r.LastTime;
                    if (cur.Ip.Length == 0 && r.Ip.Length > 0) cur.Ip = r.Ip;
                    if (cur.Workstation.Length == 0 && r.Workstation.Length > 0) cur.Workstation = r.Workstation;
                    continue;
                }
                var copy = r.Clone();
                result.Add(copy);
                list.RemoveAll(x => (r.Time - x.LastTime).TotalSeconds > windowSeconds);   // closed rows
                list.Add(copy);
            }
            return result;
        }

        // Rows only merge when they don't come from two different known clients (blank = unknown, merges with anything)
        private static bool SameClient(ActivityRow a, ActivityRow b)
        {
            if (a.Ip.Length > 0 && b.Ip.Length > 0 && !string.Equals(a.Ip, b.Ip, StringComparison.OrdinalIgnoreCase)) return false;
            if (a.Workstation.Length > 0 && b.Workstation.Length > 0 && !string.Equals(a.Workstation, b.Workstation, StringComparison.OrdinalIgnoreCase)) return false;
            return true;
        }

        public static List<ActivityRow> Filter(IEnumerable<ActivityRow> rows, AuditOptions o)
        {
            var q = rows;
            if (!string.IsNullOrWhiteSpace(o.UserFilter))
            {
                string f = o.UserFilter.Trim();
                if (f.Contains("*") || f.Contains("?")) q = q.Where(r => Wildcard.IsMatch(r.User, f));
                else if (f.Contains("\\")) q = q.Where(r => string.Equals(r.User, f, StringComparison.OrdinalIgnoreCase));   // DOMAIN\user: that account only
                else q = q.Where(r => r.User.IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0);                              // part of a name
            }
            if (!string.IsNullOrWhiteSpace(o.PathFilter))
            {
                string f = o.PathFilter.Trim();
                if (f.Contains("*") || f.Contains("?")) q = q.Where(r => Wildcard.IsMatch(r.Path, f));
                else
                {
                    // a folder or file: the item itself and everything under it, never a sibling that only starts the same (HR vs HR2)
                    f = f.TrimEnd('\\');
                    string under = f + "\\";
                    q = q.Where(r => string.Equals(r.Path, f, StringComparison.OrdinalIgnoreCase) || r.Path.StartsWith(under, StringComparison.OrdinalIgnoreCase));
                }
            }
            if (o.ActionFilter != null && o.ActionFilter.Count > 0) q = q.Where(r => o.ActionFilter.Contains(r.Action));
            // Saved history keeps folder browsing so that reports can include it; hide it unless asked for
            if (!o.IncludeFolderBrowse) q = q.Where(r => r.Action != Actions.FolderBrowsed && r.Action != Actions.FolderChanged);
            return q.ToList();
        }
    }

    public static class ReportWriter
    {
        public const string TimeFormat = "yyyy-MM-dd HH:mm:ss";
        private static readonly string[] CsvHeader = { "Time", "LastTime", "User", "Action", "ItemType", "Path", "Ip", "Workstation", "Process", "Count", "Details" };

        public static string Json(string s)
        {
            if (s == null) return "\"\"";
            var sb = new StringBuilder(s.Length + 8);
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    case '<': sb.Append("\\u003c"); break;
                    case '>': sb.Append("\\u003e"); break;
                    case '&': sb.Append("\\u0026"); break;
                    default:
                        if (c < 0x20 || c == (char)0x2028 || c == (char)0x2029) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }

        private static string Iso(DateTime t) { return t.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture); }

        public static void WriteHtml(IList<ActivityRow> rows, IDictionary<string, string> meta, string template, string filePath)
        {
            var sb = new StringBuilder(rows.Count * 220 + 64);
            sb.Append('[');
            for (int i = 0; i < rows.Count; i++)
            {
                var r = rows[i];
                if (i > 0) sb.Append(',');
                sb.Append('[')
                  .Append(Json(Iso(r.Time))).Append(',')
                  .Append(Json(Iso(r.LastTime))).Append(',')
                  .Append(Json(r.User)).Append(',')
                  .Append(Json(r.Action)).Append(',')
                  .Append(Json(r.ItemType)).Append(',')
                  .Append(Json(r.Path)).Append(',')
                  .Append(Json(r.Ip)).Append(',')
                  .Append(Json(r.Workstation)).Append(',')
                  .Append(Json(r.Process)).Append(',')
                  .Append(r.Count.ToString(CultureInfo.InvariantCulture)).Append(',')
                  .Append(Json(r.Details)).Append(']');
            }
            sb.Append(']');
            var m = new StringBuilder("{");
            bool first = true;
            foreach (var kv in meta.OrderBy(k => k.Key))
            {
                if (!first) m.Append(',');
                first = false;
                m.Append(Json(kv.Key)).Append(':').Append(Json(kv.Value ?? ""));
            }
            m.Append('}');
            string html = template.Replace("/*__META__*/{}", m.ToString()).Replace("/*__ROWS__*/[]", sb.ToString());
            File.WriteAllText(filePath, html, new UTF8Encoding(false));
        }

        private static string Csv(string v, bool excelSafe = false)
        {
            v = (v ?? "").Replace("\r\n", " ").Replace('\r', ' ').Replace('\n', ' ');
            // Stop spreadsheet formula injection (e.g. a workstation name like =HYPERLINK(...)) in reports opened in Excel
            if (excelSafe && v.Length > 0 && "=+-@\t".IndexOf(v[0]) >= 0) v = "'" + v;
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }

        public static void WriteCsv(IEnumerable<ActivityRow> rows, string filePath, bool append, bool excelSafe = false)
        {
            bool writeHeader = !append || !File.Exists(filePath) || new FileInfo(filePath).Length == 0;
            using (var w = new StreamWriter(filePath, append, new UTF8Encoding(!append || writeHeader)))
            {
                if (writeHeader) w.WriteLine(string.Join(",", CsvHeader.Select(h => Csv(h))));
                foreach (var r in rows)
                {
                    w.WriteLine(string.Join(",", new[] {
                        Csv(r.Time.ToString(TimeFormat, CultureInfo.InvariantCulture)), Csv(r.LastTime.ToString(TimeFormat, CultureInfo.InvariantCulture)),
                        Csv(r.User, excelSafe), Csv(r.Action), Csv(r.ItemType), Csv(r.Path, excelSafe), Csv(r.Ip, excelSafe), Csv(r.Workstation, excelSafe),
                        Csv(r.Process, excelSafe), Csv(r.Count.ToString(CultureInfo.InvariantCulture)), Csv(r.Details, excelSafe) }));
                }
            }
        }

        public static List<string> ParseCsvLine(string line)
        {
            var f = new List<string>();
            var sb = new StringBuilder();
            bool inQ = false;
            for (int i = 0; i < line.Length; i++)
            {
                char c = line[i];
                if (inQ)
                {
                    if (c == '"') { if (i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; } else inQ = false; }
                    else sb.Append(c);
                }
                else if (c == '"') inQ = true;
                else if (c == ',') { f.Add(sb.ToString()); sb.Length = 0; }
                else sb.Append(c);
            }
            f.Add(sb.ToString());
            return f;
        }

        public static IEnumerable<ActivityRow> ReadCsv(string filePath)
        {
            bool header = true;
            foreach (var line in File.ReadLines(filePath))
            {
                if (header) { header = false; continue; }
                if (string.IsNullOrWhiteSpace(line)) continue;
                var f = ParseCsvLine(line);
                if (f.Count < 11) continue;
                DateTime t, lt;
                if (!DateTime.TryParseExact(f[0], TimeFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out t)) continue;
                if (!DateTime.TryParseExact(f[1], TimeFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out lt)) lt = t;
                int c; int.TryParse(f[9], out c);
                yield return new ActivityRow
                {
                    Time = t, LastTime = lt, User = f[2], Action = f[3], ItemType = f[4], Path = f[5], Ip = f[6],
                    Workstation = f[7], Process = f[8], Count = Math.Max(1, c), Details = f[10]
                };
            }
        }
    }

    /// <summary>The collector task's state, from `schtasks /Query /TN name /FO CSV /V /NH`.</summary>
    public class TaskState
    {
        public string NextRun = "", Status = "", LastRun = "", LastResult = "";

        /// <summary>Reads the CSV by column position (HostName, TaskName, Next Run Time, Status, Logon Mode, Last Run Time,
        /// Last Result, ...), which stays the same on every Windows language, unlike the field names of /FO LIST.</summary>
        public static TaskState Parse(string csv)
        {
            foreach (var line in (csv ?? "").Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var f = ReportWriter.ParseCsvLine(line.Trim());
                if (f.Count < 7) continue;
                return new TaskState { NextRun = f[2].Trim(), Status = f[3].Trim(), LastRun = f[5].Trim(), LastResult = f[6].Trim() };
            }
            return null;
        }

        /// <summary>0 = success; 267009 (0x41301) = running now; 267011 (0x41303) = has not run yet.</summary>
        public bool ResultOk
        {
            get { return LastResult.Length == 0 || LastResult == "0" || LastResult == "267009" || LastResult == "267011"; }
        }
    }

    /// <summary>Decisions about the collector's saved position in the Security log.</summary>
    public static class CollectorState
    {
        /// <summary>True when the log was cleared since the last run: its newest record ID is below the one saved,
        /// so record IDs restarted and the saved ID would skip every new event.</summary>
        public static bool LogWasCleared(long savedRecordId, long? newestRecordId)
        {
            return savedRecordId > 0 && newestRecordId.HasValue && newestRecordId.Value < savedRecordId;
        }

        /// <summary>How far behind "now" each collection stops. Windows writes the 4660 that confirms a delete just after
        /// the 4663, so a batch cut at "now" could save a fresh delete without its confirmation and classify it differently
        /// from a live read of the same events. Events newer than this are left for the next run.</summary>
        public static readonly TimeSpan HoldBack = TimeSpan.FromMinutes(2);

        public static DateTime BatchEnd(DateTime now) { return now - HoldBack; }

        /// <summary>True when the oldest event still in the log is newer than the last collection,
        /// so some events were overwritten (or cleared) before they could be saved.</summary>
        public static bool EventsLost(DateTime? lastCollected, DateTime? oldestEvent)
        {
            return lastCollected.HasValue && oldestEvent.HasValue && oldestEvent.Value > lastCollected.Value;
        }
    }

    public static class Archive
    {
        public static string FileFor(string folder, DateTime day)
        {
            return System.IO.Path.Combine(folder, "FileWitness-" + day.ToString("yyyyMMdd", CultureInfo.InvariantCulture) + ".csv");
        }

        public static void Append(string folder, IEnumerable<ActivityRow> rows)
        {
            Directory.CreateDirectory(folder);
            foreach (var g in rows.GroupBy(r => r.Time.Date))
                ReportWriter.WriteCsv(g, FileFor(folder, g.Key), true);
        }

        public static List<ActivityRow> Read(string folder, DateTime from, DateTime to)
        {
            var list = new List<ActivityRow>();
            if (!Directory.Exists(folder)) return list;
            string fromKey = from.ToString("yyyyMMdd", CultureInfo.InvariantCulture), toKey = to.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            foreach (var file in Directory.GetFiles(folder, "FileWitness-*.csv").OrderBy(x => x))
            {
                string key = System.IO.Path.GetFileNameWithoutExtension(file).Substring("FileWitness-".Length);
                if (string.CompareOrdinal(key, fromKey) < 0 || string.CompareOrdinal(key, toKey) > 0) continue;
                foreach (var r in ReportWriter.ReadCsv(file))
                    if (r.Time >= from && r.Time <= to) list.Add(r);
            }
            return list;
        }

        public static int Prune(string folder, int retentionDays)
        {
            if (!Directory.Exists(folder)) return 0;
            string cut = DateTime.Now.AddDays(-retentionDays).ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            int n = 0;
            foreach (var file in Directory.GetFiles(folder, "FileWitness-*.csv"))
            {
                string key = System.IO.Path.GetFileNameWithoutExtension(file).Substring("FileWitness-".Length);
                if (string.CompareOrdinal(key, cut) < 0) { File.Delete(file); n++; }
            }
            return n;
        }
    }
}
