// Windows-only parts: Security log reading, audit policy/SACL setup, collector task, report runner.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace FileWitness
{
    public static class AppPaths
    {
        public const string AppName = "FileWitness";
        public const string TaskName = "FileWitness-Collector";

        public static string DataDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), AppName); } }
        public static string ReportsDir { get { return Path.Combine(DataDir, "Reports"); } }
        public static string ArchiveDir { get { return Path.Combine(DataDir, "Archive"); } }
        public static string FoldersFile { get { return Path.Combine(DataDir, "audited-folders.txt"); } }
        public static string StateFile { get { return Path.Combine(ArchiveDir, "collector-state.txt"); } }
        public static string CollectorLog { get { return Path.Combine(DataDir, "collector.log"); } }
        public static string InstallDir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), AppName); } }
        public static string InstalledExe { get { return Path.Combine(InstallDir, AppName + ".exe"); } }
        public static string CurrentExe { get { return Assembly.GetExecutingAssembly().Location; } }

        public static List<string> LoadFolders()
        {
            try { if (File.Exists(FoldersFile)) return File.ReadAllLines(FoldersFile).Where(l => l.Trim().Length > 0).Select(l => l.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList(); }
            catch { }
            return new List<string>();
        }

        public static void SaveFolders(IEnumerable<string> folders)
        {
            Directory.CreateDirectory(DataDir);
            File.WriteAllLines(FoldersFile, folders.Distinct(StringComparer.OrdinalIgnoreCase).ToArray());
        }

        public static string ReportTemplate()
        {
            var asm = Assembly.GetExecutingAssembly();
            using (var s = asm.GetManifestResourceStream("FileWitness.report-template.html"))
            {
                if (s == null) throw new InvalidOperationException("Report template resource missing from the exe.");
                using (var r = new StreamReader(s, Encoding.UTF8)) return r.ReadToEnd();
            }
        }

        /// <summary>
        /// Locks down the data folder. ProgramData lets every user create files in new subfolders, so someone who
        /// can log on to the server could create tomorrow's history file (or the collector state) first and then
        /// edit it. The folder gets an explicit ACL - SYSTEM and Administrators full control, Users read only, so a
        /// browser running without admin rights can still open the reports - and any file or folder inside that is
        /// owned by someone else is taken back.
        /// </summary>
        public static void SecureDataDir(Action<string> log)
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

                var want = new DirectorySecurity();
                want.SetAccessRuleProtection(true, false);
                want.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                want.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                want.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));

                var di = new DirectoryInfo(DataDir);
                var cur = di.GetAccessControl(AccessControlSections.Access);
                if (cur.GetSecurityDescriptorSddlForm(AccessControlSections.Access) != want.GetSecurityDescriptorSddlForm(AccessControlSections.Access))
                {
                    di.SetAccessControl(want);
                    if (log != null) log("Secured " + DataDir + " (only administrators and SYSTEM can change it)");
                }

                foreach (var path in Directory.EnumerateFileSystemEntries(DataDir, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        bool dir = Directory.Exists(path);
                        FileSystemSecurity fs = dir ? (FileSystemSecurity)Directory.GetAccessControl(path) : File.GetAccessControl(path);
                        var owner = fs.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                        bool explicitRules = fs.GetAccessRules(true, false, typeof(SecurityIdentifier)).Count > 0;
                        if ((owner == null || owner == system || owner == admins) && !explicitRules && !fs.AreAccessRulesProtected) continue;
                        fs.SetOwner(admins);
                        foreach (FileSystemAccessRule r in fs.GetAccessRules(true, false, typeof(SecurityIdentifier))) fs.RemoveAccessRuleSpecific(r);
                        fs.SetAccessRuleProtection(false, false);
                        if (dir) Directory.SetAccessControl(path, (DirectorySecurity)fs); else File.SetAccessControl(path, (FileSecurity)fs);
                        if (log != null) log("    [!] Reset owner and permissions of " + path + " (was owned by " + (owner != null ? owner.Value : "?") + ")");
                    }
                    catch (Exception ex) { if (log != null) log("    [!] Could not secure " + path + ": " + ex.Message); }
                }
            }
            catch (Exception ex) { if (log != null) log("[!] Could not secure " + DataDir + ": " + ex.Message); }
        }

        public static bool IsAdmin()
        {
            try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); }
            catch { return false; }
        }
    }

    public static class SecurityLogReader
    {
        public static int SkippedEvents;
        private static string Utc(DateTime t) { return t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture); }

        private static string TimeClause(DateTime from, DateTime to)
        {
            return "TimeCreated[@SystemTime>='" + Utc(from) + "' and @SystemTime<='" + Utc(to) + "']";
        }

        private static int ReadInto(List<AuditRecord> list, string xpath, Action<string> log, string label, long minRecordId, Func<AuditRecord, bool> keep = null)
        {
            int n = 0;
            var q = new EventLogQuery("Security", PathType.LogName, xpath);
            using (var reader = new EventLogReader(q))
            {
                EventRecord e;
                while ((e = reader.ReadEvent()) != null)
                {
                    using (e)
                    {
                        if (minRecordId > 0 && e.RecordId.HasValue && e.RecordId.Value <= minRecordId) continue;
                        AuditRecord rec;
                        try { rec = EventXml.Parse(e.ToXml()); }
                        catch (Exception ex) { SkippedEvents++; if (SkippedEvents <= 3 && log != null) log("    [!] skipped unreadable event: " + ex.Message); continue; }
                        n++;
                        if (keep == null || keep(rec)) list.Add(rec);
                        if (n % 20000 == 0 && log != null) log("    ... " + n.ToString("N0") + " " + label);
                    }
                }
            }
            return n;
        }

        /// <summary>Reads file-access events in [from,to] plus logons (for client IP) from earlier.</summary>
        public static List<AuditRecord> Read(DateTime from, DateTime to, int logonLookbackHours, Action<string> log, long minRecordId = 0)
        {
            var list = new List<AuditRecord>();
            log("Reading file access events " + from.ToString("g") + " -> " + to.ToString("g"));
            int files = ReadInto(list, "*[System[(EventID=4663 or EventID=4660 or EventID=4670) and " + TimeClause(from, to) + "]]", log, "file events", minRecordId);
            log("    " + files.ToString("N0") + " file events");
            int denied = ReadInto(list, "*[System[(EventID=4656) and band(Keywords,4503599627370496) and " + TimeClause(from, to) + "]]", log, "access-denied events", minRecordId);
            if (denied > 0) log("    " + denied.ToString("N0") + " access-denied events");
            // Only logons that file events point at are kept, and only the logon types that matter:
            // 3 = network (share access), 2/10/11 = console, RDP and cached interactive sessions on the server itself.
            var needed = new HashSet<string>(list.Select(r => r.Get("SubjectLogonId")).Where(id => id.Length > 0), StringComparer.OrdinalIgnoreCase);
            log("Reading logons (to resolve client IP / computer name)");
            int logons = needed.Count == 0 ? 0 : ReadInto(list,
                "*[System[(EventID=4624) and " + TimeClause(from.AddHours(-logonLookbackHours), to) + "]] and " +
                "*[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='2' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]",
                log, "logons", 0, r => needed.Contains(r.Get("TargetLogonId")));
            log("    " + logons.ToString("N0") + " logon events checked");
            return list;
        }

        /// <summary>Record ID of the newest event in the Security log, or null if it can't be read.</summary>
        public static long? NewestRecordId()
        {
            try
            {
                var q = new EventLogQuery("Security", PathType.LogName, "*") { ReverseDirection = true };
                using (var reader = new EventLogReader(q))
                using (var e = reader.ReadEvent())
                    return e != null ? e.RecordId : null;
            }
            catch { return null; }
        }

        public static DateTime? OldestEventTime()
        {
            try
            {
                var q = new EventLogQuery("Security", PathType.LogName, "*");
                using (var reader = new EventLogReader(q))
                using (var e = reader.ReadEvent())
                    return e != null ? e.TimeCreated : null;
            }
            catch { return null; }
        }
    }

    public static class Browser
    {
        /// <summary>Opens an HTML file in Edge/Chrome/Firefox when installed (Windows Server's default IE11 renders modern pages poorly), else the default handler.</summary>
        public static void Open(string file)
        {
            var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var pf86 = Environment.GetEnvironmentVariable("ProgramFiles(x86)") ?? pf;
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var candidates = new[] {
                Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"), Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"), Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(local, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(pf, @"Mozilla Firefox\firefox.exe"), Path.Combine(pf86, @"Mozilla Firefox\firefox.exe") };
            foreach (var exe in candidates)
            {
                try { if (File.Exists(exe)) { Process.Start(exe, "\"" + new Uri(file).AbsoluteUri + "\""); return; } } catch { }
            }
            Process.Start(file);
        }
    }

    public static class Shell
    {
        public static int Run(string exe, string args, out string output)
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true
            };
            using (var p = Process.Start(psi))
            {
                var err = p.StandardError.ReadToEndAsync();
                string o = p.StandardOutput.ReadToEnd();
                if (!p.WaitForExit(60000)) { try { p.Kill(); } catch { } output = "timed out: " + exe + " " + args; return -1; }
                output = (o + err.Result).Trim();
                return p.ExitCode;
            }
        }
    }

    public class SetupOptions
    {
        public List<string> Folders = new List<string>();
        public bool AuditReads = true;
        public bool AuditFailures;
        public int LogSizeMB = 4096;
        public bool InstallCollector = true;
        public int CollectorMinutes = 60;
    }

    public static class AuditSetup
    {
        public const string FileSystemGuid = "{0CCE921D-69AE-11D9-BED3-505054503030}";
        public const string LogonGuid = "{0CCE9215-69AE-11D9-BED3-505054503030}";
        private static readonly SecurityIdentifier Everyone = new SecurityIdentifier(WellKnownSidType.WorldSid, null);

        private const FileSystemRights BaseRights = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
                                                    FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        private static FileSystemAuditRule Rule(FileSystemRights rights, AuditFlags flags)
        {
            return new FileSystemAuditRule(Everyone, rights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, flags);
        }

        /// <summary>Returns 0 = no auditing, 1 = success, 2 = failure, 3 = both; -1 if unknown. Language independent.</summary>
        public static int PolicyFlags(string guid)
        {
            string tmp = Path.Combine(Path.GetTempPath(), "fsa-auditpol-" + Guid.NewGuid().ToString("N") + ".csv");
            try
            {
                string o;
                if (Shell.Run("auditpol.exe", "/backup /file:\"" + tmp + "\"", out o) != 0 || !File.Exists(tmp)) return -1;
                foreach (var line in File.ReadAllLines(tmp))
                {
                    var f = ReportWriter.ParseCsvLine(line);
                    if (f.Count >= 7 && string.Equals(f[3].Trim(), guid, StringComparison.OrdinalIgnoreCase))
                    {
                        int v;
                        return int.TryParse(f[6].Trim(), out v) ? v : -1;
                    }
                }
                return 0;   // subcategory not listed in the backup = not configured
            }
            catch { return -1; }
            finally { try { File.Delete(tmp); } catch { } }
        }

        public static string FlagsText(int flags)
        {
            switch (flags)
            {
                case 0: return "No auditing";
                case 1: return "Success";
                case 2: return "Failure";
                case 3: return "Success and Failure";
                default: return "Unknown";
            }
        }

        public static string PolicySetting(string guid)
        {
            string o;
            try
            {
                Shell.Run("auditpol.exe", "/get /subcategory:\"" + guid + "\" /r", out o);
                var lines = o.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                if (lines.Length >= 2)
                {
                    var f = ReportWriter.ParseCsvLine(lines[1]);
                    if (f.Count >= 5) return f[2] + ": " + f[4];
                }
                return o;
            }
            catch (Exception ex) { return "unknown (" + ex.Message + ")"; }
        }

        public static void Enable(SetupOptions opt, Action<string> log)
        {
            log("Forcing advanced audit policy (SCENoApplyLegacyAuditPolicy = 1)");
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Lsa", true))
                k.SetValue("SCENoApplyLegacyAuditPolicy", 1, RegistryValueKind.DWord);

            string o;
            log("Enabling audit policy: File System");
            if (Shell.Run("auditpol.exe", "/set /subcategory:\"" + FileSystemGuid + "\" /success:enable" + (opt.AuditFailures ? " /failure:enable" : ""), out o) != 0)
                throw new InvalidOperationException("auditpol could not enable File System auditing: " + o);
            log("    " + FlagsText(PolicyFlags(FileSystemGuid)));
            log("Enabling audit policy: Logon (for client IP / computer name)");
            if (Shell.Run("auditpol.exe", "/set /subcategory:\"" + LogonGuid + "\" /success:enable", out o) != 0)
                log("    [!] auditpol could not enable Logon auditing: " + o);
            log("    " + FlagsText(PolicyFlags(LogonGuid)));

            log("Checking Security log size");
            using (var cfg = new EventLogConfiguration("Security"))
            {
                long target = (long)opt.LogSizeMB * 1024 * 1024;
                long cur = cfg.MaximumSizeInBytes;
                if (cur < target) { cfg.MaximumSizeInBytes = target; cfg.SaveChanges(); log("    Increased to " + opt.LogSizeMB.ToString("N0") + " MB"); }
                else log("    Already " + (cur / 1048576).ToString("N0") + " MB - unchanged");
            }

            var rights = BaseRights | (opt.AuditReads ? FileSystemRights.ReadData : 0);
            var flags = AuditFlags.Success | (opt.AuditFailures ? AuditFlags.Failure : AuditFlags.None);
            foreach (var folder in opt.Folders)
            {
                log("Adding audit rule on " + folder);
                if (!Directory.Exists(folder)) { log("    [!] Folder not found - skipped"); continue; }
                var di = new DirectoryInfo(folder);
                var sec = di.GetAccessControl(AccessControlSections.Audit);
                // Replace FileWitness's rule instead of adding to it: AddAuditRule merges rights, so unticking
                // "Who opens files" (or access-denied attempts) and enabling again would otherwise change nothing.
                sec.RemoveAuditRule(Rule(BaseRights | FileSystemRights.ReadData, AuditFlags.Success | AuditFlags.Failure));
                sec.AddAuditRule(Rule(rights, flags));
                di.SetAccessControl(sec);
                log("    OK - Everyone: " + rights + " [" + flags + "], inherited by all subfolders and files");
            }
            AppPaths.SaveFolders(AppPaths.LoadFolders().Concat(opt.Folders));

            if (opt.InstallCollector) InstallCollector(opt.CollectorMinutes, log);

            log("");
            log("Done. Note: if a domain GPO sets Advanced Audit Policy on this server it can override these");
            log("settings - enable 'Audit File System' and 'Audit Logon' (Success) in that GPO too.");
        }

        public static void InstallCollector(int minutes, Action<string> log)
        {
            log("Installing hourly history collector");
            Directory.CreateDirectory(AppPaths.InstallDir);
            string src = AppPaths.CurrentExe, dst = AppPaths.InstalledExe;
            if (!string.Equals(Path.GetFullPath(src), Path.GetFullPath(dst), StringComparison.OrdinalIgnoreCase))
            {
                try { File.Copy(src, dst, true); log("    Copied exe to " + dst); }
                catch (Exception ex) { log("    [!] Could not update " + dst + ": " + ex.Message); }
            }
            string o;
            string tr = "\\\"" + dst + "\\\" /collect";
            int rc = Shell.Run("schtasks.exe", "/Create /F /TN \"" + AppPaths.TaskName + "\" /TR \"" + tr + "\" /SC MINUTE /MO " + minutes + " /RU SYSTEM /RL HIGHEST", out o);
            log(rc == 0 ? "    Scheduled task '" + AppPaths.TaskName + "' runs every " + minutes + " min as SYSTEM" : "    [!] schtasks failed: " + o);
            log("    History is saved in " + AppPaths.ArchiveDir);
        }

        public static void Remove(IEnumerable<string> folders, bool removeCollector, Action<string> log)
        {
            var all = Rule(BaseRights | FileSystemRights.ReadData, AuditFlags.Success | AuditFlags.Failure);
            var list = folders.ToList();
            foreach (var folder in list)
            {
                log("Removing audit rule from " + folder);
                if (!Directory.Exists(folder)) { log("    [!] Folder not found"); continue; }
                var di = new DirectoryInfo(folder);
                var sec = di.GetAccessControl(AccessControlSections.Audit);
                sec.RemoveAuditRule(all);
                di.SetAccessControl(sec);
                log("    OK");
            }
            AppPaths.SaveFolders(AppPaths.LoadFolders().Where(f => !list.Contains(f, StringComparer.OrdinalIgnoreCase)));
            if (removeCollector)
            {
                string o;
                if (Shell.Run("schtasks.exe", "/Delete /F /TN \"" + AppPaths.TaskName + "\"", out o) == 0) log("Removed scheduled task " + AppPaths.TaskName);
            }
            log("Audit policy and Security log size were left as they are.");
        }

        /// <summary>
        /// The settings this server has now, for the Setup page: what FileWitness's rule on the audited folders covers
        /// (reads, access-denied attempts), the Security log size and whether the collector task is installed.
        /// </summary>
        public static SetupOptions ReadCurrent(IEnumerable<string> folders)
        {
            var cur = new SetupOptions { AuditReads = false, AuditFailures = false, InstallCollector = CollectorTask() != null };
            bool found = false;
            foreach (var f in folders)
            {
                try
                {
                    if (!Directory.Exists(f)) continue;
                    var sec = new DirectoryInfo(f).GetAccessControl(AccessControlSections.Audit);
                    foreach (FileSystemAuditRule r in sec.GetAuditRules(true, true, typeof(SecurityIdentifier)))
                    {
                        if (!Everyone.Equals(r.IdentityReference) || (r.FileSystemRights & BaseRights) == 0) continue;
                        found = true;
                        if ((r.FileSystemRights & FileSystemRights.ReadData) != 0) cur.AuditReads = true;
                        if ((r.AuditFlags & AuditFlags.Failure) != 0) cur.AuditFailures = true;
                    }
                }
                catch { }
            }
            if (!found) { cur.AuditReads = true; cur.AuditFailures = false; }   // nothing set up yet: keep the defaults
            try
            {
                using (var cfg = new EventLogConfiguration("Security"))
                {
                    long mb = cfg.MaximumSizeInBytes / 1048576;
                    if (mb > 0) cur.LogSizeMB = (int)Math.Max(512, Math.Min(65536, mb));
                }
            }
            catch { }
            return cur;
        }

        /// <summary>
        /// The nearest parent folder that has an explicit audit rule this inherited rule could come from, or null when no
        /// parent has one any more (a left-over inherited copy, e.g. after a drive-wide rule was removed at the top only).
        /// </summary>
        public static string InheritedFrom(string folder, FileSystemAuditRule rule)
        {
            try
            {
                for (var dir = Directory.GetParent(folder.TrimEnd('\\')); dir != null; dir = dir.Parent)
                {
                    foreach (FileSystemAuditRule p in dir.GetAccessControl(AccessControlSections.Audit).GetAuditRules(true, false, typeof(SecurityIdentifier)))
                        if (p.IdentityReference.Equals(rule.IdentityReference) && (p.AuditFlags & rule.AuditFlags) != 0 &&
                            (p.FileSystemRights & rule.FileSystemRights) != 0 && (p.InheritanceFlags & InheritanceFlags.ContainerInherit) != 0)
                            return dir.FullName;
                }
            }
            catch { }
            return null;
        }

        /// <summary>One audit rule as text, saying where an inherited one comes from. level: 0 ok, 1 warning.</summary>
        public static string DescribeRule(string folder, FileSystemAuditRule r, ICollection<string> audited, out int level)
        {
            level = 0;
            string text = r.FileSystemRights + " [" + r.AuditFlags + "]";
            if (!r.IsInherited) return text;
            string from = InheritedFrom(folder, r);
            if (from == null) { level = 1; return text + " (inherited, but no parent folder has this rule any more - a left-over; remove auditing and enable it again to clean it up)"; }
            bool listed = audited.Any(a => string.Equals(a.TrimEnd('\\'), from.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
            if (!listed) { level = 1; return text + " (inherited from " + from + ", which is not in the audited list: everything under it is being logged)"; }
            return text + " (inherited from " + from + ")";
        }

        /// <summary>The collector task's state, or null when it is not installed.</summary>
        public static TaskState CollectorTask()
        {
            string o;
            if (Shell.Run("schtasks.exe", "/Query /TN \"" + AppPaths.TaskName + "\" /FO CSV /V /NH", out o) != 0) return null;
            return TaskState.Parse(o) ?? new TaskState();
        }

        public static string Status(IEnumerable<string> folders)
        {
            var folderList = folders.ToList();
            var sb = new StringBuilder();
            sb.AppendLine("Server: " + Environment.MachineName);
            sb.AppendLine("Audit policy  " + PolicySetting(FileSystemGuid));
            sb.AppendLine("Audit policy  " + PolicySetting(LogonGuid));
            try
            {
                using (var cfg = new EventLogConfiguration("Security"))
                {
                    var info = EventLogSession.GlobalSession.GetLogInformation("Security", PathType.LogName);
                    var oldest = SecurityLogReader.OldestEventTime();
                    sb.AppendLine(string.Format("Security log  {0:N0} MB max, {1:N0} MB used, {2:N0} records, oldest event {3}",
                        cfg.MaximumSizeInBytes / 1048576, (info.FileSize ?? 0) / 1048576, info.RecordCount ?? 0, oldest.HasValue ? oldest.Value.ToString("g") : "n/a"));
                }
            }
            catch (Exception ex) { sb.AppendLine("Security log  cannot read: " + ex.Message); }

            var task = CollectorTask();
            if (task != null)
            {
                sb.AppendLine("Collector     installed");
                sb.AppendLine("    Status: " + task.Status);
                sb.AppendLine("    Last run: " + task.LastRun + ", result " + task.LastResult);
                sb.AppendLine("    Next run: " + task.NextRun);
            }
            else sb.AppendLine("Collector     not installed (history is limited to what the Security log holds)");

            foreach (var folder in folders)
            {
                sb.AppendLine();
                sb.AppendLine("Audit rules on " + folder);
                try
                {
                    var sec = new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Audit);
                    var rules = sec.GetAuditRules(true, true, typeof(SecurityIdentifier));
                    if (rules.Count == 0) sb.AppendLine("    [!] none - nothing in this folder is being logged");
                    foreach (FileSystemAuditRule r in rules)
                    {
                        string name;
                        try { name = r.IdentityReference.Translate(typeof(NTAccount)).Value; } catch { name = r.IdentityReference.Value; }
                        int lvl;
                        sb.AppendLine(string.Format("    {0,-24} {1}", name, DescribeRule(folder, r, folderList, out lvl)));
                    }
                }
                catch (Exception ex) { sb.AppendLine("    [!] " + ex.Message); }
            }
            return sb.ToString();
        }
    }

    public class StatusEntry
    {
        public int Level;      // 0 = ok, 1 = warning, 2 = problem
        public string Title;
        public string Detail;
        public StatusEntry(int level, string title, string detail) { Level = level; Title = title; Detail = detail; }
    }

    public static class StatusCheck
    {
        public static List<StatusEntry> Run(IEnumerable<string> folders)
        {
            var folderList = folders.ToList();
            var list = new List<StatusEntry>();
            foreach (var pair in new[] { new[] { AuditSetup.FileSystemGuid, "Audit policy: File System" }, new[] { AuditSetup.LogonGuid, "Audit policy: Logon" } })
            {
                int flags = AuditSetup.PolicyFlags(pair[0]);
                bool on = flags == 1 || flags == 3;
                string text = flags >= 0 ? AuditSetup.FlagsText(flags) : AuditSetup.PolicySetting(pair[0]);
                list.Add(new StatusEntry(on ? 0 : (flags < 0 ? 1 : 2), pair[1], on ? text : "Not enabled (" + text + ") - click Enable auditing on the Setup tab"));
            }
            try
            {
                using (var cfg = new EventLogConfiguration("Security"))
                {
                    var info = EventLogSession.GlobalSession.GetLogInformation("Security", PathType.LogName);
                    var oldest = SecurityLogReader.OldestEventTime();
                    long maxMb = cfg.MaximumSizeInBytes / 1048576;
                    string age = oldest.HasValue ? ", goes back to " + oldest.Value.ToString("g") : "";
                    list.Add(new StatusEntry(maxMb >= 1024 ? 0 : 1, "Security log",
                        string.Format("{0:N0} MB maximum, {1:N0} MB used, {2:N0} events{3}", maxMb, (info.FileSize ?? 0) / 1048576, info.RecordCount ?? 0, age)));
                }
            }
            catch (Exception ex) { list.Add(new StatusEntry(2, "Security log", "Cannot read: " + ex.Message)); }

            var task = AuditSetup.CollectorTask();
            if (task != null)
                list.Add(new StatusEntry(task.ResultOk ? 0 : 1, "History collector", "Installed - last run " + task.LastRun + ", result " + task.LastResult + ", next run " + task.NextRun));
            else list.Add(new StatusEntry(1, "History collector", "Not installed - history is limited to what the Security log holds"));

            foreach (var folder in folders)
            {
                try
                {
                    if (!Directory.Exists(folder)) { list.Add(new StatusEntry(2, folder, "Folder not found")); continue; }
                    var sec = new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Audit);
                    var rules = sec.GetAuditRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAuditRule>().ToList();
                    if (rules.Count == 0) list.Add(new StatusEntry(2, folder, "No audit rules - nothing in this folder is being logged"));
                    else
                    {
                        int worst = 0;
                        var parts = rules.Select(r => { int l; var t = AuditSetup.DescribeRule(folder, r, folderList, out l); worst = Math.Max(worst, l); return t; }).ToList();
                        list.Add(new StatusEntry(worst, folder, string.Join("; ", parts)));
                    }
                }
                catch (Exception ex) { list.Add(new StatusEntry(2, folder, ex.Message)); }
            }
            return list;
        }
    }

    public static class DataSource
    {
        public static DateTime? LastCollectTime()
        {
            try
            {
                if (!File.Exists(AppPaths.StateFile)) return null;
                var parts = File.ReadAllText(AppPaths.StateFile).Trim().Split('|');
                DateTime t;
                if (parts.Length > 1 && DateTime.TryParse(parts[1], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out t)) return t.ToLocalTime();
            }
            catch { }
            return null;
        }

        public static bool HaveArchive()
        {
            return Directory.Exists(AppPaths.ArchiveDir) && Directory.GetFiles(AppPaths.ArchiveDir, "FileWitness-*.csv").Length > 0;
        }

        /// <summary>Saved history up to the collector's last run, plus live Security-log events after it (so the last hour is not missing).</summary>
        public static List<ActivityRow> LoadHistory(DateTime from, DateTime to, AuditOptions o, Action<string> log)
        {
            if (!HaveArchive())
                throw new InvalidOperationException("No saved history yet. Turn on 'Keep history' on the Setup page; the collector saves events every hour.");
            var last = LastCollectTime() ?? to;
            var end = last < to ? last : to;
            log("Reading saved history " + from.ToString("g") + " -> " + end.ToString("g"));
            var rows = Archive.Read(AppPaths.ArchiveDir, from, end);
            log("    " + rows.Count.ToString("N0") + " saved rows");
            if (to > last)
            {
                var records = SecurityLogReader.Read(last, to, 72, log);
                rows.AddRange(new Classifier(o, new FileSystemItemStateProvider()).Classify(records).Where(r => r.Time > last));
            }
            return Activity.Compress(rows, o.CollapseSeconds);
        }

        /// <summary>Loads activity for a period: live Security log, or saved history when the log does not reach back far enough.</summary>
        public static List<ActivityRow> Load(DateTime from, DateTime to, AuditOptions o, Action<string> log, out string source)
        {
            List<ActivityRow> rows;
            var oldest = SecurityLogReader.OldestEventTime();
            if (HaveArchive() && oldest.HasValue && from < oldest.Value)
            {
                source = "Saved history + recent Security log";
                rows = LoadHistory(from, to, o, log);
            }
            else
            {
                source = "Security log";
                var records = SecurityLogReader.Read(from, to, 72, log);
                rows = Activity.Compress(new Classifier(o, new FileSystemItemStateProvider()).Classify(records), o.CollapseSeconds);
            }
            return Activity.Filter(rows, o);
        }
    }

    public class ReportRequest
    {
        public DateTime From;
        public DateTime To;
        public bool FromArchive;
        public AuditOptions Options = new AuditOptions();
        public int LogonLookbackHours = 72;
        public string OutputFolder = AppPaths.ReportsDir;
        public List<ActivityRow> PreloadedRows;   // already-loaded rows (dashboard / demo)
        public string SourceLabel;
    }

    public static class ReportRunner
    {
        public static string Run(ReportRequest req, Action<string> log)
        {
            List<ActivityRow> rows;
            if (req.PreloadedRows != null)
            {
                rows = req.PreloadedRows.Where(r => r.Time >= req.From && r.Time <= req.To).ToList();
            }
            else if (req.FromArchive)
            {
                if (req.Options.IncludeNoise) log("Note: temp files and system accounts are not kept in saved history; only the part read live from the Security log includes them.");
                rows = DataSource.LoadHistory(req.From, req.To, req.Options, log);
            }
            else
            {
                var records = SecurityLogReader.Read(req.From, req.To, req.LogonLookbackHours, log);
                log("Classifying activity");
                rows = Activity.Compress(new Classifier(req.Options, new FileSystemItemStateProvider()).Classify(records), req.Options.CollapseSeconds);
            }
            rows = Activity.Filter(rows, req.Options);
            log(rows.Count.ToString("N0") + " activity rows");

            Directory.CreateDirectory(req.OutputFolder);
            string baseName = Path.Combine(req.OutputFolder, "FileWitness-" + Environment.MachineName + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            for (int n = 2; File.Exists(baseName + ".html") || File.Exists(baseName + ".csv"); n++)
                baseName = Path.Combine(req.OutputFolder, "FileWitness-" + Environment.MachineName + "-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + n);
            ReportWriter.WriteCsv(rows, baseName + ".csv", false, true);

            var filters = new List<string>();
            if (!string.IsNullOrWhiteSpace(req.Options.UserFilter)) filters.Add("User: " + req.Options.UserFilter);
            if (!string.IsNullOrWhiteSpace(req.Options.PathFilter)) filters.Add("Path: " + req.Options.PathFilter);
            var meta = new Dictionary<string, string>
            {
                { "server", Environment.MachineName },
                { "from", req.From.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture) },
                { "to", req.To.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture) },
                { "generated", DateTime.Now.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture) },
                { "source", req.SourceLabel ?? (req.FromArchive ? "Saved history (" + AppPaths.ArchiveDir + ")" : "Live Security log") },
                { "filters", string.Join("; ", filters) },
                { "version", Program.Version },
                { "company", Program.Company },
                { "collapse", req.Options.CollapseSeconds.ToString(CultureInfo.InvariantCulture) }
            };
            rows = rows.OrderBy(r => r.Time).ToList();
            ReportWriter.WriteHtml(rows, meta, AppPaths.ReportTemplate(), baseName + ".html");
            log("Report: " + baseName + ".html");
            log("CSV:    " + baseName + ".csv");
            return baseName + ".html";
        }
    }

    public static class Collector
    {
        public static void Run(int retentionDays, Action<string> log)
        {
            AppPaths.SecureDataDir(log);
            Directory.CreateDirectory(AppPaths.ArchiveDir);
            long lastRecord = 0;
            DateTime from = DateTime.Now.AddDays(-30);
            DateTime? lastCollected = null;
            if (File.Exists(AppPaths.StateFile))
            {
                var parts = File.ReadAllText(AppPaths.StateFile).Trim().Split('|');
                long.TryParse(parts[0], out lastRecord);
                DateTime t;
                if (parts.Length > 1 && DateTime.TryParse(parts[1], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out t)) { from = t.AddMinutes(-1); lastCollected = t; }
            }
            // A cleared log restarts record IDs at 1: without this, every new event would be skipped as "already saved".
            if (CollectorState.LogWasCleared(lastRecord, SecurityLogReader.NewestRecordId()))
            {
                log("[!] The Security log was cleared since the last run (record IDs restarted). Saving all events in it again.");
                lastRecord = 0;
            }
            else if (CollectorState.EventsLost(lastCollected, SecurityLogReader.OldestEventTime()))
                log("[!] The Security log no longer reaches back to the last run: events in between were overwritten before they could be saved. Increase the log size on the Setup page.");
            DateTime to = CollectorState.BatchEnd(DateTime.Now);   // complete 4663 + 4660 pairs only; the rest waits for the next run
            var records = SecurityLogReader.Read(from, to, 72, log, lastRecord);
            records.RemoveAll(r => r.Time > to);
            long max = lastRecord;
            foreach (var r in records) if (r.Id != 4624 && r.RecordId > max) max = r.RecordId;
            // Folder browsing is kept so that saved-history reports can include it; readers filter it out by default.
            // Temp files and system accounts are not kept: they would multiply the size of the history.
            var rows = Activity.Compress(new Classifier(new AuditOptions { IncludeFolderBrowse = true }, new FileSystemItemStateProvider()).Classify(records), 120);
            Archive.Append(AppPaths.ArchiveDir, rows);
            File.WriteAllText(AppPaths.StateFile, max.ToString(CultureInfo.InvariantCulture) + "|" + to.ToString("o", CultureInfo.InvariantCulture));
            int pruned = Archive.Prune(AppPaths.ArchiveDir, retentionDays);
            log("Archived " + rows.Count.ToString("N0") + " rows" + (pruned > 0 ? ", pruned " + pruned + " old file(s)" : ""));
        }
    }
}

namespace FileWitness
{
    /// <summary>
    /// End-to-end check on a real server: creates a temporary audited folder, performs real file operations,
    /// reads the resulting Security-log events back and verifies each action is detected. Cleans up afterwards.
    /// </summary>
    public static class SelfTest
    {
        public class Result { public int Passed, Failed, Warnings; public bool Ok { get { return Failed == 0; } } }

        public static Result Run(Action<string> log)
        {
            var res = new Result();
            Action<bool, string, string> check = (ok, name, detail) =>
            {
                if (ok) res.Passed++; else res.Failed++;
                log((ok ? "  PASS  " : "  FAIL  ") + name + (string.IsNullOrEmpty(detail) ? "" : "  -  " + detail));
            };
            Action<string> warn = msg => { res.Warnings++; log("  WARN  " + msg); };

            log("FileWitness self-test " + Program.Version + " (" + Program.Company + ") on " + Environment.MachineName + " (" + Environment.OSVersion + ", .NET " + Environment.Version + ")");
            log("");
            log("Basics");
            check(AppPaths.IsAdmin(), "Running as administrator", null);
            string tpl = "";
            try { tpl = AppPaths.ReportTemplate(); } catch (Exception ex) { log("        " + ex.Message); }
            check(tpl.Contains("/*__ROWS__*/[]") && tpl.Contains("/*__META__*/{}"), "Report template embedded in exe", tpl.Length.ToString("N0") + " bytes");
            try
            {
                Directory.CreateDirectory(AppPaths.DataDir);
                string probe = Path.Combine(AppPaths.DataDir, "write-test.tmp");
                File.WriteAllText(probe, "ok"); File.Delete(probe);
                check(true, "Data folder writable", AppPaths.DataDir);
            }
            catch (Exception ex) { check(false, "Data folder writable", ex.Message); }
            try
            {
                using (var r = new EventLogReader(new EventLogQuery("Security", PathType.LogName, "*")))
                using (var e = r.ReadEvent()) check(true, "Security log readable", e != null ? "oldest event " + e.TimeCreated : "log is empty");
            }
            catch (Exception ex) { check(false, "Security log readable", ex.Message); }

            int fsFlags = AuditSetup.PolicyFlags(AuditSetup.FileSystemGuid);
            int logonFlags = AuditSetup.PolicyFlags(AuditSetup.LogonGuid);
            check(fsFlags >= 0, "auditpol available", "File System = " + AuditSetup.FlagsText(fsFlags) + ", Logon = " + AuditSetup.FlagsText(logonFlags));
            if ((logonFlags & 1) == 0) warn("Logon auditing (Success) is off - client IP / computer name will be blank. Enable auditing on the Setup page.");
            string o;
            if (Shell.Run("schtasks.exe", "/Query /TN \"" + AppPaths.TaskName + "\"", out o) == 0) check(true, "History collector task installed", null);
            else warn("History collector task not installed (optional - 'Keep history' on the Setup page).");

            log("");
            log("End-to-end: real file operations -> Security log -> detection");
            if ((fsFlags & 1) == 0)
            {
                warn("File System auditing (Success) is off, so the end-to-end test was skipped. Click 'Enable auditing' on the Setup page, then run the self-test again.");
                return Summary(res, log);
            }

            string dir = Path.Combine(AppPaths.DataDir, "SelfTest-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
            string fRead = Path.Combine(dir, "SelfTest Budget.xlsx");
            string fRen = Path.Combine(dir, "SelfTest Notes.txt");
            string fRenTo = Path.Combine(dir, "SelfTest Notes renamed.txt");
            string fDel = Path.Combine(dir, "SelfTest Old Draft.txt");
            string fPerm = Path.Combine(dir, "SelfTest Permissions.txt");
            try
            {
                Directory.CreateDirectory(dir);
                var di = new DirectoryInfo(dir);
                var sec = di.GetAccessControl(AccessControlSections.Audit);
                sec.AddAuditRule(new FileSystemAuditRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    FileSystemRights.ReadData | FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete |
                    FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AuditFlags.Success));
                di.SetAccessControl(sec);
                check(true, "Temporary audited folder created", dir);

                DateTime start = DateTime.Now.AddSeconds(-2);
                System.Threading.Thread.Sleep(1000);
                File.WriteAllText(fRead, "self-test");
                File.WriteAllText(fRen, "self-test");
                File.WriteAllText(fDel, "self-test");
                File.WriteAllText(fPerm, "self-test");
                System.Threading.Thread.Sleep(500);
                File.ReadAllText(fRead);
                File.AppendAllText(fRead, " modified");
                File.Move(fRen, fRenTo);
                File.Delete(fDel);
                var fs = File.GetAccessControl(fPerm);
                fs.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.Read, AccessControlType.Allow));
                File.SetAccessControl(fPerm, fs);
                log("        performed: create, open, edit, rename, delete, permission change");

                List<ActivityRow> rows = null;
                Func<string, string, bool> has = (path, action) => rows.Any(r => string.Equals(r.Path, path, StringComparison.OrdinalIgnoreCase) && r.Action == action);
                for (int attempt = 0; attempt < 8; attempt++)
                {
                    System.Threading.Thread.Sleep(attempt == 0 ? 2000 : 1500);
                    var records = SecurityLogReader.Read(start, DateTime.Now.AddSeconds(5), 1, s => { });
                    // the test's own file operations run inside FileWitness.exe, so don't skip them as our own activity
                    rows = Activity.Compress(new Classifier(new AuditOptions { IgnoreOwnProcess = false }, new FileSystemItemStateProvider()).Classify(records), 120)
                        .Where(r => r.Path.StartsWith(dir, StringComparison.OrdinalIgnoreCase)).ToList();
                    if (has(fRead, Actions.Opened) && has(fDel, Actions.Deleted) && has(fRen, Actions.MovedRenamed) && has(fPerm, Actions.PermissionsChanged)) break;
                }
                log("        " + rows.Count + " activity rows found for the test folder");
                foreach (var r in rows.OrderBy(x => x.Time)) log("          " + r.Time.ToString("HH:mm:ss") + "  " + r.Action.PadRight(20) + Util.Leaf(r.Path) + "  (" + r.User + ", " + r.Process + ")");

                check(rows.Count > 0, "Events are written to the Security log", rows.Count == 0 ? "no events - check that no GPO overrides the audit policy (Status page)" : null);
                check(has(fRead, Actions.Opened), "Detects: Opened", null);
                check(has(fRead, Actions.Modified) || has(fRead, Actions.OpenedForEdit), "Detects: Modified / Opened for edit", has(fRead, Actions.Modified) ? "Modified" : "Opened for edit");
                check(has(fRen, Actions.MovedRenamed), "Detects: Moved/Renamed", null);
                check(has(fDel, Actions.Deleted), "Detects: Deleted (confirmed)", null);
                check(has(fPerm, Actions.PermissionsChanged), "Detects: Permissions changed", null);
                string me = WindowsIdentity.GetCurrent().Name;
                check(rows.Count > 0 && rows.All(r => string.Equals(r.User, me, StringComparison.OrdinalIgnoreCase)), "Correct user recorded", me);

                // report + archive round trip using the real rows
                string outDir = Path.Combine(dir, "report");
                var req = new ReportRequest { From = start, To = DateTime.Now.AddMinutes(1), PreloadedRows = rows, SourceLabel = "Self-test", OutputFolder = outDir };
                string html = ReportRunner.Run(req, s => { });
                string text = File.ReadAllText(html);
                check(text.Contains("SelfTest Budget.xlsx") && !text.Contains("/*__ROWS__*/"), "HTML report generated with the test rows", null);
                check(File.Exists(Path.ChangeExtension(html, ".csv")), "CSV report generated", null);
                string arch = Path.Combine(dir, "archive");
                Archive.Append(arch, rows);
                var back = Archive.Read(arch, start.AddDays(-1), DateTime.Now.AddDays(1));
                check(back.Count == rows.Count, "History archive write/read", back.Count + " of " + rows.Count + " rows");
            }
            catch (Exception ex) { check(false, "End-to-end test", ex.GetType().Name + ": " + ex.Message); }
            finally
            {
                try { if (Directory.Exists(dir)) Directory.Delete(dir, true); log("        cleaned up " + dir); }
                catch (Exception ex) { warn("Could not remove " + dir + ": " + ex.Message); }
            }
            return Summary(res, log);
        }

        private static Result Summary(Result res, Action<string> log)
        {
            log("");
            log(res.Ok ? "SELF-TEST PASSED (" + res.Passed + " checks, " + res.Warnings + " warning(s))"
                       : "SELF-TEST FAILED (" + res.Failed + " failed, " + res.Passed + " passed, " + res.Warnings + " warning(s))");
            return res;
        }
    }
}
