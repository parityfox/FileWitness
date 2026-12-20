using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

[assembly: AssemblyTitle("FileWitness")]
[assembly: AssemblyDescription("See who opened, edited, deleted, moved or renamed files on a Windows file server")]
[assembly: AssemblyProduct("FileWitness")]
[assembly: AssemblyCompany("Parityfox Services LLP")]
[assembly: AssemblyCopyright("Copyright (C) 2026 Parityfox Services LLP")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

namespace FileWitness
{
    public static class Program
    {
        public const string Version = "1.0.0";
        public const string Company = "Parityfox Services LLP";

        [DllImport("kernel32.dll")] private static extern bool AttachConsole(int pid);
        [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();

        private static void Usage()
        {
            Console.WriteLine(@"
FileWitness " + Version + @"  -  built by " + Company + @"

  FileWitness.exe                      Open the window (normal use)
  FileWitness.exe /collect             Save new events to history (used by the scheduled task)
  FileWitness.exe /report [options]    Create a report without the window
      /hours N | /days N                   Time range (default: 24 hours)
      /archive                             Read saved history instead of the live Security log
      /user TEXT   /path TEXT              Filters (wildcards allowed)
      /out FOLDER                          Where to write the report
      /open                                Open the report when done
  FileWitness.exe /status              Show audit configuration
  FileWitness.exe /selftest            End-to-end check on this server (creates and removes a temp folder)
  FileWitness.exe /demo                Open the window with sample data (no admin rights, no changes)
");
        }

        private static string Arg(string[] args, string name)
        {
            for (int i = 0; i < args.Length - 1; i++)
                if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase)) return args[i + 1];
            return null;
        }

        private static bool Has(string[] args, string name)
        {
            return args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
        }

        [STAThread]
        public static int Main(string[] args)
        {
            args = Util.FixArgs(args);   // a path ending in \ before a closing quote would otherwise swallow the next options
            bool cli = Has(args, "/collect") || Has(args, "/report") || Has(args, "/status") || Has(args, "/selftest") || Has(args, "/?") || Has(args, "/help");
            if (cli) { try { AttachConsole(-1); } catch { } }

            if (Has(args, "/?") || Has(args, "/help")) { Usage(); return 0; }

            bool demo = Has(args, "/demo");
            if (!demo && !AppPaths.IsAdmin())
            {
                if (cli) { Console.Error.WriteLine("Run this from an elevated (Administrator) command prompt."); return 5; }
                if (Has(args, "/elevated"))
                {
                    // Already tried to elevate once (e.g. UAC is off and this account is not an administrator) - do not loop.
                    MessageBox.Show("FileWitness needs to run as an administrator. Sign in with an administrator account and try again.",
                        "FileWitness", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 5;
                }
                try
                {
                    Process.Start(new ProcessStartInfo(AppPaths.CurrentExe, string.Join(" ", args.Concat(new[] { "/elevated" }).Select(a => "\"" + a + "\"")))
                    { UseShellExecute = true, Verb = "runas" });
                }
                catch (Win32Exception)
                {
                    MessageBox.Show("FileWitness needs administrator rights to read the Security log and configure auditing.",
                        "FileWitness", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                return 0;
            }

            if (!demo && !Has(args, "/collect")) AppPaths.SecureDataDir(null);   // the collector secures it itself, with logging

            try
            {
                if (Has(args, "/collect")) return RunCollect();
                if (Has(args, "/status")) { Console.WriteLine(AuditSetup.Status(AppPaths.LoadFolders())); return 0; }
                if (Has(args, "/selftest")) return SelfTest.Run(Console.WriteLine).Ok ? 0 : 1;
                if (Has(args, "/report")) return RunCliReport(args);
            }
            catch (Exception ex) { Console.Error.WriteLine("ERROR: " + ex.Message); return 1; }

            try { if (Environment.OSVersion.Platform == PlatformID.Win32NT && Environment.OSVersion.Version.Major >= 6) SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) => ReportCrash(e.Exception);
            AppDomain.CurrentDomain.UnhandledException += (s, e) => ReportCrash(e.ExceptionObject as Exception);
            try { using (var g = System.Drawing.Graphics.FromHwnd(IntPtr.Zero)) Theme.Scale = Math.Max(1f, g.DpiX / 96f); } catch { }
            Application.Run(new MainForm(demo));
            return 0;
        }

        public static void ReportCrash(Exception ex)
        {
            if (ex == null) return;
            string file = Path.Combine(Path.GetTempPath(), "FileWitness-error.log");
            try { File.AppendAllText(file, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + ex + Environment.NewLine + Environment.NewLine); } catch { }
            try
            {
                MessageBox.Show("Something went wrong:\n\n" + ex.Message + "\n\nDetails were saved to " + file + ". The program will keep running.",
                    "FileWitness", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch { }
        }

        private static int RunCollect()
        {
            Directory.CreateDirectory(AppPaths.DataDir);
            Action<string> log = s =>
            {
                Console.WriteLine(s);
                try { File.AppendAllText(AppPaths.CollectorLog, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + s + Environment.NewLine); } catch { }
            };
            try
            {
                var fi = new FileInfo(AppPaths.CollectorLog);
                if (fi.Exists && fi.Length > 5 * 1024 * 1024) fi.Delete();
                Collector.Run(365, log);
                return 0;
            }
            catch (Exception ex) { log("ERROR: " + ex); return 1; }
        }

        private static int RunCliReport(string[] args)
        {
            var req = new ReportRequest { To = DateTime.Now };
            int n;
            if (int.TryParse(Arg(args, "/days"), out n)) req.From = req.To.AddDays(-n);
            else if (int.TryParse(Arg(args, "/hours"), out n)) req.From = req.To.AddHours(-n);
            else req.From = req.To.AddHours(-24);
            req.FromArchive = Has(args, "/archive");
            req.Options.UserFilter = Arg(args, "/user");
            req.Options.PathFilter = Arg(args, "/path");
            if (Arg(args, "/out") != null) req.OutputFolder = Arg(args, "/out");
            string html = ReportRunner.Run(req, Console.WriteLine);
            if (Has(args, "/open")) Browser.Open(html);
            return 0;
        }
    }
}
