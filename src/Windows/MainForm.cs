using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace FileWitness
{
    public class MainForm : Form
    {
        private readonly bool _demo;
        private Panel _content;
        private readonly Dictionary<string, Control> _views = new Dictionary<string, Control>();
        private readonly List<Pill> _nav = new List<Pill>();
        private Label _subtitle, _statusLabel;
        private ProgressBar _progress;
        private Card _logCard;
        private TextBox _log;
        private readonly List<Control> _busyDisable = new List<Control>();
        private int _busyCount;
        private readonly List<string> _running = new List<string>();
        private bool _statusLoading;

        // dashboard
        private readonly List<Pill> _periodPills = new List<Pill>();
        private int _periodHours = 24;
        private List<ActivityRow> _dashRows = new List<ActivityRow>();
        private DateTime _dashFrom, _dashTo;
        private string _dashSource = "";
        private string _filterUser, _filterPath;
        private readonly HashSet<string> _hiddenActions = new HashSet<string>();
        private readonly Dictionary<string, KpiTile> _kpi = new Dictionary<string, KpiTile>();
        private FlowLayoutPanel _chipFlow, _filterFlow;
        private TimelineChart _timeline;
        private Card _timelineCard, _gridCard;
        private BarList _topUsers, _topFiles;
        private ActivityGrid _grid;

        // reports
        private readonly List<Pill> _rangePills = new List<Pill>();
        private int _rangeIndex = 2;
        private DateTimePicker _from, _to;
        private Pill _srcLive, _srcArchive;
        private TextBox _userFilter, _pathFilter;
        private CheckBox _inclFolders, _inclNoise;
        private ListBox _recentReports;
        private Label _logAge, _noReports, _noiseHint;

        // setup
        private FolderList _folders;
        private CheckBox _auditReads, _auditFailures, _installCollector;
        private NumericUpDown _logSize;

        // status
        private StatusList _statusList;

        public MainForm(bool demo)
        {
            _demo = demo;
            AutoScaleMode = AutoScaleMode.None;
            Font = Theme.F(9f);
            BackColor = Theme.Bg;
            Text = "FileWitness - " + Environment.MachineName + (demo ? "  (demo data)" : "");
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(Theme.Px(1280), Theme.Px(860));
            MinimumSize = new Size(Theme.Px(1100), Theme.Px(720));
            try { Icon = Icon.ExtractAssociatedIcon(AppPaths.CurrentExe); } catch { }

            BuildShell();
            _views["Dashboard"] = BuildDashboard();
            _views["Reports"] = BuildReports();
            _views["Setup"] = BuildSetup();
            _views["Status"] = BuildStatus();
            foreach (var v in _views.Values) { v.Dock = DockStyle.Fill; v.Visible = false; _content.Controls.Add(v); }

            Load += (s, e) => OnLoaded();
        }

        // =================================================================== shell
        private void BuildShell()
        {
            var header = new Panel { Dock = DockStyle.Top, Height = Theme.Px(66), BackColor = Theme.Header };
            var title = new Label { Text = "FileWitness", ForeColor = Color.White, Font = Theme.Semibold(15f), AutoSize = true, Location = new Point(Theme.Px(22), Theme.Px(9)), BackColor = Theme.Header };
            _subtitle = new Label { Text = Environment.MachineName, ForeColor = Theme.HeaderMuted, Font = Theme.F(8.5f), AutoSize = true, Location = new Point(Theme.Px(24), Theme.Px(40)), BackColor = Theme.Header };
            header.Controls.Add(title);
            header.Controls.Add(_subtitle);

            var nav = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, BackColor = Theme.Header, Padding = new Padding(0, Theme.Px(17), Theme.Px(18), 0) };
            foreach (var name in new[] { "Dashboard", "Reports", "Setup", "Status" })
            {
                var p = new Pill(name) { OnDark = true };
                p.Width += Theme.Px(10);
                p.Click += (s, e) => ShowView(((Pill)s).Text);
                _nav.Add(p);
                nav.Controls.Add(p);
            }
            header.Controls.Add(nav);

            var status = new Panel { Dock = DockStyle.Bottom, Height = Theme.Px(30), BackColor = Color.White };
            status.Paint += (s, e) => { using (var pen = new Pen(Theme.Line)) e.Graphics.DrawLine(pen, 0, 0, status.Width, 0); };
            _statusLabel = new Label { Text = "Ready", AutoSize = false, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Theme.Muted, Padding = new Padding(Theme.Px(16), 0, 0, 0) };
            _progress = new ProgressBar { Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 30, Width = Theme.Px(160), Dock = DockStyle.Right, Visible = false };
            var logToggle = new Label { Text = "Show / hide log", AutoSize = false, Width = Theme.Px(150), Dock = DockStyle.Right, TextAlign = ContentAlignment.MiddleRight, ForeColor = Theme.Accent, Cursor = Cursors.Hand, Padding = new Padding(0, 0, Theme.Px(16), 0) };
            logToggle.Click += (s, e) => _logCard.Visible = !_logCard.Visible;
            var brand = new Label { Text = "FileWitness " + Program.Version + "  |  Built by " + Program.Company, AutoSize = false, AutoEllipsis = true, Width = Theme.Px(360), Dock = DockStyle.Right, TextAlign = ContentAlignment.MiddleRight, ForeColor = Theme.Muted, Padding = new Padding(0, 0, Theme.Px(14), 0) };
            status.Controls.Add(_statusLabel);
            status.Controls.Add(logToggle);
            status.Controls.Add(brand);
            status.Controls.Add(_progress);

            var body = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg, Padding = new Padding(Theme.Px(14), Theme.Px(10), Theme.Px(14), Theme.Px(6)) };
            _content = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            _logCard = new Card { Title = "Activity log", Dock = DockStyle.Bottom, Height = Theme.Px(150) };
            _log = new TextBox { Multiline = true, ReadOnly = true, BorderStyle = BorderStyle.None, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f), BackColor = Color.White, ForeColor = Theme.Ink };
            _logCard.Controls.Add(_log);
            body.Controls.Add(_content);
            body.Controls.Add(_logCard);

            Controls.Add(body);
            if (_demo)
            {
                var banner = new Label
                {
                    Text = "DEMO MODE  -  showing sample data. Nothing is read from or changed on this server.",
                    Dock = DockStyle.Top, Height = Theme.Px(28), TextAlign = ContentAlignment.MiddleCenter,
                    BackColor = Color.FromArgb(255, 244, 222), ForeColor = Color.FromArgb(138, 82, 0), Font = Theme.Semibold(9f)
                };
                Controls.Add(banner);
            }
            Controls.Add(status);
            Controls.Add(header);
        }

        private void ShowView(string name)
        {
            foreach (var kv in _views) kv.Value.Visible = kv.Key == name;
            foreach (var p in _nav) { p.Selected = p.Text == name; p.Invalidate(); }
            _logCard.Visible = name == "Setup" || name == "Reports";
            if (name == "Status") RefreshStatus();
            if (name == "Reports") RefreshRecentReports();
        }

        // =================================================================== helpers
        private static TableLayoutPanel Grid(int cols, params float[] percents)
        {
            var t = new TableLayoutPanel { ColumnCount = cols, BackColor = Theme.Bg, Margin = new Padding(0), Padding = new Padding(0) };
            foreach (var p in percents) t.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, p));
            return t;
        }

        private static FlowLayoutPanel Flow(Color bg, params Control[] items)
        {
            var f = new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = true, BackColor = bg, Margin = new Padding(0) };
            f.Controls.AddRange(items);
            return f;
        }

        private static Label FieldLabel(string text)
        {
            return new Label { Text = text, AutoSize = true, ForeColor = Theme.Muted, Font = Theme.F(9f), Margin = new Padding(Theme.Px(2), Theme.Px(12), Theme.Px(8), Theme.Px(4)), BackColor = Theme.Panel };
        }

        private static Label Hint(string text, int maxWidth = 0)
        {
            var l = new Label { Text = text, AutoSize = true, ForeColor = Theme.Muted, Font = Theme.F(8.5f), Margin = new Padding(Theme.Px(6), Theme.Px(9), Theme.Px(3), Theme.Px(3)), BackColor = Theme.Panel };
            if (maxWidth > 0) l.MaximumSize = new Size(Theme.Px(maxWidth), 0);
            return l;
        }

        private static TextBox Input(int width)
        {
            return new TextBox { Width = Theme.Px(width), BorderStyle = BorderStyle.FixedSingle, Font = Theme.F(10f), Margin = new Padding(Theme.Px(3), Theme.Px(6), Theme.Px(3), Theme.Px(6)) };
        }

        private static CheckBox Check(string text, bool on)
        {
            return new CheckBox { Text = text, Checked = on, AutoSize = true, Font = Theme.F(9.5f), ForeColor = Theme.Ink, BackColor = Theme.Panel, Margin = new Padding(Theme.Px(2), Theme.Px(6), Theme.Px(16), Theme.Px(6)) };
        }

        private FlatBtn Btn(string text, bool primary, EventHandler click, bool disableWhenBusy = true)
        {
            var b = new FlatBtn(text, primary);
            b.Click += click;
            if (disableWhenBusy) _busyDisable.Add(b);
            return b;
        }

        private static void SelectOne(List<Pill> group, Pill sel)
        {
            foreach (var p in group) { p.Selected = p == sel; p.Invalidate(); }
        }

        // =================================================================== dashboard
        private Control BuildDashboard()
        {
            var root = Grid(1, 100);
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, Theme.Px(48)));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, Theme.Px(92)));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, Theme.Px(270)));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowCount = 4;

            // toolbar
            var bar = Grid(2, 60, 40);
            bar.Dock = DockStyle.Fill;
            var left = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false, BackColor = Theme.Bg, Padding = new Padding(Theme.Px(4), Theme.Px(6), 0, 0) };
            left.Controls.Add(new Label { Text = "Overview", Font = Theme.Semibold(13f), ForeColor = Theme.Ink, AutoSize = true, Margin = new Padding(Theme.Px(2), Theme.Px(3), Theme.Px(14), 0) });
            foreach (var spec in new[] { new object[] { "Last 24 hours", 24 }, new object[] { "Last 7 days", 168 }, new object[] { "Last 30 days", 720 } })
            {
                var p = new Pill((string)spec[0]) { Selected = (int)spec[1] == 24, Tag = spec[1] };
                p.Click += (s, e) => { var pp = (Pill)s; SelectOne(_periodPills, pp); _periodHours = (int)pp.Tag; LoadDashboard(); };
                _periodPills.Add(p);
                left.Controls.Add(p);
            }
            _filterFlow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, BackColor = Theme.Bg, Margin = new Padding(Theme.Px(10), 0, 0, 0) };
            left.Controls.Add(_filterFlow);
            var right = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft, WrapContents = false, BackColor = Theme.Bg, Padding = new Padding(0, Theme.Px(4), 0, 0) };
            right.Controls.Add(Btn("Open full report", true, (s, e) => OpenDashboardReport()));
            right.Controls.Add(Btn("Refresh", false, (s, e) => LoadDashboard()));
            bar.Controls.Add(left, 0, 0);
            bar.Controls.Add(right, 1, 0);
            root.Controls.Add(bar, 0, 0);

            // KPI tiles
            var kpis = Grid(8, 12.5f, 12.5f, 12.5f, 12.5f, 12.5f, 12.5f, 12.5f, 12.5f);
            kpis.Dock = DockStyle.Fill;
            var defs = new[] {
                new[] { "Activities", "", "" }, new[] { "Users", "", "" }, new[] { "Files / folders", "", "" },
                new[] { "Modified", Actions.Modified, Actions.Modified }, new[] { "Deleted", Actions.Deleted, Actions.Deleted },
                new[] { "Moved / renamed", Actions.MovedRenamed, Actions.MovedRenamed }, new[] { "Permission changes", Actions.PermissionsChanged, Actions.PermissionsChanged },
                new[] { "Access denied", Actions.AccessDenied, Actions.AccessDenied } };
            for (int i = 0; i < defs.Length; i++)
            {
                var d = defs[i];
                var t = new KpiTile { Label = d[0], Dock = DockStyle.Fill, BarColor = d[1].Length > 0 ? Theme.ActionColor(d[1]) : Theme.Line, FilterAction = d[2].Length > 0 ? d[2] : null };
                t.Margin = new Padding(i == 0 ? 0 : Theme.Px(5), Theme.Px(4), i == defs.Length - 1 ? 0 : Theme.Px(5), Theme.Px(6));
                if (t.FilterAction != null) t.Click += (s, e) => OnlyAction(((KpiTile)s).FilterAction);
                _kpi[d[0]] = t;
                kpis.Controls.Add(t, i, 0);
            }
            root.Controls.Add(kpis, 0, 1);

            // charts row
            var charts = Grid(3, 50, 25, 25);
            charts.Dock = DockStyle.Fill;
            _timelineCard = new Card { Title = "Activity over time", Caption = "per hour", Dock = DockStyle.Fill, Margin = new Padding(0, Theme.Px(6), Theme.Px(6), Theme.Px(6)) };
            _timeline = new TimelineChart { Dock = DockStyle.Fill };
            _timelineCard.Controls.Add(_timeline);
            var usersCard = new Card { Title = "Most active users", Caption = "click to filter", Dock = DockStyle.Fill, Margin = new Padding(Theme.Px(6), Theme.Px(6), Theme.Px(6), Theme.Px(6)) };
            _topUsers = new BarList { Dock = DockStyle.Fill };
            _topUsers.ItemClicked += k => { _filterUser = k; ApplyDashboard(); };
            usersCard.Controls.Add(_topUsers);
            var filesCard = new Card { Title = "Most touched files", Caption = "click for history", Dock = DockStyle.Fill, Margin = new Padding(Theme.Px(6), Theme.Px(6), 0, Theme.Px(6)) };
            _topFiles = new BarList { Dock = DockStyle.Fill };
            _topFiles.ItemClicked += k => { _filterPath = k; ApplyDashboard(); };
            filesCard.Controls.Add(_topFiles);
            charts.Controls.Add(_timelineCard, 0, 0);
            charts.Controls.Add(usersCard, 1, 0);
            charts.Controls.Add(filesCard, 2, 0);
            root.Controls.Add(charts, 0, 2);

            // activity table
            _gridCard = new Card { Title = "Activity", Dock = DockStyle.Fill, Margin = new Padding(0, Theme.Px(6), 0, 0) };
            _chipFlow = new FlowLayoutPanel { Dock = DockStyle.Top, Height = Theme.Px(40), BackColor = Theme.Panel, WrapContents = true };
            _chipFlow.Resize += (s, e) => FitChips();
            _grid = new ActivityGrid { Dock = DockStyle.Fill };
            _grid.UserClicked += u => { _filterUser = u; ApplyDashboard(); };
            _grid.PathClicked += p => { _filterPath = p; ApplyDashboard(); };
            _gridCard.Controls.Add(_grid);
            _gridCard.Controls.Add(new Panel { Dock = DockStyle.Top, Height = Theme.Px(6), BackColor = Theme.Panel });
            _gridCard.Controls.Add(_chipFlow);
            root.Controls.Add(_gridCard, 0, 3);
            return root;
        }

        private void OnlyAction(string action)
        {
            _hiddenActions.Clear();
            foreach (var a in Actions.All)
                if (a != action && !(action == Actions.PermissionsChanged && a == Actions.OwnerChanged)) _hiddenActions.Add(a);
            ApplyDashboard();
        }

        private int _loadGen;

        private void LoadDashboard()
        {
            int gen = ++_loadGen;
            _dashTo = DateTime.Now;
            _dashFrom = _dashTo.AddHours(-_periodHours);
            DateTime from = _dashFrom, to = _dashTo;
            List<ActivityRow> rows = null;
            string source = "";
            RunBusy("Loading activity", log =>
            {
                if (_demo) { rows = DemoData.Rows().Where(r => r.Time >= from && r.Time <= to).ToList(); source = "Demo data"; }
                else rows = DataSource.Load(from, to, new AuditOptions(), log, out source);
            }, () =>
            {
                if (gen != _loadGen) return;   // a newer load was started - ignore this result
                _dashRows = rows;
                _dashSource = source;
                ApplyDashboard();
                _statusLabel.Text = rows.Count.ToString("N0") + " activities  |  " + _dashFrom.ToString("g") + " to " + _dashTo.ToString("g") + "  |  source: " + source;
            });
        }

        private List<ActivityRow> DashFiltered(bool ignoreActions)
        {
            return _dashRows.Where(r =>
                (ignoreActions || !_hiddenActions.Contains(r.Action)) &&
                (_filterUser == null || r.User == _filterUser) &&
                (_filterPath == null || r.Path == _filterPath)).ToList();
        }

        private void ApplyDashboard()
        {
            var f = DashFiltered(false);
            var by = f.GroupBy(r => r.Action).ToDictionary(g => g.Key, g => g.Count());
            Func<string, int> n = a => { int c; return by.TryGetValue(a, out c) ? c : 0; };
            _kpi["Activities"].Value = f.Count.ToString("N0");
            _kpi["Users"].Value = f.Select(r => r.User).Distinct().Count().ToString("N0");
            _kpi["Files / folders"].Value = f.Select(r => r.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count().ToString("N0");
            _kpi["Modified"].Value = n(Actions.Modified).ToString("N0");
            _kpi["Deleted"].Value = n(Actions.Deleted).ToString("N0");
            _kpi["Moved / renamed"].Value = n(Actions.MovedRenamed).ToString("N0");
            _kpi["Permission changes"].Value = (n(Actions.PermissionsChanged) + n(Actions.OwnerChanged)).ToString("N0");
            _kpi["Access denied"].Value = n(Actions.AccessDenied).ToString("N0");

            _timeline.SetData(f, _dashFrom, _dashTo);
            _timelineCard.Caption = _timeline.BucketLabel;
            _topUsers.SetItems(f.GroupBy(r => r.User).Select(g => new BarList.Item { Key = g.Key, Label = Util.Leaf(g.Key), Count = g.Count() }).OrderByDescending(x => x.Count).Take(8));
            _topFiles.SetItems(f.GroupBy(r => r.Path, StringComparer.OrdinalIgnoreCase).Select(g => new BarList.Item { Key = g.Key, Label = Util.Leaf(g.Key), Count = g.Count() }).OrderByDescending(x => x.Count).Take(8));

            // action chips (counts ignore the action toggles, like the report)
            var all = DashFiltered(true).GroupBy(r => r.Action).ToDictionary(g => g.Key, g => g.Count());
            _chipFlow.SuspendLayout();
            ClearAndDispose(_chipFlow);
            foreach (var a in Actions.All.Where(all.ContainsKey))
            {
                var chip = new Pill(a + "  " + all[a].ToString("N0")) { Dot = Theme.ActionColor(a), Tag = a };
                chip.AutoSizePill();
                chip.Dimmed = _hiddenActions.Contains(a);
                chip.Selected = false;
                chip.Click += (s, e) => { var k = (string)((Pill)s).Tag; if (!_hiddenActions.Remove(k)) _hiddenActions.Add(k); ApplyDashboard(); };
                _chipFlow.Controls.Add(chip);
            }
            var allChip = new Pill("All");
            allChip.Click += (s, e) => { _hiddenActions.Clear(); ApplyDashboard(); };
            _chipFlow.Controls.Add(allChip);
            _chipFlow.ResumeLayout();
            FitChips();

            // active filters
            ClearAndDispose(_filterFlow);
            if (_filterUser != null) _filterFlow.Controls.Add(FilterPill("User: " + _filterUser, () => _filterUser = null));
            if (_filterPath != null) _filterFlow.Controls.Add(FilterPill("File: " + Util.Leaf(_filterPath), () => _filterPath = null));

            var sorted = f.OrderByDescending(r => r.Time).Take(5000).ToList();
            _grid.SetRows(sorted);
            _gridCard.Caption = f.Count.ToString("N0") + " rows, newest first" + (f.Count > 5000 ? " (showing 5,000 - open the full report for all)" : "") + "   |   click a user or file to filter";
        }

        private static void ClearAndDispose(Control parent)
        {
            var old = parent.Controls.Cast<Control>().ToList();
            parent.Controls.Clear();
            foreach (var c in old) c.Dispose();   // Controls.Clear() alone leaks window handles
        }

        private void FitChips()
        {
            int h = Math.Max(Theme.Px(40), _chipFlow.GetPreferredSize(new Size(Math.Max(1, _chipFlow.Width), 0)).Height);
            if (_chipFlow.Height != h) _chipFlow.Height = h;
        }

        private Pill FilterPill(string text, Action clear)
        {
            var p = new Pill(text + "   x") { Selected = true };
            p.AutoSizePill();
            p.Click += (s, e) => { clear(); ApplyDashboard(); };
            return p;
        }

        private void OpenDashboardReport()
        {
            var req = new ReportRequest { From = _dashFrom, To = _dashTo, PreloadedRows = DashFiltered(true), SourceLabel = _dashSource };
            if (_filterUser != null) req.Options.UserFilter = _filterUser;
            if (_filterPath != null) req.Options.PathFilter = _filterPath;
            if (_demo) req.OutputFolder = Path.Combine(Path.GetTempPath(), "FileWitness-demo");
            string html = null;
            RunBusy("Creating report", log => html = ReportRunner.Run(req, log), () => OpenFile(html));
        }

        // =================================================================== reports
        private Control BuildReports()
        {
            var root = Grid(2, 62, 38);
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowCount = 1;

            var card = new Card { Title = "Create a report", Caption = "opens in your browser", Dock = DockStyle.Fill, Margin = new Padding(0, 0, Theme.Px(6), Theme.Px(8)) };
            var form = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, BackColor = Theme.Panel, AutoScroll = true };
            form.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, Theme.Px(120)));
            form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            Action<string, Control> row = (label, c) =>
            {
                int r = form.RowCount++;
                form.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                form.Controls.Add(FieldLabel(label), 0, r);
                form.Controls.Add(c, 1, r);
            };

            var ranges = Flow(Theme.Panel);
            foreach (var t in new[] { "1 hour", "8 hours", "24 hours", "7 days", "30 days", "Custom" })
            {
                var p = new Pill(t) { Tag = _rangePills.Count, Selected = _rangePills.Count == 2 };
                p.Click += (s, e) => { var pp = (Pill)s; SelectOne(_rangePills, pp); _rangeIndex = (int)pp.Tag; UpdateRange(); };
                _rangePills.Add(p);
                ranges.Controls.Add(p);
            }
            row("Time range", ranges);

            _from = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd  HH:mm", Width = Theme.Px(170), Font = Theme.F(9.5f) };
            _to = new DateTimePicker { Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd  HH:mm", Width = Theme.Px(170), Font = Theme.F(9.5f) };
            row("From / to", Flow(Theme.Panel, _from, new Label { Text = "to", AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(Theme.Px(8), Theme.Px(7), Theme.Px(8), 0) }, _to));

            _srcLive = new Pill("Security log (recent)") { Selected = true };
            _srcArchive = new Pill("Saved history");
            var srcGroup = new List<Pill> { _srcLive, _srcArchive };
            _srcLive.Click += (s, e) => { SelectOne(srcGroup, _srcLive); UpdateSourceOptions(); };
            _srcArchive.Click += (s, e) => { SelectOne(srcGroup, _srcArchive); UpdateSourceOptions(); };
            _logAge = Hint("", 360);
            row("Read from", Flow(Theme.Panel, _srcLive, _srcArchive, _logAge));

            _userFilter = Input(300);
            row("User", Flow(Theme.Panel, _userFilter, Hint("optional, e.g. jdoe")));

            _pathFilter = Input(330);
            var browse = Btn("Browse...", false, (s, e) => { var p = PickFolder(); if (p != null) _pathFilter.Text = p; }, false);
            row("Folder or file", Flow(Theme.Panel, _pathFilter, browse));

            _inclFolders = Check("Include folder browsing", false);
            _inclNoise = Check("Include temp files and system accounts", false);
            _noiseHint = Hint("Saved history doesn't keep temp files or system accounts.", 300);
            _noiseHint.Visible = false;
            row("Options", Flow(Theme.Panel, _inclFolders, _inclNoise, _noiseHint));

            var buttons = Flow(Theme.Panel, Btn("Generate report", true, (s, e) => GenerateReport()), Btn("Open reports folder", false, (s, e) => OpenFolder(ReportsFolder()), false));
            buttons.Margin = new Padding(0, Theme.Px(16), 0, 0);
            row("", buttons);
            card.Controls.Add(form);

            var recent = new Card { Title = "Recent reports", Caption = "double-click to open", Dock = DockStyle.Fill, Margin = new Padding(Theme.Px(6), 0, 0, Theme.Px(8)) };
            _recentReports = new ListBox { Dock = DockStyle.Fill, BorderStyle = BorderStyle.None, DrawMode = DrawMode.OwnerDrawFixed, ItemHeight = Theme.Px(44), IntegralHeight = false };
            _recentReports.DrawItem += DrawReportItem;
            _recentReports.DoubleClick += (s, e) => { var fi = _recentReports.SelectedItem as FileInfo; if (fi != null) OpenFile(fi.FullName); };
            _noReports = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, ForeColor = Theme.Muted, BackColor = Theme.Panel, Font = Theme.F(9.5f),
                Text = "No reports yet.\n\nReports you create appear here." };
            recent.Controls.Add(_recentReports);
            recent.Controls.Add(_noReports);

            root.Controls.Add(card, 0, 0);
            root.Controls.Add(recent, 1, 0);
            UpdateRange();
            return root;
        }

        private void UpdateSourceOptions()
        {
            bool archive = _srcArchive.Selected;
            _inclNoise.Enabled = !archive;
            if (archive) _inclNoise.Checked = false;
            _noiseHint.Visible = archive;
        }

        private void DrawReportItem(object sender, DrawItemEventArgs e)
        {
            if (e.Index < 0) return;
            var fi = (FileInfo)_recentReports.Items[e.Index];
            bool sel = (e.State & DrawItemState.Selected) != 0;
            using (var b = new SolidBrush(sel ? Theme.AccentSoft : Theme.Panel)) e.Graphics.FillRectangle(b, e.Bounds);
            var top = new Rectangle(e.Bounds.X + Theme.Px(6), e.Bounds.Y + Theme.Px(4), e.Bounds.Width - Theme.Px(10), Theme.Px(20));
            var bottom = new Rectangle(top.X, top.Bottom, top.Width, Theme.Px(18));
            using (var f = Theme.Semibold(9f)) Theme.DrawText(e.Graphics, fi.Name, f, Theme.Ink, top, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            using (var f = Theme.F(8.5f)) Theme.DrawText(e.Graphics, fi.LastWriteTime.ToString("g") + "   |   " + (fi.Length / 1024.0).ToString("N0") + " KB", f, Theme.Muted, bottom, TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
            using (var pen = new Pen(Theme.LineSoft)) e.Graphics.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
        }

        private string ReportsFolder() { return _demo ? Path.Combine(Path.GetTempPath(), "FileWitness-demo") : AppPaths.ReportsDir; }

        private void RefreshRecentReports()
        {
            _recentReports.Items.Clear();
            try
            {
                var dir = new DirectoryInfo(ReportsFolder());
                if (dir.Exists) foreach (var fi in dir.GetFiles("*.html").OrderByDescending(x => x.LastWriteTime).Take(30)) _recentReports.Items.Add(fi);
            }
            catch { }
            _noReports.Visible = _recentReports.Items.Count == 0;
            if (_noReports.Visible) _noReports.BringToFront(); else _recentReports.BringToFront();
        }

        private void UpdateRange()
        {
            bool custom = _rangeIndex == 5;
            _from.Enabled = _to.Enabled = custom;
            if (!custom) { var r = GetRange(); _from.Value = r.Item1; _to.Value = r.Item2; }
        }

        private Tuple<DateTime, DateTime> GetRange()
        {
            var now = DateTime.Now;
            switch (_rangeIndex)
            {
                case 0: return Tuple.Create(now.AddHours(-1), now);
                case 1: return Tuple.Create(now.AddHours(-8), now);
                case 2: return Tuple.Create(now.AddHours(-24), now);
                case 3: return Tuple.Create(now.AddDays(-7), now);
                case 4: return Tuple.Create(now.AddDays(-30), now);
                default: return Tuple.Create(_from.Value, _to.Value);
            }
        }

        private void GenerateReport()
        {
            var range = GetRange();
            if (range.Item2 <= range.Item1) { MessageBox.Show(this, "'To' must be after 'From'.", "Report"); return; }
            var req = new ReportRequest { From = range.Item1, To = range.Item2, FromArchive = _srcArchive.Selected };
            req.Options.UserFilter = _userFilter.Text;
            req.Options.PathFilter = _pathFilter.Text;
            req.Options.IncludeFolderBrowse = _inclFolders.Checked;
            req.Options.IncludeNoise = _inclNoise.Checked;
            if (_demo) { req.PreloadedRows = Activity.Filter(DemoData.Rows(), req.Options); req.SourceLabel = "Demo data"; req.OutputFolder = ReportsFolder(); }
            string html = null;
            RunBusy("Generating report", log => html = ReportRunner.Run(req, log), () => { RefreshRecentReports(); OpenFile(html); });
        }

        // =================================================================== setup
        private Control BuildSetup()
        {
            var root = Grid(2, 58, 42);
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowCount = 1;

            var foldersCard = new Card { Title = "Folders to audit", Caption = "everything inside them is covered", Dock = DockStyle.Fill, Margin = new Padding(0, 0, Theme.Px(6), Theme.Px(8)) };
            _folders = new FolderList { Dock = DockStyle.Fill, BackColor = Color.White };
            var fbar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = Theme.Px(54), BackColor = Theme.Panel, Padding = new Padding(0, Theme.Px(8), 0, 0) };
            fbar.Controls.Add(Btn("Add folder...", false, (s, e) =>
            {
                var p = PickFolder();
                if (p != null && !_folders.Items.Cast<string>().Any(x => string.Equals(x, p, StringComparison.OrdinalIgnoreCase))) _folders.Items.Add(p);
            }));
            fbar.Controls.Add(Btn("Remove from list", false, (s, e) =>
            {
                foreach (var x in _folders.SelectedItems.Cast<string>().Where(x => !_folders.Audited.Contains(x)).ToList()) _folders.Items.Remove(x);
            }));
            fbar.Controls.Add(Hint("Audited folders are removed with 'Remove auditing' on the right."));
            var intro = new Label
            {
                Dock = DockStyle.Top, Height = Theme.Px(44), ForeColor = Theme.Muted, BackColor = Theme.Panel, Font = Theme.F(9f),
                Text = "Add the shared folders you want to watch, then click Enable auditing. Windows starts recording activity from that moment."
            };
            var listBorder = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Line, Padding = new Padding(1) };
            listBorder.Controls.Add(_folders);
            foldersCard.Controls.Add(listBorder);
            foldersCard.Controls.Add(intro);
            foldersCard.Controls.Add(fbar);

            var optCard = new Card { Title = "What to track", Dock = DockStyle.Fill, Margin = new Padding(Theme.Px(6), 0, 0, Theme.Px(8)) };
            var opts = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, BackColor = Theme.Panel, AutoScroll = true };
            _auditReads = Check("Who opens files", true);
            _auditFailures = Check("Access-denied attempts", false);
            _installCollector = Check("Keep history (hourly task saves events)", true);
            opts.Controls.Add(_auditReads);
            opts.Controls.Add(Hint("Turn off for much less Security-log volume; edits, deletes and permission changes are still tracked.", 380));
            opts.Controls.Add(_auditFailures);
            opts.Controls.Add(_installCollector);
            opts.Controls.Add(Hint("Saves events every hour so you keep months of history after the Security log rolls over.", 380));
            _logSize = new NumericUpDown { Minimum = 512, Maximum = 65536, Increment = 512, Value = 4096, Width = Theme.Px(90), ThousandsSeparator = true, Font = Theme.F(9.5f), Margin = new Padding(Theme.Px(3), Theme.Px(6), Theme.Px(3), Theme.Px(3)) };
            opts.Controls.Add(Flow(Theme.Panel, new Label { Text = "Security log size", AutoSize = true, ForeColor = Theme.Ink, Font = Theme.F(9.5f), Margin = new Padding(Theme.Px(2), Theme.Px(9), Theme.Px(8), 0) }, _logSize, Hint("MB")));

            var note = new Label
            {
                AutoSize = true, MaximumSize = new Size(Theme.Px(400), 0), Padding = new Padding(Theme.Px(10)), Margin = new Padding(Theme.Px(2), Theme.Px(14), Theme.Px(2), Theme.Px(10)),
                BackColor = Color.FromArgb(255, 248, 235), ForeColor = Color.FromArgb(122, 74, 0), Font = Theme.F(8.5f),
                Text = "Domain GPO? If a Group Policy sets Advanced Audit Policy on this server, also enable 'Audit File System' and 'Audit Logon' (Success) there, or it will switch them off again."
            };
            opts.Controls.Add(note);
            var enable = Btn("Enable auditing", true, (s, e) => EnableAuditing());
            enable.MinimumSize = new Size(Theme.Px(200), Theme.Px(36));
            opts.Controls.Add(enable);
            opts.Controls.Add(Btn("Remove auditing from selected folders", false, (s, e) => RemoveAuditing()));
            optCard.Controls.Add(opts);

            root.Controls.Add(foldersCard, 0, 0);
            root.Controls.Add(optCard, 1, 0);
            return root;
        }

        private void EnableAuditing()
        {
            var folders = _folders.Items.Cast<string>().ToList();
            if (folders.Count == 0) { MessageBox.Show(this, "Add at least one folder first.", "Enable auditing"); return; }
            var opt = new SetupOptions
            {
                Folders = folders, AuditReads = _auditReads.Checked, AuditFailures = _auditFailures.Checked,
                LogSizeMB = (int)_logSize.Value, InstallCollector = _installCollector.Checked
            };
            if (_demo)
            {
                Log("Demo mode - no changes made. On a real server this would enable auditing on: " + string.Join(", ", folders));
                foreach (var f in folders) _folders.Audited.Add(f);
                _folders.Invalidate();
                return;
            }
            RunBusy("Enabling auditing", log => AuditSetup.Enable(opt, log), () =>
            {
                foreach (var f in folders) _folders.Audited.Add(f);
                _folders.Invalidate();
                UpdateSubtitle();
                MessageBox.Show(this, "Auditing is on. New activity in these folders is now being recorded.\n\nOpen the Dashboard any time to see who did what.",
                    "Enable auditing", MessageBoxButtons.OK, MessageBoxIcon.Information);
            });
        }

        private void RemoveAuditing()
        {
            var sel = _folders.SelectedItems.Cast<string>().ToList();
            if (sel.Count == 0) { MessageBox.Show(this, "Select the folder(s) to stop auditing.", "Remove auditing"); return; }
            bool last = sel.Count == _folders.Items.Count;
            if (MessageBox.Show(this, "Stop auditing:\n\n" + string.Join("\n", sel) + (last ? "\n\nThe hourly history task will also be removed." : ""),
                "Remove auditing", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
            if (_demo) { Log("Demo mode - no changes made."); return; }
            RunBusy("Removing auditing", log => AuditSetup.Remove(sel, last, log), () =>
            {
                foreach (var x in sel) { _folders.Items.Remove(x); _folders.Audited.Remove(x); }
                UpdateSubtitle();
            });
        }

        // =================================================================== status
        private Control BuildStatus()
        {
            var card = new Card { Title = "Audit health", Caption = Environment.MachineName, Dock = DockStyle.Fill, Margin = new Padding(0, 0, 0, Theme.Px(8)) };
            _statusList = new StatusList { Dock = DockStyle.Fill };
            var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = Theme.Px(54), BackColor = Theme.Panel, Padding = new Padding(0, Theme.Px(8), 0, 0) };
            bar.Controls.Add(Btn("Refresh", false, (s, e) => RefreshStatus()));
            bar.Controls.Add(Btn("Open data folder", false, (s, e) => OpenFolder(AppPaths.DataDir), false));
            bar.Controls.Add(Btn("Run self-test", true, (s, e) => RunSelfTest()));
            bar.Controls.Add(Hint("Creates a temporary folder, performs real file actions and checks that each one is detected."));
            card.Controls.Add(_statusList);
            card.Controls.Add(bar);
            return card;
        }

        private void RefreshStatus()
        {
            if (_statusLoading) return;
            _statusLoading = true;
            var folders = _folders.Items.Cast<string>().ToList();
            List<StatusEntry> entries = null;
            RunBusy("Checking status", log =>
            {
                if (_demo)
                {
                    entries = new List<StatusEntry> {
                        new StatusEntry(0, "Audit policy: File System", "File System: Success"),
                        new StatusEntry(0, "Audit policy: Logon", "Logon: Success and Failure"),
                        new StatusEntry(0, "Security log", "4,096 MB maximum, 1,214 MB used, 2,481,330 events, goes back to " + DateTime.Now.AddDays(-9).ToString("g")),
                        new StatusEntry(0, "History collector", "Installed - last run " + DateTime.Now.AddMinutes(-23).ToString("g") + ", result 0, next run " + DateTime.Now.AddMinutes(37).ToString("g")) };
                    foreach (var f in folders) entries.Add(new StatusEntry(0, f, "ReadData, WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership [Success]"));
                }
                else
                {
                    try { entries = StatusCheck.Run(folders); }
                    catch { _statusLoading = false; throw; }
                }
            }, () =>
            {
                _statusLoading = false;
                _statusList.SetItems(entries.Select(x => new StatusList.Item { Dot = x.Level == 0 ? Theme.Ok : x.Level == 1 ? Theme.Warn : Theme.Bad, Title = x.Title, Detail = x.Detail }));
            });
        }

        private void RunSelfTest()
        {
            if (_demo) { Log("Demo mode - the self-test runs only on a real server."); _logCard.Visible = true; return; }
            _logCard.Visible = true;
            SelfTest.Result result = null;
            RunBusy("Running self-test", log => result = SelfTest.Run(log), () =>
            {
                MessageBox.Show(this, result.Ok
                    ? "Self-test passed (" + result.Passed + " checks" + (result.Warnings > 0 ? ", " + result.Warnings + " warning(s)" : "") + ").\n\nSee the activity log for details."
                    : "Self-test found " + result.Failed + " problem(s). See the activity log for details.",
                    "Self-test", MessageBoxButtons.OK, result.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                RefreshStatus();
            });
        }

        // =================================================================== common
        private void OnLoaded()
        {
            var saved = _demo ? DemoData.Folders.ToList() : AppPaths.LoadFolders();
            foreach (var f in saved) { _folders.Items.Add(f); _folders.Audited.Add(f); }
            UpdateSubtitle();
            if (_folders.Items.Count == 0)
            {
                ShowView("Setup");
                Log("Welcome. Add the shared folders to audit and click 'Enable auditing'.");
            }
            else
            {
                ShowView("Dashboard");
                LoadDashboard();
            }
            if (!_demo)
            {
                // Setup starts with what the server has now, not with the defaults
                var folders = saved.ToList();
                Task.Factory.StartNew(() => AuditSetup.ReadCurrent(folders)).ContinueWith(t =>
                {
                    if (t.IsFaulted || IsDisposed) return;
                    var c = t.Result;
                    _auditReads.Checked = c.AuditReads;
                    _auditFailures.Checked = c.AuditFailures;
                    _installCollector.Checked = c.InstallCollector || folders.Count == 0;
                    _logSize.Value = Math.Max(_logSize.Minimum, Math.Min(_logSize.Maximum, c.LogSizeMB));
                }, TaskScheduler.FromCurrentSynchronizationContext());
                Task.Factory.StartNew(() => SecurityLogReader.OldestEventTime()).ContinueWith(t =>
                {
                    var oldest = t.IsFaulted ? null : t.Result;
                    if (oldest.HasValue) _logAge.Text = "Security log goes back to " + oldest.Value.ToString("g");
                }, TaskScheduler.FromCurrentSynchronizationContext());
            }
            else _logAge.Text = "Security log goes back to " + DateTime.Now.AddDays(-9).ToString("g");
        }

        private void UpdateSubtitle()
        {
            int n = _folders.Audited.Count;
            _subtitle.Text = "Server " + Environment.MachineName + "   |   " + (n == 0 ? "no folders audited yet" : n + " folder" + (n == 1 ? "" : "s") + " audited") +
                             "   |   who opened, edited, deleted, moved or renamed files and who changed permissions";
        }

        private void Log(string text)
        {
            if (IsDisposed || Disposing) return;
            if (InvokeRequired) { try { BeginInvoke(new Action<string>(Log), text); } catch (InvalidOperationException) { } return; }
            _log.AppendText(DateTime.Now.ToString("HH:mm:ss  ") + text + Environment.NewLine);
        }

        private void RunBusy(string label, Action<Action<string>> work, Action onSuccess)
        {
            _busyCount++;
            _running.Add(label);
            foreach (var c in _busyDisable) c.Enabled = false;
            _statusLabel.Text = label + "...";
            _progress.Visible = true;
            UseWaitCursor = true;
            Log(label + "...");
            Action<string> progress = text =>
            {
                Log(text);
                // show reading progress ("... 120,000 file events") next to the task name
                if (text.TrimStart().StartsWith("...") || text.StartsWith("Reading")) SetStatusLater(label + "  -  " + text.Trim().TrimStart('.', ' '));
            };
            Task.Factory.StartNew(() => work(progress)).ContinueWith(t =>
            {
                if (IsDisposed) return;
                _busyCount = Math.Max(0, _busyCount - 1);
                _running.Remove(label);
                bool idle = _busyCount == 0;
                if (idle)
                {
                    foreach (var c in _busyDisable) c.Enabled = true;
                    _progress.Visible = false;
                    UseWaitCursor = false;
                }
                if (t.Exception != null)
                {
                    var ex = t.Exception.GetBaseException();
                    _statusLabel.Text = "Failed: " + ex.Message;
                    Log("ERROR: " + ex.Message);
                    MessageBox.Show(this, ex.Message, label, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
                else
                {
                    if (idle) _statusLabel.Text = "Ready";
                    if (onSuccess != null) onSuccess();
                    // another task is still running: say so instead of leaving this task's text behind
                    if (!idle && _running.Count > 0) _statusLabel.Text = _running[_running.Count - 1] + "...";
                }
            }, TaskScheduler.FromCurrentSynchronizationContext());
        }

        private void SetStatusLater(string text)
        {
            if (IsDisposed || Disposing) return;
            try { BeginInvoke(new Action(() => { if (_busyCount > 0) _statusLabel.Text = text; })); } catch (InvalidOperationException) { }
        }

        private string PickFolder()
        {
            using (var d = new FolderBrowserDialog { Description = "Choose a folder", ShowNewFolderButton = false })
                return d.ShowDialog(this) == DialogResult.OK ? d.SelectedPath : null;
        }

        private static void OpenFolder(string path)
        {
            try { Directory.CreateDirectory(path); Process.Start("explorer.exe", "\"" + path + "\""); } catch { }
        }

        private void OpenFile(string path)
        {
            try { if (_demo && Environment.OSVersion.Platform != PlatformID.Win32NT) Log("Report: " + path); else Browser.Open(path); }
            catch (Exception ex) { Log("Could not open " + path + ": " + ex.Message); }
        }
    }
}
