// Visual theme + owner-drawn controls that mirror the HTML report's look.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Linq;
using System.Windows.Forms;

namespace FileWitness
{
    public static class Theme
    {
        public static readonly Color Bg = Color.FromArgb(245, 246, 248);
        public static readonly Color Panel = Color.White;
        public static readonly Color Ink = Color.FromArgb(28, 36, 48);
        public static readonly Color Muted = Color.FromArgb(102, 112, 133);
        public static readonly Color Line = Color.FromArgb(228, 231, 236);
        public static readonly Color LineSoft = Color.FromArgb(240, 242, 245);
        public static readonly Color Accent = Color.FromArgb(36, 87, 214);
        public static readonly Color AccentSoft = Color.FromArgb(232, 238, 252);
        public static readonly Color Header = Color.FromArgb(17, 26, 43);
        public static readonly Color HeaderMuted = Color.FromArgb(170, 180, 197);
        public static readonly Color Track = Color.FromArgb(240, 242, 245);
        public static readonly Color Ok = Color.FromArgb(31, 122, 77);
        public static readonly Color Warn = Color.FromArgb(224, 138, 30);
        public static readonly Color Bad = Color.FromArgb(210, 60, 60);

        public static float Scale = 1f;
        public static int Px(float v) { return (int)Math.Round(v * Scale); }

        public static readonly string FontName = "Segoe UI";
        public static Font F(float size, FontStyle style = FontStyle.Regular) { return new Font(FontName, size, style); }
        public static Font Semibold(float size)
        {
            try
            {
                var f = new Font("Segoe UI Semibold", size);
                if (f.Name == "Segoe UI Semibold") return f;
            }
            catch { }
            return new Font(FontName, size, FontStyle.Bold);
        }

        public static Color ActionColor(string action)
        {
            switch (action)
            {
                case Actions.Opened: return Color.FromArgb(91, 141, 239);
                case Actions.OpenedForEdit: return Color.FromArgb(20, 163, 163);
                case Actions.Modified: return Color.FromArgb(31, 122, 77);
                case Actions.Deleted: return Color.FromArgb(210, 60, 60);
                case Actions.MovedRenamed: return Color.FromArgb(224, 138, 30);
                case Actions.PermissionsChanged: return Color.FromArgb(122, 79, 214);
                case Actions.OwnerChanged: return Color.FromArgb(162, 60, 181);
                case Actions.AccessDenied: return Color.FromArgb(138, 28, 28);
                default: return Color.FromArgb(152, 162, 179);
            }
        }

        public static GraphicsPath Round(RectangleF r, float radius)
        {
            var p = new GraphicsPath();
            float d = radius * 2;
            if (d <= 0) { p.AddRectangle(r); return p; }
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        public static void Smooth(Graphics g)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
        }

        public static void DrawText(Graphics g, string text, Font f, Color c, Rectangle r, TextFormatFlags flags)
        {
            TextRenderer.DrawText(g, text, f, r, c, flags | TextFormatFlags.NoPrefix);
        }

        public static void EnableDoubleBuffer(Control c)
        {
            typeof(Control).GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic).SetValue(c, true, null);
        }
    }

    /// <summary>White rounded card with optional title and right-hand caption, like the report panels.</summary>
    public class Card : Panel
    {
        private string _title = "", _caption = "";
        public string Title { get { return _title; } set { _title = value ?? ""; UpdatePadding(); Invalidate(); } }
        public string Caption { get { return _caption; } set { _caption = value ?? ""; Invalidate(); } }

        public Card()
        {
            DoubleBuffered = true;
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            BackColor = Theme.Panel;
            Margin = new Padding(Theme.Px(8));
            UpdatePadding();
        }

        private void UpdatePadding()
        {
            int p = Theme.Px(16);
            Padding = new Padding(p, _title.Length > 0 ? Theme.Px(44) : p, p, Theme.Px(14));
        }

        protected override void OnPaintBackground(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            Theme.Smooth(g);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (var path = Theme.Round(r, Theme.Px(10)))
            using (var b = new SolidBrush(Theme.Panel))
            using (var pen = new Pen(Theme.Line))
            {
                g.FillPath(b, path);
                g.DrawPath(pen, path);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (_title.Length == 0) return;
            int p = Theme.Px(16);
            using (var f = Theme.Semibold(10f))
                Theme.DrawText(e.Graphics, _title, f, Theme.Ink, new Rectangle(p, Theme.Px(12), Width - 2 * p, Theme.Px(24)), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            if (_caption.Length > 0)
                using (var f = Theme.F(8.5f))
                    Theme.DrawText(e.Graphics, _caption, f, Theme.Muted, new Rectangle(p, Theme.Px(12), Width - 2 * p, Theme.Px(24)), TextFormatFlags.Right | TextFormatFlags.VerticalCenter);
        }
    }

    /// <summary>KPI tile: big number, label, coloured underline.</summary>
    public class KpiTile : Control
    {
        private string _value = "-", _label = "";
        public Color BarColor = Theme.Line;
        public string FilterAction;
        public string Value { get { return _value; } set { _value = value; Invalidate(); } }
        public string Label { get { return _label; } set { _label = value; Invalidate(); } }
        private bool _hover;

        public KpiTile()
        {
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            Margin = new Padding(Theme.Px(6));
        }

        protected override void OnMouseEnter(EventArgs e) { if (FilterAction != null) { _hover = true; Cursor = Cursors.Hand; Invalidate(); } base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            Theme.Smooth(g);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            using (var path = Theme.Round(r, Theme.Px(10)))
            using (var b = new SolidBrush(Theme.Panel))
            using (var pen = new Pen(_hover ? Theme.Accent : Theme.Line))
            {
                g.FillPath(b, path);
                g.DrawPath(pen, path);
            }
            int p = Theme.Px(14);
            using (var fv = Theme.Semibold(17f))
                Theme.DrawText(g, _value, fv, Theme.Ink, new Rectangle(p, Theme.Px(8), Width - 2 * p, Theme.Px(34)), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            using (var fl = Theme.F(8.5f))
                Theme.DrawText(g, _label, fl, Theme.Muted, new Rectangle(p, Theme.Px(42), Width - 2 * p, Theme.Px(18)), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
            using (var bar = Theme.Round(new RectangleF(p, Height - Theme.Px(14), Width - 2 * p, Theme.Px(3)), Theme.Px(1.5f)))
            using (var bb = new SolidBrush(BarColor))
                g.FillPath(bb, bar);
        }
    }

    /// <summary>Clickable pill / chip (used for navigation and period selection).</summary>
    public class Pill : Control
    {
        public bool Selected;
        public bool OnDark;
        public Color Dot = Color.Empty;
        /// <summary>Drawn faded: used for action chips whose rows are hidden.</summary>
        public bool Dimmed;
        private bool _hover;

        public Pill(string text)
        {
            Text = text;
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.SupportsTransparentBackColor, true);
            Font = Theme.F(9f);
            Cursor = Cursors.Hand;
            Margin = new Padding(Theme.Px(3));
            AutoSizePill();
        }

        public void AutoSizePill()
        {
            var sz = TextRenderer.MeasureText(Text, Font);
            Size = new Size(sz.Width + Theme.Px(Dot.IsEmpty ? 26 : 40), Theme.Px(30));
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Parent != null ? Parent.BackColor : Theme.Bg);
            Theme.Smooth(g);
            var r = new RectangleF(0.5f, 0.5f, Width - 1.5f, Height - 1.5f);
            Color fill, border, ink;
            if (OnDark)
            {
                fill = Selected ? Color.White : (_hover ? Color.FromArgb(40, 52, 75) : Theme.Header);
                border = Selected ? Color.White : Color.FromArgb(55, 68, 92);
                ink = Selected ? Theme.Header : Color.FromArgb(215, 222, 233);
            }
            else
            {
                fill = Selected ? Theme.Accent : Color.White;
                border = Selected ? Theme.Accent : (_hover ? Theme.Accent : Theme.Line);
                ink = Selected ? Color.White : Theme.Ink;
                if (Dimmed && !Selected) { fill = Theme.Bg; border = _hover ? Theme.Accent : Theme.Line; ink = Theme.Muted; }
            }
            using (var path = Theme.Round(r, r.Height / 2))
            using (var b = new SolidBrush(fill))
            using (var pen = new Pen(border))
            {
                g.FillPath(b, path);
                g.DrawPath(pen, path);
            }
            int x = Theme.Px(13);
            if (!Dot.IsEmpty)
            {
                var dot = Dimmed && !Selected ? Color.FromArgb(70, Dot) : Dot;
                using (var db = new SolidBrush(dot)) g.FillEllipse(db, x, Height / 2f - Theme.Px(4.5f), Theme.Px(9), Theme.Px(9));
                x += Theme.Px(15);
            }
            using (var f = Selected && OnDark ? Theme.Semibold(9f) : Theme.F(9f))
                Theme.DrawText(g, Text, f, ink, new Rectangle(x, 0, Width - x, Height), TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
            if (Dimmed && !Selected)
                using (var pen = new Pen(Theme.Muted, Theme.Px(1)))   // strike-through: this action is hidden
                    g.DrawLine(pen, x, Height / 2f, x + TextRenderer.MeasureText(Text, Font).Width - Theme.Px(6), Height / 2f);
            base.OnPaint(e);
        }
    }

    /// <summary>Flat button in the report's style.</summary>
    public class FlatBtn : Button
    {
        public bool Primary;
        public FlatBtn(string text, bool primary)
        {
            Text = text;
            Primary = primary;
            FlatStyle = FlatStyle.Flat;
            Cursor = Cursors.Hand;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(Theme.Px(12), Theme.Px(5), Theme.Px(12), Theme.Px(5));
            Font = primary ? Theme.Semibold(9.5f) : Theme.F(9.5f);
            UseVisualStyleBackColor = false;
            BackColor = primary ? Theme.Accent : Color.White;
            ForeColor = primary ? Color.White : Theme.Ink;
            FlatAppearance.BorderColor = primary ? Theme.Accent : Color.FromArgb(208, 213, 221);
            FlatAppearance.BorderSize = 1;
            FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(29, 72, 184) : Theme.AccentSoft;
            FlatAppearance.MouseDownBackColor = primary ? Color.FromArgb(24, 60, 156) : Color.FromArgb(214, 225, 250);
            Margin = new Padding(Theme.Px(4));
        }

        /// <summary>A disabled flat button looked exactly like an enabled one; give it clearly faded colours.</summary>
        protected override void OnEnabledChanged(EventArgs e)
        {
            if (Enabled)
            {
                BackColor = Primary ? Theme.Accent : Color.White;
                ForeColor = Primary ? Color.White : Theme.Ink;
                FlatAppearance.BorderColor = Primary ? Theme.Accent : Color.FromArgb(208, 213, 221);
                Cursor = Cursors.Hand;
            }
            else
            {
                BackColor = Primary ? Color.FromArgb(171, 190, 232) : Theme.Bg;
                ForeColor = Primary ? Color.FromArgb(240, 244, 252) : Theme.Muted;
                FlatAppearance.BorderColor = Primary ? Color.FromArgb(171, 190, 232) : Theme.Line;
                Cursor = Cursors.Default;
            }
            base.OnEnabledChanged(e);
        }
    }

    /// <summary>Horizontal bar list ("Most active users", "Most touched files").</summary>
    public class BarList : Control
    {
        public class Item { public string Key; public string Label; public int Count; }
        private List<Item> _items = new List<Item>();
        private int _hoverIndex = -1;
        public event Action<string> ItemClicked;
        public string EmptyText = "No data";

        public BarList()
        {
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            BackColor = Theme.Panel;
        }

        public void SetItems(IEnumerable<Item> items) { _items = items.ToList(); Invalidate(); }
        private int RowH { get { return Theme.Px(24); } }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            int i = e.Y / RowH;
            int h = i >= 0 && i < _items.Count ? i : -1;
            if (h != _hoverIndex) { _hoverIndex = h; Cursor = h >= 0 ? Cursors.Hand : Cursors.Default; Invalidate(); }
            base.OnMouseMove(e);
        }
        protected override void OnMouseLeave(EventArgs e) { _hoverIndex = -1; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseClick(MouseEventArgs e)
        {
            int i = e.Y / RowH;
            if (i >= 0 && i < _items.Count && ItemClicked != null) ItemClicked(_items[i].Key);
            base.OnMouseClick(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(BackColor);
            Theme.Smooth(g);
            using (var f = Theme.F(9f))
            {
                if (_items.Count == 0) { Theme.DrawText(g, EmptyText, f, Theme.Muted, ClientRectangle, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter); return; }
                int max = Math.Max(1, _items.Max(x => x.Count));
                int labelW = (int)(Width * 0.44), numW = Theme.Px(44);
                int trackX = labelW + Theme.Px(6), trackW = Width - trackX - numW - Theme.Px(4);
                for (int i = 0; i < _items.Count; i++)
                {
                    var it = _items[i];
                    int y = i * RowH;
                    Theme.DrawText(g, it.Label, f, i == _hoverIndex ? Theme.Accent : Theme.Ink, new Rectangle(0, y, labelW, RowH), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                    var tr = new RectangleF(trackX, y + RowH / 2f - Theme.Px(7), trackW, Theme.Px(14));
                    using (var tp = Theme.Round(tr, Theme.Px(4))) using (var tb = new SolidBrush(Theme.Track)) g.FillPath(tb, tp);
                    float w = Math.Max(Theme.Px(3), trackW * it.Count / (float)max);
                    using (var fp = Theme.Round(new RectangleF(tr.X, tr.Y, w, tr.Height), Theme.Px(4))) using (var fb = new SolidBrush(Theme.Accent)) g.FillPath(fb, fp);
                    Theme.DrawText(g, it.Count.ToString("N0"), f, Theme.Muted, new Rectangle(Width - numW, y, numW, RowH), TextFormatFlags.Right | TextFormatFlags.VerticalCenter);
                }
            }
        }
    }

    /// <summary>Stacked bar chart of activity per hour/day, coloured by action.</summary>
    public class TimelineChart : Control
    {
        private List<string> _keys = new List<string>();
        private Dictionary<string, Dictionary<string, int>> _buckets = new Dictionary<string, Dictionary<string, int>>();
        private bool _byDay;
        private readonly ToolTip _tip = new ToolTip { InitialDelay = 0, ReshowDelay = 0 };
        private int _hover = -1;
        public string BucketLabel { get { return _byDay ? "per day" : "per hour"; } }

        public TimelineChart()
        {
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            BackColor = Theme.Panel;
        }

        public void SetData(IList<ActivityRow> rows, DateTime from, DateTime to)
        {
            _byDay = (to - from).TotalHours > 72;
            _keys.Clear(); _buckets.Clear();
            var d = _byDay ? from.Date : new DateTime(from.Year, from.Month, from.Day, from.Hour, 0, 0);
            int guard = 0;
            while (d <= to && guard++ < 2000)
            {
                string k = Key(d);
                _keys.Add(k); _buckets[k] = new Dictionary<string, int>();
                d = _byDay ? d.AddDays(1) : d.AddHours(1);
            }
            foreach (var r in rows)
            {
                string k = Key(r.Time);
                Dictionary<string, int> b;
                if (!_buckets.TryGetValue(k, out b)) continue;
                int c; b.TryGetValue(r.Action, out c); b[r.Action] = c + 1;
            }
            Invalidate();
        }

        private string Key(DateTime t) { return _byDay ? t.ToString("yyyy-MM-dd") : t.ToString("yyyy-MM-dd HH"); }

        private static int NiceMax(int v)
        {
            if (v <= 1) return 1;
            double p = Math.Pow(10, Math.Floor(Math.Log10(v))), m = v / p;
            return (int)((m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p);
        }

        private Rectangle Plot { get { return new Rectangle(Theme.Px(34), Theme.Px(6), Width - Theme.Px(40), Height - Theme.Px(30)); } }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            var pr = Plot;
            int i = _keys.Count == 0 ? -1 : (int)((e.X - pr.X) / (pr.Width / (float)_keys.Count));
            if (i < 0 || i >= _keys.Count || e.X < pr.X) i = -1;
            if (i != _hover)
            {
                _hover = i;
                if (i >= 0)
                {
                    var b = _buckets[_keys[i]];
                    var lines = new List<string> { _byDay ? _keys[i] : _keys[i] + ":00" };
                    foreach (var a in Actions.All) { int c; if (b.TryGetValue(a, out c)) lines.Add(a + ": " + c); }
                    if (lines.Count == 1) lines.Add("No activity");
                    _tip.Show(string.Join("\n", lines), this, e.X + 14, e.Y + 14);
                }
                else _tip.Hide(this);
                Invalidate();
            }
            base.OnMouseMove(e);
        }
        protected override void OnMouseLeave(EventArgs e) { _hover = -1; _tip.Hide(this); Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(BackColor);
            var pr = Plot;
            if (_keys.Count == 0) return;
            int maxV = 1;
            foreach (var k in _keys) maxV = Math.Max(maxV, _buckets[k].Values.Sum());
            int nice = NiceMax(maxV);
            int ticks = nice <= 4 ? nice : (nice % 4 == 0 ? 4 : 5);
            using (var f = Theme.F(7.5f))
            using (var grid = new Pen(Color.FromArgb(238, 240, 243)))
            {
                for (int t = 0; t <= ticks; t++)
                {
                    float y = pr.Bottom - pr.Height * t / (float)ticks;
                    g.DrawLine(grid, pr.X, y, pr.Right, y);
                    Theme.DrawText(g, (nice * t / ticks).ToString(), f, Color.FromArgb(152, 162, 179), new Rectangle(0, (int)y - Theme.Px(8), pr.X - Theme.Px(6), Theme.Px(16)), TextFormatFlags.Right | TextFormatFlags.VerticalCenter);
                }
                float bw = pr.Width / (float)_keys.Count, gap = Math.Min(Theme.Px(3), bw * 0.2f);
                int labelEvery = (int)Math.Ceiling(_keys.Count / 10.0);
                for (int i = 0; i < _keys.Count; i++)
                {
                    float x = pr.X + i * bw, yCur = pr.Bottom;
                    if (i == _hover) using (var hb = new SolidBrush(Color.FromArgb(244, 246, 250))) g.FillRectangle(hb, x, pr.Y, bw, pr.Height);
                    var b = _buckets[_keys[i]];
                    foreach (var a in Actions.All)
                    {
                        int v; if (!b.TryGetValue(a, out v) || v == 0) continue;
                        float h = pr.Height * v / (float)nice;
                        yCur -= h;
                        using (var br = new SolidBrush(Theme.ActionColor(a))) g.FillRectangle(br, x + gap / 2, yCur, Math.Max(1, bw - gap), h);
                    }
                    if (i % labelEvery == 0)
                    {
                        string k = _keys[i];
                        string lbl = _byDay ? k.Substring(5) : ((k.EndsWith(" 00") || i == 0) ? k.Substring(5, 5) + " " : "") + k.Substring(11) + "h";
                        Theme.DrawText(g, lbl, f, Color.FromArgb(152, 162, 179), new Rectangle((int)(x + bw / 2) - Theme.Px(40), pr.Bottom + Theme.Px(4), Theme.Px(80), Theme.Px(16)), TextFormatFlags.HorizontalCenter | TextFormatFlags.Top);
                    }
                }
            }
        }
    }

    /// <summary>Activity table styled like the report (badges, two-line file and client cells).</summary>
    public class ActivityGrid : DataGridView
    {
        public event Action<string> UserClicked;
        public event Action<string> PathClicked;
        private List<ActivityRow> _rows = new List<ActivityRow>();

        public ActivityGrid()
        {
            Theme.EnableDoubleBuffer(this);
            ReadOnly = true;
            AllowUserToAddRows = false; AllowUserToDeleteRows = false; AllowUserToResizeRows = false;
            RowHeadersVisible = false;
            SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            MultiSelect = false;
            BorderStyle = BorderStyle.None;
            BackgroundColor = Theme.Panel;
            GridColor = Theme.LineSoft;
            CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
            ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.None;
            EnableHeadersVisualStyles = false;
            ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            ColumnHeadersHeight = Theme.Px(34);
            ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle
            {
                BackColor = Theme.Panel, ForeColor = Theme.Muted, Font = Theme.Semibold(8.5f),
                SelectionBackColor = Theme.Panel, SelectionForeColor = Theme.Muted, Padding = new Padding(Theme.Px(6), 0, 0, 0)
            };
            DefaultCellStyle = new DataGridViewCellStyle
            {
                BackColor = Theme.Panel, ForeColor = Theme.Ink, Font = Theme.F(9f), SelectionBackColor = Color.FromArgb(246, 248, 252),
                SelectionForeColor = Theme.Ink, Padding = new Padding(Theme.Px(6), 0, Theme.Px(4), 0), WrapMode = DataGridViewTriState.False
            };
            RowTemplate.Height = Theme.Px(46);
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            VirtualMode = true;

            AddCol("Time", 13); AddCol("User", 14); AddCol("Action", 14); AddCol("File / folder", 27); AddCol("Client", 12); AddCol("Count", 5); AddCol("Details", 21);
            CellValueNeeded += (s, e) => { e.Value = ""; };
            CellPainting += OnCellPainting;
            CellMouseClick += OnCellClick;
            CellMouseMove += (s, e) => { Cursor = (e.RowIndex >= 0 && (e.ColumnIndex == 1 || e.ColumnIndex == 3)) ? Cursors.Hand : Cursors.Default; };
        }

        private void AddCol(string name, float weight)
        {
            var c = new DataGridViewTextBoxColumn { HeaderText = name, FillWeight = weight, SortMode = DataGridViewColumnSortMode.NotSortable };
            Columns.Add(c);
        }

        public void SetRows(List<ActivityRow> rows)
        {
            _rows = rows;
            RowCount = 0;
            RowCount = rows.Count;
            Invalidate();
        }

        private void OnCellClick(object sender, DataGridViewCellMouseEventArgs e)
        {
            if (e.RowIndex < 0 || e.RowIndex >= _rows.Count) return;
            if (e.ColumnIndex == 1 && UserClicked != null) UserClicked(_rows[e.RowIndex].User);
            if (e.ColumnIndex == 3 && PathClicked != null) PathClicked(_rows[e.RowIndex].Path);
        }

        private void OnCellPainting(object sender, DataGridViewCellPaintingEventArgs e)
        {
            if (e.RowIndex < 0 || e.RowIndex >= _rows.Count) return;
            var g = e.Graphics;
            bool sel = (e.State & DataGridViewElementStates.Selected) != 0;
            using (var bg = new SolidBrush(sel ? DefaultCellStyle.SelectionBackColor : Theme.Panel)) g.FillRectangle(bg, e.CellBounds);
            using (var pen = new Pen(Theme.LineSoft)) g.DrawLine(pen, e.CellBounds.Left, e.CellBounds.Bottom - 1, e.CellBounds.Right, e.CellBounds.Bottom - 1);
            var r = _rows[e.RowIndex];
            var cb = e.CellBounds;
            var inner = new Rectangle(cb.X + Theme.Px(8), cb.Y + Theme.Px(5), cb.Width - Theme.Px(12), cb.Height - Theme.Px(10));
            var top = new Rectangle(inner.X, inner.Y, inner.Width, inner.Height / 2 + Theme.Px(1));
            var bottom = new Rectangle(inner.X, inner.Y + inner.Height / 2, inner.Width, inner.Height / 2);
            var flagsL = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis;
            using (var f = Theme.F(9f))
            using (var fs = Theme.F(8f))
            using (var fb = Theme.Semibold(9f))
            {
                switch (e.ColumnIndex)
                {
                    case 0:
                        bool range = r.LastTime > r.Time.AddSeconds(1);
                        Theme.DrawText(g, r.Time.ToString("yyyy-MM-dd HH:mm:ss"), f, Theme.Ink, range ? top : inner, flagsL);
                        if (range) Theme.DrawText(g, "to " + r.LastTime.ToString("HH:mm:ss"), fs, Theme.Muted, bottom, flagsL);
                        break;
                    case 1:
                        Theme.DrawText(g, r.User, f, Theme.Ink, inner, flagsL);
                        break;
                    case 2:
                        Theme.Smooth(g);
                        var sz = TextRenderer.MeasureText(r.Action, fb);
                        var badge = new RectangleF(inner.X, inner.Y + inner.Height / 2f - Theme.Px(10), Math.Min(inner.Width, sz.Width + Theme.Px(6)), Theme.Px(20));
                        using (var bp = Theme.Round(badge, Theme.Px(5))) using (var bb = new SolidBrush(Theme.ActionColor(r.Action))) g.FillPath(bb, bp);
                        Theme.DrawText(g, r.Action, fb, Color.White, Rectangle.Round(badge), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                        break;
                    case 3:
                        string name = Util.Leaf(r.Path);
                        string dir = r.Path.Length > name.Length ? r.Path.Substring(0, r.Path.Length - name.Length).TrimEnd('\\') : "";
                        Theme.DrawText(g, (r.ItemType == "Folder" ? "[Folder] " : "") + name, fb, Theme.Ink, top, flagsL);
                        Theme.DrawText(g, dir, fs, Theme.Muted, bottom, flagsL | TextFormatFlags.PathEllipsis);
                        break;
                    case 4:
                        Theme.DrawText(g, r.Ip, f, Theme.Ink, r.Workstation.Length > 0 ? top : inner, flagsL);
                        if (r.Workstation.Length > 0) Theme.DrawText(g, r.Workstation, fs, Theme.Muted, bottom, flagsL);
                        break;
                    case 5:
                        Theme.DrawText(g, r.Count.ToString("N0"), f, Theme.Ink, inner, flagsL);
                        break;
                    case 6:
                        Theme.DrawText(g, r.Details, fs, Theme.Muted, inner, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak | TextFormatFlags.EndEllipsis);
                        break;
                }
            }
            e.Handled = true;
        }
    }

    /// <summary>Status line with coloured dot, title and detail.</summary>
    public class StatusList : Control
    {
        public class Item { public Color Dot; public string Title; public string Detail; }
        private List<Item> _items = new List<Item>();

        public StatusList()
        {
            SetStyle(ControlStyles.ResizeRedraw | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            BackColor = Theme.Panel;
        }

        public void SetItems(IEnumerable<Item> items) { _items = items.ToList(); Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(BackColor);
            Theme.Smooth(g);
            int y = 0, rowH = Theme.Px(52);
            using (var ft = Theme.Semibold(9.5f))
            using (var fd = Theme.F(9f))
            using (var pen = new Pen(Theme.LineSoft))
            {
                foreach (var it in _items)
                {
                    using (var b = new SolidBrush(it.Dot)) g.FillEllipse(b, Theme.Px(4), y + rowH / 2f - Theme.Px(5), Theme.Px(10), Theme.Px(10));
                    Theme.DrawText(g, it.Title, ft, Theme.Ink, new Rectangle(Theme.Px(26), y + Theme.Px(6), Width - Theme.Px(30), Theme.Px(20)), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                    Theme.DrawText(g, it.Detail, fd, Theme.Muted, new Rectangle(Theme.Px(26), y + Theme.Px(26), Width - Theme.Px(30), Theme.Px(20)), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis);
                    y += rowH;
                    g.DrawLine(pen, Theme.Px(26), y - 1, Width, y - 1);
                }
            }
        }
    }

    /// <summary>Owner-drawn list of folders with a status dot.</summary>
    public class FolderList : ListBox
    {
        public HashSet<string> Audited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public FolderList()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            ItemHeight = Theme.Px(36);
            BorderStyle = BorderStyle.None;
            IntegralHeight = false;
            SelectionMode = SelectionMode.MultiExtended;
            Font = Theme.F(9.5f);
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0) return;
            var g = e.Graphics;
            bool sel = (e.State & DrawItemState.Selected) != 0;
            using (var b = new SolidBrush(sel ? Theme.AccentSoft : Theme.Panel)) g.FillRectangle(b, e.Bounds);
            Theme.Smooth(g);
            string path = (string)Items[e.Index];
            bool audited = Audited.Contains(path);
            var fr = new RectangleF(e.Bounds.X + Theme.Px(10), e.Bounds.Y + Theme.Px(11), Theme.Px(18), Theme.Px(14));
            using (var fp = Theme.Round(fr, Theme.Px(2))) using (var fb = new SolidBrush(Color.FromArgb(246, 196, 83))) g.FillPath(fb, fp);
            using (var f = Theme.F(9.5f))
                Theme.DrawText(g, path, f, Theme.Ink, new Rectangle(e.Bounds.X + Theme.Px(38), e.Bounds.Y, e.Bounds.Width - Theme.Px(150), e.Bounds.Height), TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.PathEllipsis);
            string tag = audited ? "Audited" : "Not applied yet";
            using (var f = Theme.F(8.5f))
            {
                var c = audited ? Theme.Ok : Theme.Warn;
                using (var db = new SolidBrush(c)) g.FillEllipse(db, e.Bounds.Right - Theme.Px(112), e.Bounds.Y + e.Bounds.Height / 2f - Theme.Px(4), Theme.Px(8), Theme.Px(8));
                Theme.DrawText(g, tag, f, c, new Rectangle(e.Bounds.Right - Theme.Px(100), e.Bounds.Y, Theme.Px(96), e.Bounds.Height), TextFormatFlags.Left | TextFormatFlags.VerticalCenter);
            }
            using (var pen = new Pen(Theme.LineSoft)) g.DrawLine(pen, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
        }
    }
}
