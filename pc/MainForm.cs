using System.Diagnostics;

namespace Fonelink;

sealed class MainForm : Form
{
    readonly Server _server;
    readonly Label _heading = new() { AutoSize = true, Font = new Font("Segoe UI Semibold", 13), Margin = new(0, 0, 0, 4) };
    readonly Label _hint = new() { AutoSize = true, MaximumSize = new(440, 0), Margin = new(0, 0, 0, 12) };
    readonly TextBox _code = new()
    {
        ReadOnly = true, Font = new Font("Consolas", 22), TextAlign = HorizontalAlignment.Center,
        Dock = DockStyle.Top, Margin = new(0, 0, 0, 12), AccessibleName = "Pairing code",
    };
    readonly ListBox _files = new() { Dock = DockStyle.Fill, IntegralHeight = false, AccessibleName = "Files waiting for your phone" };
    readonly Button _add = new() { Text = "Add files", AutoSize = true };
    readonly Button _remove = new() { Text = "Remove", AutoSize = true };
    readonly Button _open = new() { Text = "Received files", AutoSize = true };
    readonly Button _pair = new() { AutoSize = true };
    readonly Label _status = new() { AutoSize = true, MaximumSize = new(440, 0), Margin = new(0, 8, 0, 0), UseMnemonic = false };
    readonly NotifyIcon _tray = new() { Text = "fonelink", Visible = true };
    readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    bool _exiting;

    public MainForm(Server server, Inbox inbox)
    {
        _server = server;
        Text = "fonelink";
        Icon = _tray.Icon = SystemIcons.GetStockIcon(StockIconId.DeviceCellPhone);
        ClientSize = new(480, 400);
        MinimumSize = new(420, 360);
        StartPosition = FormStartPosition.CenterScreen;
        AllowDrop = true;

        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, Margin = new(0, 8, 0, 0) };
        buttons.Controls.AddRange([_add, _remove, _open, _pair]);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new(16), ColumnCount = 1 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        foreach (Control row in new Control[] { _heading, _hint, _code, _files, buttons, _status })
        {
            layout.RowStyles.Add(row == _files ? new RowStyle(SizeType.Percent, 100) : new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(row, 0, layout.RowStyles.Count - 1); // explicit, or hiding a row shifts the rest up
        }
        Controls.Add(layout);

        _add.Click += (_, _) =>
        {
            using var dialog = new OpenFileDialog { Multiselect = true };
            if (dialog.ShowDialog(this) == DialogResult.OK) _server.Queue(dialog.FileNames);
        };
        _remove.Click += (_, _) => { if (_files.SelectedItem is Item item) _server.Unqueue(item.Path); };
        _open.Click += (_, _) =>
        {
            Directory.CreateDirectory(inbox.Folder);
            Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { inbox.Folder } });
        };
        _pair.Click += (_, _) => TogglePairing();
        DragEnter += (_, e) =>
        {
            if (_server.Phone is not null && e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy;
        };
        DragDrop += (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is not string[] paths) return;
            _server.Queue(paths);
            if (paths.Any(Directory.Exists)) _status.Text = "Folders can't be sent. Zip them first.";
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open", null, (_, _) => Restore());
        menu.Items.Add("Exit", null, (_, _) => { _exiting = true; Close(); });
        _tray.ContextMenuStrip = menu;
        _tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) Restore(); };

        _server.Changed += () => OnUi(Render);
        _server.Status += text => OnUi(() => _status.Text = text);
        _timer.Tick += (_, _) => Render(); // pairing codes expire
        Render();
    }

    void TogglePairing()
    {
        if (_server.Pairing is not null) { _server.ClosePairing(); return; }
        if (_server.Phone is { } phone)
        {
            var answer = MessageBox.Show(this, $"Unpair {phone.Name}? It will need a new code to connect again.",
                "fonelink", MessageBoxButtons.OKCancel);
            if (answer == DialogResult.OK) _server.Unpair();
            return;
        }
        _status.Text = "";
        _server.OpenPairing();
    }

    void Render()
    {
        var pairing = _server.Pairing;
        var phone = _server.Phone;
        _heading.Text = pairing is not null ? "Type this code on your phone"
            : phone is not null ? $"Paired with {phone.Name}" : "No phone paired";
        _hint.Text = pairing is not null ? "Open fonelink on your phone, on the same network. The code works once and expires after 3 minutes."
            : phone is not null ? "Drop files here, then open fonelink on your phone to receive them."
            : "Pair your phone to start sending files.";
        _code.Visible = pairing is not null;
        _code.Text = pairing?.DisplayCode ?? "";
        _add.Enabled = _remove.Enabled = phone is not null;
        _pair.Text = pairing is not null ? "Cancel pairing" : phone is not null ? "Unpair" : "Pair phone";
        _timer.Enabled = pairing is not null;

        var outbox = _server.Outbox;
        if (!_files.Items.Cast<Item>().Select(i => i.Path).SequenceEqual(outbox))
        {
            _files.Items.Clear();
            _files.Items.AddRange([.. outbox.Select(path => new Item(path))]);
        }
    }

    void OnUi(Action action)
    {
        if (IsHandleCreated && !IsDisposed) BeginInvoke(action);
    }

    void Restore()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (e.CloseReason == CloseReason.UserClosing && !_exiting)
        {
            e.Cancel = true; // keep receiving from the tray
            Hide();
        }
        else _tray.Dispose();
        base.OnFormClosing(e);
    }

    sealed record Item(string Path)
    {
        public override string ToString() => System.IO.Path.GetFileName(Path);
    }
}
