using System.Diagnostics;
using Microsoft.Win32;
using System.Drawing;
using System.Net.Http;
using System.Text.Json;
using System.Windows.Forms;

namespace RemoteCommander;

internal sealed record ProfileRow(
    string Name,
    int Generation,
    string Version,
    string Commit,
    int BackendPort,
    int RouterPort,
    int RouterPid,
    DateTimeOffset? UpdatedAt,
    string ProjectDir,
    string BackendConfigSha256,
    string RouterSourceSha256,
    bool IsolatedInstance = false,
    string DisplayName = "");

internal sealed class DashboardForm : Form
{
    // Match the Core's supported fixed machine executable locations. A
    // resolved special-folder value is checked for compatibility, never
    // used to construct a process executable. Nonstandard paths fail closed.
    private const string TrustedWindowsRoot = @"C:\Windows";
    private const string TrustedProgramFiles = @"C:\Program Files";
    private const string TrustedPowerShell = @"C:\Program Files\PowerShell\7\pwsh.exe";
    private const string TrustedExplorer = @"C:\Windows\explorer.exe";

    private readonly string stateRoot =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "ChatGPTRemoteCommander");
    private readonly FlowLayoutPanel cards = new()
    {
        Dock = DockStyle.Fill,
        FlowDirection = FlowDirection.TopDown,
        WrapContents = false,
        AutoScroll = true,
        Padding = new Padding(18, 10, 18, 18)
    };
    private readonly Label summary = new()
    {
        AutoSize = true,
        ForeColor = Color.FromArgb(185, 199, 221),
        Font = new Font("Segoe UI", 9.5f)
    };
    private readonly HttpClient http = new() { Timeout = TimeSpan.FromSeconds(1.5) };
    private readonly DashboardChrome chrome = new();
    private readonly System.Windows.Forms.Timer appearanceTimer = new() { Interval = 3000 };
    private bool darkTheme;
    private Panel? headerPanel;
    private FlowLayoutPanel? actionsPanel;
    private Label? titleLabel;

    private static bool ReadWindowsDarkMode()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", false);
            return key?.GetValue("AppsUseLightTheme") is int value && value == 0;
        }
        catch { return false; }
    }

    private void ApplyTheme(bool force = false)
    {
        var next = ReadWindowsDarkMode();
        if (!force && next == darkTheme) return;
        darkTheme = next;
        var canvas = darkTheme ? Color.FromArgb(16, 24, 39) : Color.FromArgb(246, 248, 252);
        var surface = darkTheme ? Color.FromArgb(28, 40, 58) : Color.White;
        var foreground = darkTheme ? Color.FromArgb(241, 246, 253) : Color.FromArgb(20, 32, 49);
        var muted = darkTheme ? Color.FromArgb(174, 194, 216) : Color.FromArgb(86, 105, 127);
        var accent = darkTheme ? Color.FromArgb(147, 197, 253) : Color.FromArgb(29, 78, 216);
        BackColor = canvas;
        ForeColor = foreground;
        cards.BackColor = canvas;
        summary.ForeColor = muted;
        headerPanel?.Invalidate();
        if (headerPanel is not null) headerPanel.BackColor = canvas;
        if (titleLabel is not null) titleLabel.ForeColor = foreground;
        if (actionsPanel is not null)
        {
            actionsPanel.BackColor = canvas;
            foreach (var b in actionsPanel.Controls.OfType<Button>())
            {
                b.BackColor = surface;
                b.ForeColor = foreground;
                b.FlatAppearance.BorderColor = accent;
            }
        }
        chrome.ApplyTheme(darkTheme);
        foreach (var card in cards.Controls.OfType<Panel>())
        {
            card.BackColor = surface;
            var labels = card.Controls.OfType<Label>().ToArray();
            for (var i = 0; i < labels.Length; i++)
                labels[i].ForeColor = i == 0 ? accent : i == 1 ? foreground : muted;
        }
        Invalidate(true);
    }

    public DashboardForm()
    {
        Text = "Remote Commander";
        Width = 1260;
        Height = 820;
        MinimumSize = new Size(900, 600);
        AutoScaleMode = AutoScaleMode.Dpi;
        AccessibleName = "Remote Commander Control Center — owner-private monitoring";
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(7, 22, 47);
        ForeColor = Color.White;
        Font = new Font("Segoe UI", 10f);
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

        var header = new Panel { Dock = DockStyle.Top, Height = 116, Padding = new Padding(26, 18, 26, 12) };
        var title = new Label
        {
            Text = "Remote Commander",
            AutoSize = true,
            ForeColor = Color.White,
            Font = new Font("Segoe UI Semibold", 25f, FontStyle.Bold),
            Location = new Point(26, 16)
        };
        summary.Location = new Point(28, 66);
        header.Controls.Add(title);
        header.Controls.Add(summary);

        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 108,
            AutoScroll = false,
            WrapContents = true,
            Padding = new Padding(20, 8, 20, 8),
            FlowDirection = FlowDirection.LeftToRight
        };
        actions.Controls.Add(Button("Refresh", async (_, _) => await RefreshAsync()));
        actions.Controls.Add(Button("Open Logs", (_, _) => OpenStateDirectory(logs: true)));
        actions.Controls.Add(Button("Open Data", (_, _) => OpenStateDirectory(logs: false)));
        if (ToolInstalled("profile-enrollment-windows.ps1"))
            actions.Controls.Add(Button("Add Profiles", (_, _) => LaunchPowerShellTool("profile-enrollment-windows.ps1", "Profile Setup")));
        if (ToolInstalled("profile-manager-windows.ps1"))
            actions.Controls.Add(Button("Profiles & Access", (_, _) => LaunchPowerShellTool("profile-manager-windows.ps1", "Profiles & Access")));
        if (ToolInstalled("operations-monitor-windows.ps1"))
            actions.Controls.Add(Button("Operations Monitor", (_, _) => LaunchPowerShellTool("operations-monitor-windows.ps1", "Operations Monitor")));
        if (ToolInstalled("admin-runtime-windows.ps1"))
            actions.Controls.Add(Button("Admin Runtime", (_, _) => LaunchPowerShellTool("admin-runtime-windows.ps1", "Admin Runtime")));
        actions.Controls.Add(Button("Browser", (_, _) => LaunchBrowser()));
        actions.Controls.Add(Button("Optional Add-ons", (_, _) =>
        {
            using var dialog = new OptionalAddonsForm();
            dialog.ShowDialog(this);
        }));
        actions.Controls.Add(Button("Notion Connection", (_, _) =>
        {
            using var wizard = new NotionSetupForm();
            wizard.ShowDialog(this);
        }));
        actions.Controls.Add(Button("Copy Diagnostics", (_, _) => CopyDiagnostics()));
        // Keep every action fully visible on narrow windows and non-default DPI.
        void FitActions()
        {
            var usable = Math.Max(1, actions.ClientSize.Width - actions.Padding.Horizontal - 6);
            var occupied = 0;
            var rows = 1;
            foreach (var button in actions.Controls.OfType<Button>())
            {
                var width = button.Width + button.Margin.Horizontal;
                if (occupied > 0 && occupied + width > usable) { rows++; occupied = 0; }
                occupied += width;
            }
            var rowHeight = actions.Controls.OfType<Button>()
                .Select(button => button.Height + button.Margin.Vertical).DefaultIfEmpty(40).Max();
            var desired = Math.Max(70, actions.Padding.Vertical + rows * rowHeight + 6);
            if (actions.Height != desired) actions.Height = desired;
        }
        actions.ClientSizeChanged += (_, _) => FitActions();
        FitActions();

        chrome.Attach(cards);
        Controls.Add(cards);
        Controls.Add(chrome.Search);
        Controls.Add(chrome.Metrics);
        Controls.Add(actions);
        Controls.Add(header);
        Controls.Add(chrome.Footer);
        headerPanel = header;
        actionsPanel = actions;
        titleLabel = title;
        appearanceTimer.Tick += (_, _) => ApplyTheme();
        FormClosed += (_, _) => appearanceTimer.Stop();

        Shown += async (_, _) =>
        {
            ApplyTheme(true);
            appearanceTimer.Start();
            await RefreshAsync();
            LaunchPendingProfileOnboarding();
        };
    }

    private Button Button(string text, EventHandler handler)
    {
        var b = new Button
        {
            Text = text,
            AutoSize = true,
            Height = 34,
            Padding = new Padding(12, 2, 12, 2),
            FlatStyle = FlatStyle.Flat,
            BackColor = Color.FromArgb(18, 52, 91),
            ForeColor = Color.White,
            Cursor = Cursors.Hand
        };
        b.FlatAppearance.BorderColor = Color.FromArgb(55, 205, 255);
        b.Click += handler;
        return b;
    }

    private int refreshEpoch;

    private async Task RefreshAsync()
    {
        var epoch = Interlocked.Increment(ref refreshEpoch);
        var profiles = LoadProfiles();
        var rendered = new List<Control>(profiles.Count);

        foreach (var p in profiles)
            rendered.Add(await ProfileCardAsync(p));

        if (epoch != Volatile.Read(ref refreshEpoch) || IsDisposed)
        {
            foreach (var control in rendered) control.Dispose();
            return;
        }

        cards.SuspendLayout();
        try
        {
            cards.Controls.Clear();
            summary.Text = profiles.Count == 0
                ? "No verified profile records discovered."
                : $"{profiles.Count} profile(s) • read-only dashboard • {Environment.MachineName}";
            cards.Controls.AddRange(rendered.ToArray());
            chrome.Update(profiles);
            ApplyTheme(true);
        }
        finally
        {
            cards.ResumeLayout();
        }
    }

    private Dictionary<string, string> ReadDisplayNames()
    {
        var labels = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var file = Path.Combine(stateRoot, "profile-display-names.json");
        try
        {
            using var doc = DashboardRoutingFiles.ReadJson(stateRoot, file, 32768);
            if (doc is null) return labels;
            var root = doc.RootElement;
            if (!root.TryGetProperty("schema", out var schema) || schema.GetInt32() != 1 ||
                !root.TryGetProperty("profiles", out var profiles) ||
                profiles.ValueKind != JsonValueKind.Object) return labels;
            foreach (var item in profiles.EnumerateObject())
            {
                var name = item.Name;
                if (name.Length is < 1 or > 64 || name.Contains("..") ||
                    name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')) ||
                    item.Value.ValueKind != JsonValueKind.String) return new(StringComparer.OrdinalIgnoreCase);
                var label = item.Value.GetString();
                if (string.IsNullOrWhiteSpace(label) || label.Length > 80 ||
                    label.Trim() != label || label.Any(char.IsControl)) return new(StringComparer.OrdinalIgnoreCase);
                labels[name] = label;
            }
        }
        catch { return new(StringComparer.OrdinalIgnoreCase); }
        return labels;
    }

    private List<ProfileRow> LoadProfiles()
    {
        var routing = DashboardRoutingFiles.VerifiedRoutingDirectory(stateRoot);
        var result = new List<ProfileRow>();
        if (routing is not null)
        foreach (var runtimePath in Directory.EnumerateFiles(routing, "*.runtime.json")
                     .OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var fileName = Path.GetFileName(runtimePath);
                var name = fileName[..^".runtime.json".Length];
                if (string.IsNullOrWhiteSpace(name) ||
                    name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    continue;

                var statePath = Path.Combine(routing, name + ".json");
                using var doc = DashboardRoutingFiles.ReadJson(routing, statePath);
                if (doc is null) continue;
                var root = doc.RootElement;
                if (!root.TryGetProperty("profile", out var profile) ||
                    !string.Equals(profile.GetString(), name, StringComparison.Ordinal))
                    continue;

                using var runtime = DashboardRoutingFiles.ReadJson(routing, runtimePath);
                if (runtime is null) continue;
                var rr = runtime.RootElement;
                if (!rr.TryGetProperty("stateFile", out var stateFile) ||
                    !string.Equals(Path.GetFullPath(stateFile.GetString() ?? ""),
                        Path.GetFullPath(statePath), StringComparison.OrdinalIgnoreCase))
                    continue;

                var generation = root.TryGetProperty("generation", out var gen) ? gen.GetInt32() : 0;
                var active = root.GetProperty("active");
                var version = active.TryGetProperty("version", out var ver) ? ver.GetString() ?? "unknown" : "unknown";
                var commit = active.TryGetProperty("commit", out var sha) ? sha.GetString() ?? "" : "";
                var backendPort = active.TryGetProperty("port", out var bp) ? bp.GetInt32() : 0;
                var projectDir = active.TryGetProperty("projectDir", out var pd) ? pd.GetString() ?? "" : "";
                var backendConfigSha = active.TryGetProperty("configSha256", out var conf)
                    ? conf.GetString() ?? "" : "";
                var routerSourceSha = rr.TryGetProperty("sourceSha256", out var source)
                    ? source.GetString() ?? "" : "";
                DateTimeOffset? updated = root.TryGetProperty("updatedAt", out var ua) &&
                                      DateTimeOffset.TryParse(ua.GetString(), out var parsed) ? parsed : null;
                var routerPort = rr.TryGetProperty("port", out var rp) ? rp.GetInt32() : 0;
                var routerPid = rr.TryGetProperty("pid", out var pid) ? pid.GetInt32() : 0;

                result.Add(new ProfileRow(name, generation, version, commit, backendPort, routerPort, routerPid,
                    updated, projectDir, backendConfigSha, routerSourceSha));
            }
            catch
            {
                // Fail closed: only a canonical state/runtime pair is rendered.
            }
        }
        foreach (var item in IsolatedProfileInventory.Discover(stateRoot))
        {
            if (result.Any(p => string.Equals(p.Name, item.Name, StringComparison.OrdinalIgnoreCase)))
                continue;
            result.Add(new ProfileRow(item.Name, 0, "unknown", "", item.Port, 0, 0,
                null, "", item.ConfigSha256, "", true));
        }
        var labels = ReadDisplayNames();
        return result.OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
            .Select(p => p with
            {
                DisplayName = labels.TryGetValue(p.Name, out var display) ? display : p.Name
            }).ToList();
    }

    private async Task<Control> ProfileCardAsync(ProfileRow p)
    {
        var card = new Panel
        {
            Width = Math.Max(680, cards.ClientSize.Width - 48),
            Height = 132,
            Margin = new Padding(0, 0, 0, 12),
            Padding = new Padding(18),
            BackColor = Color.FromArgb(12, 34, 65),
            Tag = p.Name + " " + p.DisplayName
        };

        DashboardChrome.RoundCard(card, 16);
        var verified = await IsVerifiedAsync(p);
        var dot = new Label
        {
            Text = p.IsolatedInstance
                ? (verified ? "● ISOLATED MCP IDENTITY VERIFIED" : "● ISOLATED MCP UNVERIFIED")
                : (verified ? "● ROUTER + BACKEND IDENTITY VERIFIED" : "● ROUTER / BACKEND UNVERIFIED"),
            ForeColor = verified ? Color.FromArgb(80, 220, 150) : Color.FromArgb(255, 164, 92),
            AutoSize = true,
            Font = new Font("Segoe UI Semibold", 9.5f),
            Location = new Point(18, 18)
        };
        var name = new Label
        {
            Text = string.IsNullOrWhiteSpace(p.DisplayName) ? p.Name : p.DisplayName,
            AutoSize = false, AutoEllipsis = true,
            Size = new Size(Math.Max(570, card.Width - 40), 30),
            Font = new Font("Segoe UI Semibold", 14f),
            ForeColor = Color.White,
            Location = new Point(18, 44)
        };
        var version = new Label
        {
            Text = p.IsolatedInstance
                ? $"Profile ID: {p.Name} • Isolated instance • MCP {p.BackendPort}"
                : $"Profile ID: {p.Name} • v{p.Version} • generation {p.Generation} • backend {p.BackendPort} • router {p.RouterPort}",
            AutoSize = true,
            ForeColor = Color.FromArgb(190, 207, 229),
            Location = new Point(20, 75)
        };
        var commit = new Label
        {
            Text = p.IsolatedInstance
                ? $"Config SHA-256 {p.BackendConfigSha256[..Math.Min(12, p.BackendConfigSha256.Length)]}"
                : (string.IsNullOrWhiteSpace(p.Commit) ? "commit unknown" : $"commit {p.Commit[..Math.Min(12, p.Commit.Length)]}"),
            AutoSize = true,
            ForeColor = Color.FromArgb(139, 166, 200),
            Location = new Point(20, 99)
        };
        card.Controls.Add(dot);
        card.Controls.Add(name);
        card.Controls.Add(version);
        card.Controls.Add(commit);
        return card;
    }

    private async Task<bool> IsVerifiedAsync(ProfileRow profile)
    {
        // A healthy response on a reused local port is not proof of this profile's identity.
        if (profile.IsolatedInstance)
        {
            if (profile.BackendPort is < 1024 or > 65535 ||
                profile.BackendConfigSha256.Length != 64) return false;
            try
            {
                using var response = await http.GetAsync(
                    $"http://127.0.0.1:{profile.BackendPort}/health");
                if (!response.IsSuccessStatusCode ||
                    response.Content.Headers.ContentLength is > 16384) return false;
                var body = await response.Content.ReadAsStringAsync();
                if (body.Length > 16384) return false;
                using var doc = JsonDocument.Parse(body);
                var root = doc.RootElement;
                return root.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True &&
                    root.TryGetProperty("configSha256", out var sha) &&
                    sha.ValueKind == JsonValueKind.String &&
                    string.Equals(sha.GetString(), profile.BackendConfigSha256, StringComparison.Ordinal) &&
                    root.TryGetProperty("instance", out var inst) &&
                    inst.ValueKind == JsonValueKind.Object &&
                    inst.TryGetProperty("profile", out var name) && name.ValueKind == JsonValueKind.String &&
                    string.Equals(name.GetString(), profile.Name, StringComparison.Ordinal) &&
                    inst.TryGetProperty("isolated", out var isolated) &&
                    isolated.ValueKind == JsonValueKind.True;
            }
            catch { return false; }
        }
        if (!ProfileHealthEvidence.Plausible(profile)) return false;
        try
        {
            using var process = Process.GetProcessById(profile.RouterPid);
            if (process.HasExited) return false;
            using var router = await http.GetAsync($"http://127.0.0.1:{profile.RouterPort}/router/status");
            if (!router.IsSuccessStatusCode) return false;
            using var backend = await http.GetAsync($"http://127.0.0.1:{profile.BackendPort}/health");
            if (!backend.IsSuccessStatusCode) return false;
            var routeJson = await router.Content.ReadAsStringAsync();
            var backendJson = await backend.Content.ReadAsStringAsync();
            return ProfileHealthEvidence.Matches(profile, routeJson, backendJson);
        }
        catch { return false; }
    }

    private bool onboardingLaunched;

    private void LaunchPendingProfileOnboarding()
    {
        if (onboardingLaunched || !ToolInstalled("profile-enrollment-windows.ps1")) return;
        if (!DashboardRoutingFiles.HasPendingOnboardingRequest(stateRoot)) return;
        onboardingLaunched = true;
        LaunchPowerShellTool("profile-enrollment-windows.ps1", "Profile Setup");
    }

    private static bool ToolInstalled(string fileName) =>
        ToolPath(fileName) is { } tool && File.Exists(tool);

    // All tool choices originate in the dashboard's fixed action list. No
    // profile value, PATH fallback or arbitrary script name may select a tool.
    private static string? ToolPath(string fileName)
    {
        var known = fileName switch
        {
            "profile-enrollment-windows.ps1" => "profile-enrollment-windows.ps1",
            "profile-manager-windows.ps1" => "profile-manager-windows.ps1",
            "operations-monitor-windows.ps1" => "operations-monitor-windows.ps1",
            "admin-runtime-windows.ps1" => "admin-runtime-windows.ps1",
            _ => null
        };
        return known is null || !Path.IsPathFullyQualified(AppContext.BaseDirectory)
            ? null : Path.Combine(AppContext.BaseDirectory, known);
    }

    private void StartDashboardProcess(ProcessStartInfo start, string displayName)
    {
        if (!Path.IsPathFullyQualified(start.FileName) || !File.Exists(start.FileName))
        {
            MessageBox.Show(this, $"{displayName} is not installed at its expected path.",
                "Remote Commander", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        try
        {
            using var process = Process.Start(start);
            if (process is null) throw new InvalidOperationException();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            MessageBox.Show(this, $"{displayName} could not be started. Check the installation and Windows policy.",
                "Remote Commander", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (InvalidOperationException)
        {
            MessageBox.Show(this, $"{displayName} could not be started.",
                "Remote Commander", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void LaunchPowerShellTool(string fileName, string displayName)
    {
        var tool = ToolPath(fileName);
        if (tool is null || !File.Exists(tool))
        {
            MessageBox.Show(this, $"{displayName} is not installed.", "Remote Commander",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.Equals(programFiles, TrustedProgramFiles, StringComparison.OrdinalIgnoreCase))
        {
            MessageBox.Show(this, "The supported Windows Program Files location could not be verified.", "Remote Commander",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        var start = new ProcessStartInfo(TrustedPowerShell) { UseShellExecute = false };
        start.ArgumentList.Add("-NoLogo");
        start.ArgumentList.Add("-NoProfile");
        // Preserve the OS's normal script execution policy; do not force a
        // policy override. Keep the console visible if script execution fails.
        start.ArgumentList.Add("-File");
        start.ArgumentList.Add(tool);
        StartDashboardProcess(start, displayName);
    }

    private void LaunchBrowser()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!Path.IsPathFullyQualified(local))
        {
            MessageBox.Show(this, "The local application directory could not be resolved.", "Remote Commander",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        // The product's "current" junction is valid only when its final
        // target remains under the browser installation root.
        var target = BrowserExecutableGate.Select(local);
        if (target is null)
        {
            MessageBox.Show(this, "Remote Commander Browser is not installed yet.", "Remote Commander",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        StartDashboardProcess(new ProcessStartInfo(target) { UseShellExecute = false }, "Remote Commander Browser");
    }

    private void OpenStateDirectory(bool logs)
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!Path.IsPathFullyQualified(local) ||
            !string.Equals(windows, TrustedWindowsRoot, StringComparison.OrdinalIgnoreCase))
        {
            MessageBox.Show(this, "The supported Windows or local application directory could not be verified.",
                "Remote Commander", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        // The dashboard exposes only its own data and log directory.
        var root = Path.Combine(local, "ChatGPTRemoteCommander");
        var directory = logs ? Path.Combine(root, "update-logs") : root;
        try
        {
            Directory.CreateDirectory(directory);
            var start = new ProcessStartInfo(TrustedExplorer) { UseShellExecute = false };
            start.ArgumentList.Add(directory);
            StartDashboardProcess(start, "Windows Explorer");
        }
        catch (IOException)
        {
            MessageBox.Show(this, "The Commander data directory could not be opened.", "Remote Commander",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (UnauthorizedAccessException)
        {
            MessageBox.Show(this, "Windows denied access to the Commander data directory.", "Remote Commander",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void CopyDiagnostics()
    {
        var lines = LoadProfiles().Select(p =>
            p.IsolatedInstance
                ? $"{p.Name}: isolated, mcp={p.BackendPort}, configSha256={p.BackendConfigSha256}"
                : $"{p.Name}: v{p.Version}, generation={p.Generation}, backend={p.BackendPort}, router={p.RouterPort}, commit={p.Commit}");
        Clipboard.SetText(string.Join(Environment.NewLine, lines));
        MessageBox.Show(this, "Profile diagnostics copied to clipboard.", "Remote Commander",
            MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) http.Dispose();
        base.Dispose(disposing);
    }
}

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        if (args.Length == 1 && args[0] == "--notion-connect")
        {
            using var wizard = new NotionSetupForm();
            Application.Run(wizard);
            return;
        }
        Application.Run(new DashboardForm());
    }
}
