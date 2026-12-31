using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using LobbyLock.Core;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace LobbyLock
{
    /// <summary>Window = WebView2 hosting the HTML UI; tray icon; 1 s tick; bridge to AppController.</summary>
    internal sealed class MainForm : Form
    {
        private const string Host = "lobbylock.app";
        private readonly string _dataDir, _rootDir;
        private readonly bool _demo, _devtools;
        private readonly WebView2 _web = new() { Dock = DockStyle.Fill, DefaultBackgroundColor = Color.FromArgb(11, 15, 23) };
        private readonly NotifyIcon _tray = new();
        private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
        private readonly AppController _ctl;
        private RawCapture? _capture;
        private bool _webReady, _exiting, _trayHintShown;
        private string? _pendingState;
        /// <summary>#1: false while the window is in the tray or minimized; the page then gets no state and WebView2 no
        /// longer renders (its GPU use drops to zero). The latest state is held and sent when the window is shown.</summary>
        private bool _webShown = true;
        private readonly RegisteredWaitHandle _showWait;

        public MainForm(string dataDir, string rootDir, bool demo, bool devtools, EventWaitHandle showEvent)
        {
            _dataDir = dataDir;
            _rootDir = rootDir;
            _demo = demo;
            _devtools = devtools;
            Text = demo ? "LobbyLock (demo)" : "LobbyLock";
            BackColor = Color.FromArgb(11, 15, 23);
            MinimumSize = new Size(1040, 700);
            StartPosition = FormStartPosition.CenterScreen;
            var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1600, 900);
            Size = new Size(Math.Min(1440, area.Width - 80), Math.Min(900, area.Height - 60));
            using (var s = typeof(MainForm).Assembly.GetManifestResourceStream("app.ico"))
                if (s != null) Icon = new Icon(s);
            Controls.Add(_web);

            IFirewall fw = demo ? new MemoryFirewall() : new WinFirewall();
            _ctl = new AppController(dataDir, fw, demo ? null : new GameDetector(), Program.Version, demo, () => HighResClock.NowMs);
            _ctl.StateChanged += json =>
            {
                if (_webReady && _webShown) _web.CoreWebView2.PostWebMessageAsString(json);
                else _pendingState = json;   // not ready yet, or hidden (#1): only the latest state is kept
                UpdateTray(json);
            };
            _ctl.Notify += (title, text) =>
            {
                if (!Visible || WindowState == FormWindowState.Minimized || !ContainsFocus)
                    _tray.ShowBalloonTip(4000, title, text, ToolTipIcon.Info);
            };
            _ctl.HostCommand += OnHostCommand;

            SetupTray();
            // Sign-out / shutdown. SessionEnding is only the QUERY (another app can still cancel it), so nothing is
            // torn down there; the exit setting runs on SessionEnded, when the end is committed (review v0.1.3).
            Microsoft.Win32.SystemEvents.SessionEnding += OnSessionEnding;
            Microsoft.Win32.SystemEvents.SessionEnded += OnSessionEnded;
            // sleep/hibernate: restart observation and rebind the monitor before any restrictive write (review v0.1.9)
            Microsoft.Win32.SystemEvents.PowerModeChanged += (_, e) =>
            {
                if (e.Mode != Microsoft.Win32.PowerModes.Resume) return;
                try { BeginInvoke(new Action(() => { _ctl.NotifyResume("Windows resumed from sleep"); _capture?.ForceRebind(); })); } catch { }
            };
            _showWait = ThreadPool.RegisterWaitForSingleObject(showEvent, (_, _) =>
            {
                try { BeginInvoke(new Action(ShowFromTray)); } catch { }
            }, null, Timeout.Infinite, false);

            // #1: stop rendering in the tray and when minimized (Resize covers minimize/restore)
            VisibleChanged += (_, _) => UpdateWebVisibility();
            Resize += (_, _) => UpdateWebVisibility();

            _timer.Tick += (_, _) =>
            {
                try { _ctl.Tick(); }
                catch (Exception ex) { _ctl.Log("Tick failed: " + ex); }
            };
        }

        protected override async void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            _ctl.Start();
            if (!_demo)
            {
                try { WinFirewall.EnsureCaptureRule(Environment.ProcessPath ?? Application.ExecutablePath); }
                catch (Exception ex) { _ctl.Log("Could not add the packet-monitor firewall rule: " + ex.Message); }
                _capture = new RawCapture(
                    (t, p, isLocal) => _ctl.OnCapturedPacket(t, p, isLocal),
                    (running, err, gen) => { try { BeginInvoke(new Action(() => _ctl.SetCaptureStatus(running, err, gen))); } catch { } });
                try { _capture.Start(); }
                catch (Exception ex) { _ctl.SetCaptureStatus(false, ex.Message); }
            }
            _timer.Start();
            await InitWebAsync();
        }

        private async Task InitWebAsync()
        {
            try
            {
                var webDir = ExtractWebAssets();
                var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(_rootDir, "WebView2"));
                await _web.EnsureCoreWebView2Async(env);
                var core = _web.CoreWebView2;
                core.Settings.AreDevToolsEnabled = _devtools;
                core.Settings.AreDefaultContextMenusEnabled = _devtools;
                core.Settings.IsZoomControlEnabled = false;
                core.Settings.IsStatusBarEnabled = false;
                core.Settings.AreBrowserAcceleratorKeysEnabled = _devtools;
                core.SetVirtualHostNameToFolderMapping(Host, webDir, CoreWebView2HostResourceAccessKind.Deny);
                core.WebMessageReceived += (_, a) =>
                {
                    string? msg = null;
                    try { msg = a.TryGetWebMessageAsString(); } catch { }
                    if (msg != null) _ctl.HandleCommand(msg);
                };
                // the UI never navigates away and never opens addresses of its own (issue #012): anything outside the
                // app's virtual host, and every new-window request, is cancelled and not opened. Fixed links (donate)
                // go through host commands instead.
                core.NavigationStarting += (_, a) =>
                {
                    if (!ExternalLinks.IsAppNavigation(a.Uri, Host))
                    {
                        a.Cancel = true;
                        _ctl.Log("Blocked a navigation away from the app window");
                    }
                };
                core.NewWindowRequested += (_, a) => { a.Handled = true; _ctl.Log("Blocked a new-window request from the app window"); };
                // links to other installed apps (mailto:, ms-settings:, custom schemes) are never launched (issue #012 follow-up)
                // The event needs ICoreWebView2_18 (runtime 1.0.1823+); an older runtime throws on subscribe. Only that case
                // is caught: the navigation, new-window and CSP restrictions still apply, so the UI keeps loading.
                try { core.LaunchingExternalUriScheme += (_, a) => { a.Cancel = true; _ctl.Log("Blocked an external app link from the app window"); }; }
                catch (Exception ex) when (IsUnsupportedWebViewApi(ex))
                {
                    _ctl.Log("WebView2 runtime too old for the external-app-link block; other link restrictions still apply");
                }
                core.NavigationCompleted += (_, a) =>
                {
                    // ready only after OUR page loaded; a failed or blocked navigation leaves the current state as it is
                    if (!a.IsSuccess || !ExternalLinks.IsAppNavigation(core.Source, Host)) return;
                    _webReady = true;
                    if (_pendingState != null) { core.PostWebMessageAsString(_pendingState); _pendingState = null; }
                };
                core.Navigate($"https://{Host}/index.html");
            }
            catch (WebView2RuntimeNotFoundException)
            {
                _ctl.Log("WebView2 runtime missing");
                if (MessageBox.Show("LobbyLock needs the Microsoft Edge WebView2 Runtime (included in Windows 11).\n\nOpen the download page?",
                        "LobbyLock", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
                    OpenExternal(ExternalLinks.WebView2Download);
                ExitApp();
            }
            catch (Exception ex)
            {
                _ctl.Log("UI failed to start: " + ex);
                MessageBox.Show("The LobbyLock window could not start:\n" + ex.Message, "LobbyLock", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        /// <summary>Write the embedded HTML/JS/CSS to a per-version folder served by WebView2.</summary>
        private string ExtractWebAssets()
        {
            var dir = Path.Combine(_rootDir, "web", Program.Version + (Debugger.IsAttached ? "-dev" : ""));
            Directory.CreateDirectory(dir);
            var asm = Assembly.GetExecutingAssembly();
            foreach (var name in asm.GetManifestResourceNames())
            {
                if (!name.StartsWith("web/", StringComparison.Ordinal)) continue;
                var file = Path.Combine(dir, name.Substring(4));
                using var s = asm.GetManifestResourceStream(name)!;
                using var ms = new MemoryStream();
                s.CopyTo(ms);
                var bytes = ms.ToArray();
                if (File.Exists(file) && new FileInfo(file).Length == bytes.Length && File.ReadAllBytes(file).AsSpan().SequenceEqual(bytes)) continue;
                File.WriteAllBytes(file, bytes);
            }
            return dir;
        }

        // ------------------------------------------------------------ host commands

        private void OnHostCommand(string cmd)
        {
            try
            {
                switch (cmd)
                {
                    case "exportFeedback":
                    {
                        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                        var info = new Dictionary<string, string>
                        {
                            ["os"] = RuntimeInformation.OSDescription,
                            ["osVersion"] = Environment.OSVersion.VersionString,
                            ["arch"] = RuntimeInformation.OSArchitecture.ToString(),
                            ["dotnet"] = RuntimeInformation.FrameworkDescription,
                            ["webview2"] = SafeWebViewVersion(),
                            ["culture"] = System.Globalization.CultureInfo.CurrentCulture.Name,
                        };
                        var path = _ctl.ExportFeedback(desktop, info);
                        Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
                        break;
                    }
                    case "openDataFolder":
                        Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_dataDir}\"") { UseShellExecute = true });
                        break;
                    case "openDemo":
                        Process.Start(new ProcessStartInfo(Environment.ProcessPath ?? Application.ExecutablePath, "--demo") { UseShellExecute = true });
                        break;
                    case "openFirewall":
                        // Windows Defender Firewall with Advanced Security
                        Process.Start(new ProcessStartInfo("wf.msc") { UseShellExecute = true });
                        break;
                    case "openDonate":
                        OpenExternal(AppController.DonateUrl);   // fixed address, default browser
                        break;
                }
            }
            catch (Exception ex) { _ctl.Log($"Host command {cmd} failed: {ex.Message}"); }
        }

        private static string SafeWebViewVersion()
        {
            try { return CoreWebView2Environment.GetAvailableBrowserVersionString(); } catch { return "?"; }
        }

        /// <summary>The installed WebView2 runtime lacks a newer interface (Microsoft: handle NotImplementedException /
        /// E_NOINTERFACE when using newer APIs). Anything else is a real error and is not treated as "unsupported".</summary>
        private static bool IsUnsupportedWebViewApi(Exception ex) =>
            ex is NotImplementedException || ex is InvalidCastException
            || (ex is COMException && (uint)ex.HResult == 0x80004002);   // E_NOINTERFACE

        /// <summary>Official Buy Me a Coffee cup for the tray item (embedded web asset); null = text only.</summary>
        private static Image? LoadBmcCup()
        {
            try
            {
                using var s = typeof(MainForm).Assembly.GetManifestResourceStream("web/bmc-cup.png");
                if (s == null) return null;
                using var img = Image.FromStream(s);
                return new Bitmap(img, new Size(16, 16));
            }
            catch { return null; }
        }

        private static void OpenExternal(string url)
        {
            if (!ExternalLinks.IsAllowed(url)) return;   // exact known addresses only (issue #012)
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch { }
        }

        // ------------------------------------------------------------ tray

        private ToolStripMenuItem? _miFilter, _miPause;
        private ContextMenuStrip? _trayMenu;   // owned here, disposed in Cleanup with its image
        private Image? _bmcCup;

        private void SetupTray()
        {
            _tray.Icon = Icon;
            _tray.Text = "LobbyLock";
            _tray.Visible = true;
            var menu = new ContextMenuStrip();
            menu.Items.Add("Open LobbyLock", null, (_, _) => ShowFromTray());
            _miFilter = new ToolStripMenuItem("Filter on", null, (_, _) =>
                _ctl.HandleCommand("{\"cmd\":\"setFilter\",\"value\":" + (!_ctl.Settings.FilterOn).ToString().ToLowerInvariant() + "}"));
            _miPause = new ToolStripMenuItem("Pause 30 min", null, (_, _) =>
            {
                bool paused = _ctl.Settings.PauseUntilUtc is DateTime u && u > DateTime.UtcNow;
                _ctl.HandleCommand(paused ? "{\"cmd\":\"pause\",\"minutes\":0}" : "{\"cmd\":\"pause\",\"minutes\":30}");
            });
            menu.Items.Add(_miFilter);
            menu.Items.Add(_miPause);
            menu.Items.Add(new ToolStripSeparator());
            _trayMenu = menu;
            _bmcCup = LoadBmcCup();
            var miDonate = new ToolStripMenuItem("Support LobbyLock", _bmcCup, (_, _) => OpenExternal(AppController.DonateUrl));
            menu.Items.Add(miDonate);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, (_, _) => ExitApp());
            menu.Opening += (_, _) =>
            {
                bool es = _ctl.Settings.Lang == "es";
                bool paused = _ctl.Settings.PauseUntilUtc is DateTime u && u > DateTime.UtcNow;
                menu.Items[0].Text = es ? "Abrir LobbyLock" : "Open LobbyLock";
                _miFilter.Checked = _ctl.Settings.FilterOn;
                _miFilter.Text = es ? "Filtro activo" : "Filter on";
                _miPause.Enabled = _ctl.Settings.FilterOn;
                _miPause.Text = paused ? (es ? "Reanudar filtro" : "Resume filter") : (es ? "Pausar 30 min" : "Pause 30 min");
                miDonate.Text = es ? "Apoyar LobbyLock" : "Support LobbyLock";
                // say what Exit does to the block rules, so it is never a surprise
                string exitText = es ? "Salir" : "Exit";
                if (_ctl.Settings.FilterOn && !_demo)
                    exitText += _ctl.Settings.OnExit switch
                    {
                        ExitModes.Keep => paused ? (es ? " (las reglas quedan como están)" : " (rules stay as they are)")
                                                 : (es ? " (el bloqueo sigue activo)" : " (blocking stays on)"),
                        ExitModes.Remove => es ? " (borra las reglas)" : " (removes the rules)",
                        _ => es ? " (apaga el bloqueo)" : " (turns blocking off)",
                    };
                menu.Items[menu.Items.Count - 1].Text = exitText;
            };
            _tray.ContextMenuStrip = menu;
            _tray.DoubleClick += (_, _) => ShowFromTray();
        }

        private void UpdateTray(string json)
        {
            try
            {
                var s = _ctl.Settings;
                bool paused = s.PauseUntilUtc is DateTime u && u > DateTime.UtcNow;
                var m = _ctl.Engine.ConfirmedMatch;
                var text = "LobbyLock: " + (!s.FilterOn ? "filter off" : paused ? "paused" : "filter on");
                if (m != null) text += " | " + m.City + (m.LatencyMs != null ? $" {m.LatencyMs:0} ms" : "");
                _tray.Text = text.Length > 63 ? text.Substring(0, 63) : text;
            }
            catch { }
        }

        /// <summary>#1: the WebView2 control only renders while the window can be seen. Setting the control's Visible
        /// sets its controller's IsVisible, which stops Chromium's rendering (and its GPU work) while false.</summary>
        private void UpdateWebVisibility()
        {
            bool show = Visible && WindowState != FormWindowState.Minimized;
            if (show == _webShown) return;
            try
            {
                _web.Visible = show;
                _webShown = show;   // only after the change took effect, so a failed change is retried next time
                if (show && _webReady && _pendingState != null)
                {
                    _web.CoreWebView2.PostWebMessageAsString(_pendingState);
                    _pendingState = null;
                }
            }
            catch (Exception ex) { _ctl.Log("Window visibility change failed: " + ex.Message); }
        }

        private void ShowFromTray()
        {
            Show();
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Activate();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_exiting && e.CloseReason == CloseReason.WindowsShutDown)
            {
                // part of the end-session QUERY: it can still be cancelled, so tear nothing down here.
                // SessionEnded (committed) or OnFormClosed (the window really closes) applies the exit setting.
                base.OnFormClosing(e);
                return;
            }
            if (!_exiting && e.CloseReason != CloseReason.UserClosing)
            {
                // Task Manager "End task", application exit: the window is really closing
                Cleanup();
                base.OnFormClosing(e);
                return;
            }
            if (!_exiting && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true; // keep measuring in the tray
                Hide();
                if (!_trayHintShown)
                {
                    _trayHintShown = true;
                    bool es = _ctl.Settings.Lang == "es";
                    _tray.ShowBalloonTip(4000, "LobbyLock",
                        es ? "Sigue funcionando en la bandeja. Clic derecho en el icono para salir."
                           : "Still running in the tray. Right-click the icon to exit.", ToolTipIcon.Info);
                }
                return;
            }
            base.OnFormClosing(e);
        }

        private void OnSessionEnding(object? sender, Microsoft.Win32.SessionEndingEventArgs e)
        {
            // query only: may still be cancelled by another app, keep running
            try { _ctl.Log("Windows asks to end the session (" + e.Reason + "); waiting for it to be committed"); } catch { }
        }

        private void OnSessionEnded(object? sender, Microsoft.Win32.SessionEndedEventArgs e)
        {
            // committed: runs on the SystemEvents thread; AppController.Shutdown is locked and once-only
            try { _ctl.Log("Windows session ended (" + e.Reason + ")"); } catch { }
            try { _ctl.Shutdown(); } catch { }
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            Cleanup(); // covers every way the window really closes
            base.OnFormClosed(e);
        }

        private int _cleanupState;

        /// <summary>Stop everything and apply the exit setting. Once only, from any thread.</summary>
        private void Cleanup()
        {
            if (System.Threading.Interlocked.Exchange(ref _cleanupState, 1) == 1) return;
            _exiting = true;
            try { _timer.Stop(); } catch { }
            try { Microsoft.Win32.SystemEvents.SessionEnding -= OnSessionEnding; } catch { }
            try { Microsoft.Win32.SystemEvents.SessionEnded -= OnSessionEnded; } catch { }
            try { _capture?.Dispose(); } catch { }
            try { _ctl.Shutdown(); } catch (Exception ex) { try { _ctl.Log("Shutdown failed: " + ex.Message); } catch { } }
            try { _showWait.Unregister(null); } catch { }
            try { _tray.Visible = false; _tray.Dispose(); } catch { }
            try { _trayMenu?.Dispose(); } catch { }
            try { _bmcCup?.Dispose(); } catch { }
        }

        private void ExitApp()
        {
            Cleanup();
            Close();
            Application.Exit();
        }
    }
}
