using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Forms;

namespace LobbyLock
{
    internal static class Program
    {
        public const string Version = "0.2.10";

        [STAThread]
        private static int Main(string[] args)
        {
            bool demo = args.Any(a => a.Equals("--demo", StringComparison.OrdinalIgnoreCase));
            bool devtools = args.Any(a => a.Equals("--devtools", StringComparison.OrdinalIgnoreCase));

            if (args.Any(a => a.Equals("--cleanup", StringComparison.OrdinalIgnoreCase)))
            {
                bool quiet = args.Any(a => a.Equals("--quiet", StringComparison.OrdinalIgnoreCase));
                try
                {
                    var res = WinFirewall.RemoveEverything();
                    // a disable is never reported as a removal; anything not removed is a distinct, non-zero outcome
                    if (!quiet)
                        MessageBox.Show(res.Complete
                                ? $"Removed {res.Removed} LobbyLock firewall rule(s)."
                                : $"Removed {res.Removed} LobbyLock firewall rule(s). {res.Disabled} could only be turned off (another rule shares the name), " +
                                  $"and {res.Unresolved} could not be confirmed as LobbyLock's and were left unchanged. Check them in Windows Firewall (group \"LobbyLock\").",
                            "LobbyLock", MessageBoxButtons.OK, res.Complete ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    return res.Complete ? 0 : 2;
                }
                catch (Exception ex)
                {
                    if (!quiet) MessageBox.Show("Cleanup failed: " + ex.Message, "LobbyLock", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    return 1;
                }
            }

            string mode = demo ? "demo" : "main";
            using var mutex = new Mutex(true, @"Local\LobbyLock." + mode, out bool first);
            using var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\LobbyLock.show." + mode);
            if (!first)
            {
                showEvent.Set(); // bring the running window to the front
                return 0;
            }

            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "LobbyLock");
            var dataDir = demo ? Path.Combine(root, "demo") : root;
            Directory.CreateDirectory(dataDir);

            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException += (_, e) => CrashLog(dataDir, e.Exception, fatal: false);   // logged; the app keeps running
            AppDomain.CurrentDomain.UnhandledException += (_, e) => CrashLog(dataDir, e.ExceptionObject as Exception, fatal: e.IsTerminating);
            Application.Run(new MainForm(dataDir, root, demo, devtools, showEvent));
            return 0;
        }

        private static void CrashLog(string dir, Exception? ex, bool fatal)
        {
            try { File.AppendAllText(Path.Combine(dir, "crash.log"), DateTime.Now.ToString("s") + "  " + ex + Environment.NewLine); }
            catch { }
            // marker read at next start: tells a crash apart from End task / power loss (Core.ExitCause);
            // only for errors that end the process, so a later End task is not reported as a crash
            if (fatal) try { File.WriteAllText(Path.Combine(dir, LobbyLock.Core.ExitCause.CrashMarkerName),
                                                LobbyLock.Core.ExitCause.MarkerText(LobbyLock.Core.AppController.ProcessRunId, DateTime.UtcNow)); }
            catch { }
        }
    }
}
