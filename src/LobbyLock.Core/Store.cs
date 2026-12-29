using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LobbyLock.Core
{
    public sealed class PersistedState
    {
        [JsonPropertyName("version")] public int Version { get; set; } = 1;
        [JsonPropertyName("settings")] public Settings Settings { get; set; } = new();
        [JsonPropertyName("stats")] public List<RegionStat> Stats { get; set; } = new();
        [JsonPropertyName("history")] public List<MatchRecord> History { get; set; } = new();
        [JsonPropertyName("appliedFingerprint")] public string? AppliedFingerprint { get; set; }
        /// <summary>False while LobbyLock runs; true after a clean exit. False at startup = it crashed or was killed.</summary>
        [JsonPropertyName("cleanExit")] public bool CleanExit { get; set; } = true;
        /// <summary>Last time the running app saved its state (about every 30 s): tells a Windows restart apart.</summary>
        [JsonPropertyName("lastAliveUtc")] public DateTime? LastAliveUtc { get; set; }
        /// <summary>Id of the session that last ran (matches the crash marker it may leave).</summary>
        [JsonPropertyName("runId")] public string? RunId { get; set; }
    }

    public enum PreviousExit { Clean, Crashed, NotRecorded, NotRecordedSinceRestart }

    /// <summary>How the previous session ended. Only a CRASH can be recorded positively (a fatal-error marker carrying
    /// the session id). Anything else that skipped the exit step (End task in Task Manager, a forced shutdown, power
    /// loss) leaves no trace, so it is reported as "not recorded, cause unknown", never diagnosed by elimination
    /// (review v0.1.9). A boot later than the last save is reported as a hint only.</summary>
    public static class ExitCause
    {
        public const string CrashMarkerName = "crash.marker";
        /// <summary>Written only when a reported marker could not be deleted: holds its run id so the next start does
        /// not report the same crash again.</summary>
        public const string SeenMarkerName = "crash.marker.reported";
        private const string MarkerTag = "LobbyLockCrash v1 ";

        public static string MarkerText(string runId, DateTime utc) => MarkerTag + runId + " " + utc.ToUniversalTime().ToString("o");

        public static bool TryParseMarker(string? text, out string runId, out DateTime utc)
        {
            runId = ""; utc = default;
            if (text == null || !text.StartsWith(MarkerTag, StringComparison.Ordinal)) return false;
            var parts = text.Substring(MarkerTag.Length).Trim().Split(' ');
            if (parts.Length != 2 || parts[0].Length < 8) return false;
            if (!DateTime.TryParse(parts[1], null, System.Globalization.DateTimeStyles.RoundtripKind, out utc)) return false;
            runId = parts[0];
            utc = utc.ToUniversalTime();
            return true;
        }

        /// <param name="markerRunId">Run id from a VALID marker, or null (no marker / malformed).</param>
        public static PreviousExit Classify(bool cleanExit, string? stateRunId, DateTime? lastAliveUtc, DateTime bootUtc,
                                            string? markerRunId, DateTime? markerUtc)
        {
            // the marker belongs to the last session if it carries its id, or if it is newer than the last save of a
            // recorded session (a crash before the next session's first save). With no recorded session (state missing
            // or reset) a marker from another session is insufficient evidence: cause unknown, never "crashed" (review
            // v0.1.9 F05). An older marker from another session is ignored.
            bool lastSessionCrashed = markerRunId != null &&
                (markerRunId == stateRunId
                 || (stateRunId != null && markerUtc is DateTime m && lastAliveUtc is DateTime a && m > a));
            if (lastSessionCrashed) return PreviousExit.Crashed;
            if (cleanExit) return PreviousExit.Clean;
            if (lastAliveUtc is DateTime alive && bootUtc > alive) return PreviousExit.NotRecordedSinceRestart;
            return PreviousExit.NotRecorded;
        }
    }

    /// <summary>JSON state file with atomic replace. A corrupt file is kept aside, never silently lost.</summary>
    public sealed class Store
    {
        private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
        private readonly object _gate = new();

        public Store(string dir)
        {
            Dir = dir;
            Directory.CreateDirectory(dir);
        }

        public string Dir { get; }
        public string StatePath => Path.Combine(Dir, "state.json");
        public string FeedCachePath => Path.Combine(Dir, "regions-downloaded.json.gz");
        public string LogDir => Path.Combine(Dir, "logs");

        public PersistedState Load(Action<string>? log = null)
        {
            lock (_gate)
            {
                if (!File.Exists(StatePath)) return New();
                try
                {
                    var st = JsonSerializer.Deserialize<PersistedState>(File.ReadAllText(StatePath, Encoding.UTF8)) ?? New();
                    st.Settings ??= new Settings();
                    st.Settings.Normalize();
                    st.Stats ??= new List<RegionStat>();
                    st.History ??= new List<MatchRecord>();
                    return st;
                }
                catch (Exception ex)
                {
                    var bad = StatePath + ".corrupt-" + DateTime.Now.ToString("yyyyMMdd-HHmmss");
                    try { File.Move(StatePath, bad); } catch { /* keep going with defaults */ }
                    log?.Invoke($"State file was unreadable ({ex.Message}); saved it as {Path.GetFileName(bad)} and started fresh.");
                    return New();
                }
            }
        }

        public void Save(PersistedState state)
        {
            lock (_gate)
            {
                var tmp = StatePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(state, Json), new UTF8Encoding(false));
                File.Move(tmp, StatePath, true);
            }
        }

        private static PersistedState New()
        {
            var s = new PersistedState();
            s.Settings.Normalize();
            return s;
        }
    }

    /// <summary>Daily text log, English, thread-safe; keeps 14 days.</summary>
    public sealed class FileLog
    {
        private readonly string _dir;
        private readonly object _gate = new();

        public FileLog(string dir)
        {
            _dir = dir;
            Directory.CreateDirectory(dir);
            try
            {
                foreach (var f in Directory.GetFiles(dir, "lobbylock-*.log"))
                    if (File.GetLastWriteTimeUtc(f) < DateTime.UtcNow.AddDays(-14)) File.Delete(f);
            }
            catch { /* best effort */ }
        }

        public string CurrentPath => Path.Combine(_dir, "lobbylock-" + DateTime.Now.ToString("yyyyMMdd") + ".log");

        public void Write(string message)
        {
            lock (_gate)
            {
                try { File.AppendAllText(CurrentPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "  " + message + Environment.NewLine); }
                catch { /* logging must never crash the app */ }
            }
        }
    }
}