using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;

public enum ScanSessionState { Idle, Scanning, Cancelling, Paused }

public sealed class ScanSessionHost {
    private readonly IFileEnumerator enumerator;
    private readonly IEntryAnalyzer analyzer;
    private readonly List<string> currentRoots = new List<string>();
    private ScanEngine engine;
    private string root = "", lastRefusal = "";
    private int generation, delivered;
    private ScanSessionState state = ScanSessionState.Idle;
    private bool finalized;

    public ScanSessionHost() : this(null, null) { }
    public ScanSessionHost(IFileEnumerator enumerator, IEntryAnalyzer analyzer) {
        this.enumerator = enumerator; this.analyzer = analyzer;
    }

    public ScanSessionState State { get { return state; } }
    public int Generation { get { return generation; } }
    public string Root { get { return root; } }
    public IList<string> Roots { get { return currentRoots.AsReadOnly(); } }
    public string LastRefusal { get { return lastRefusal; } }
    public int Delivered { get { return delivered; } }
    public bool HadIncomplete { get; private set; }
    public ScanProgress Progress { get { ScanEngine e = engine; return e == null ? new ScanProgress() : e.Progress; } }
    public string LastError { get { ScanEngine e = engine; return e == null ? "" : e.LastError; } }
    public bool IsRunning { get { ScanEngine e = engine; return e != null && !e.HasExited; } }
    public bool IsDrained { get { ScanEngine e = engine; return e == null || (e.HasExited && e.PendingBatches == 0); } }
    public bool IsBusy { get { return !IsDrained; } }
    public bool IsPaused { get { ScanEngine e = engine; return e != null && !e.HasExited && e.IsParked; } }
    public bool CanContinue { get { return IsPaused; } }
    public string ResumeBlocked { get { ScanEngine e = engine; return e == null ? "" : e.ResumeBlocked; } }
    public bool IsSettled {
        get { ScanEngine e = engine; return e == null || ((e.HasExited || e.IsParked) && e.PendingBatches == 0); }
    }
    public bool ProducerIsBackground { get { ScanEngine e = engine; return e == null || e.ProducerIsBackground; } }

    private bool Refuse(string msg, out string why) { why = lastRefusal = msg; return false; }

    public bool Start(string scanRoot, ScanBudget budget, out string why) {
        return StartTargets(new string[] { scanRoot }, budget, out why);
    }

    public bool StartTargets(IList<string> roots, ScanBudget budget, out string why) {
        why = "";
        if (IsPaused && !ReleasePausedCursor()) return Refuse("暂停中的游标未能及时释放，已拒绝启动新扫描", out why);
        if (IsBusy) return Refuse("上一轮扫描尚未结束（" + state + "），已拒绝启动新扫描", out why);
        if (roots == null || roots.Count == 0) return Refuse("扫描路径为空", out why);

        List<string> normalized = new List<string>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < roots.Count; i++) {
            string raw = roots[i];
            if (String.IsNullOrEmpty(raw) || raw.Trim().Length == 0) return Refuse("扫描路径为空", out why);
            string norm = NormalizeScanRoot(raw);
            if (norm.Length == 0 || !PathGuard.IsLocalDrivePath(norm)) return Refuse("扫描路径无效（仅支持本地磁盘路径）：" + raw, out why);
            if (PathGuard.HasAnyReparseComponent(norm)) return Refuse("扫描根目录或其上级路径不能是符号链接或重解析点：" + raw, out why);
            if (!Directory.Exists(norm)) return Refuse("目录不存在或无法访问：" + raw, out why);
            if (PathGuard.IsReparsePoint(norm)) return Refuse("扫描根目录不能是符号链接或重解析点：" + raw, out why);
            if (seen.Add(norm)) normalized.Add(norm);
        }
        if (normalized.Count == 0) return Refuse("扫描路径为空", out why);

        PathPool.Clear();
        engine = new ScanEngine(normalized, budget, enumerator, analyzer);
        currentRoots.Clear(); currentRoots.AddRange(normalized);
        root = normalized[0]; generation++; delivered = 0;
        finalized = HadIncomplete = false;
        state = ScanSessionState.Scanning; lastRefusal = "";
        engine.Start();
        return true;
    }

    public static string NormalizeScanRoot(string rawRoot) {
        string trimmed = String.IsNullOrEmpty(rawRoot) ? "" : rawRoot.Trim();
        if (trimmed.Length == 0) return "";
        if (trimmed.Length == 2 && trimmed[1] == ':') trimmed += "\\";
        try {
            string full = Path.GetFullPath(trimmed), pathRoot = Path.GetPathRoot(full);
            bool isRoot = !String.IsNullOrEmpty(pathRoot) && String.Equals(full, pathRoot, StringComparison.OrdinalIgnoreCase);
            return isRoot ? pathRoot : full.TrimEnd('\\', '/');
        } catch { return ""; }
    }

    public int Pump(List<ListRow> into, int maxBatches, int maxRows) {
        ScanEngine e = engine;
        if (e == null || into == null) return 0;
        int added = 0, batches = 0; ScanBatch b;
        while (batches < maxBatches && added < maxRows && e.TryTakeBatch(out b, 0)) {
            into.AddRange(b.Rows); added += b.Rows.Count; batches++;
        }
        delivered += added;
        return added;
    }

    public void RequestCancel() {
        ScanEngine e = engine;
        if (e != null && !e.HasExited) { state = ScanSessionState.Cancelling; e.RequestCancel(); }
    }

    public bool TryFinalize(out ScanProgress final) {
        final = null;
        ScanEngine e = engine;
        if (e == null || finalized || !((e.HasExited || e.IsParked) && e.PendingBatches == 0)) return false;
        finalized = true;
        state = e.HasExited ? ScanSessionState.Idle : ScanSessionState.Paused;
        final = e.Progress;
        HadIncomplete = !final.IsScanExhaustive || final.RowsDropped > 0
            || final.Failed > 0 || final.ContentUnverified > 0 || e.LastError.Length > 0;
        return true;
    }

    public bool TryContinue(out string why) {
        why = "";
        ScanEngine e = engine;
        if (e == null) { why = "还没有扫描过，没有可继续的内容。"; return false; }
        if (e.HasExited) { why = e.ResumeBlocked.Length > 0 ? e.ResumeBlocked : "上一轮扫描已经结束，无法继续。"; return false; }
        if (!e.IsParked) { why = "当前不在「可继续」状态。"; return false; }
        if (!e.RequestResume()) { why = e.ResumeBlocked.Length > 0 ? e.ResumeBlocked : "继续分析未被接受（状态已变化）。"; return false; }
        state = ScanSessionState.Scanning; finalized = false;
        return true;
    }

    public bool ReleasePausedCursor() {
        ScanEngine e = engine; return e == null || e.HasExited || Shutdown(TimeSpan.FromSeconds(3));
    }

    public bool Shutdown(TimeSpan graceful) {
        ScanEngine e = engine;
        if (e == null) return true;
        bool exited = e.HasExited;
        if (!exited) {
            state = ScanSessionState.Cancelling; e.RequestCancel();
            if (!(exited = e.WaitForExit(graceful))) { e.StopConsuming(); exited = e.WaitForExit(TimeSpan.FromSeconds(2)); }
        }
        if (exited) e.AbandonPending();
        return exited;
    }

    public void Reset() {
        ScanEngine e = engine;
        if (e != null && !e.HasExited) {
            state = ScanSessionState.Cancelling; e.RequestCancel(); e.StopConsuming();
            if (!e.WaitForExit(TimeSpan.FromSeconds(3))) return;
        }
        if (e != null) e.AbandonPending();
        engine = null; currentRoots.Clear(); root = "";
        state = ScanSessionState.Idle; finalized = HadIncomplete = false; delivered = 0;
    }

    private static double Clamp(double v, double min, double max) { return v < min ? min : (v > max ? max : v); }

    public static ScanBudget BudgetFromEnvironment(string spec) {
        ScanBudget b = new ScanBudget {
            MaxTopLevelEntries = 5000000, MaxAnalyzedEntries = 5000000, MaxSessionRows = 5000000,
            MaxFileStats = 5000000, MaxDirVisits = 2000000, MaxHashBytes = 2L * 1024 * 1024 * 1024,
            MaxDuration = TimeSpan.FromHours(2), MaxParkedDuration = TimeSpan.FromMinutes(10),
            BatchSize = 512, MaxPendingBatches = 256, MaxPendingRows = 131072
        };
        if (String.IsNullOrEmpty(spec) || spec.Trim().Length == 0) return b;
        foreach (string raw in spec.Split(new char[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries)) {
            int eq = raw.IndexOf('='); double num = 0.0;
            bool ok = eq > 0 && double.TryParse(
                raw.Substring(eq + 1).Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out num);
            if (!ok || double.IsNaN(num) || double.IsInfinity(num) || num <= 0.0) continue;
            switch (raw.Substring(0, eq).Trim().ToLowerInvariant()) {
                case "entries": b.MaxTopLevelEntries = (int)Clamp(num, 1, 5000000); break;
                case "analyzed": b.MaxAnalyzedEntries = (int)Clamp(num, 1, 5000000); break;
                case "files": b.MaxFileStats = (long)Clamp(num, 1, 5000000); break;
                case "dirs": b.MaxDirVisits = (long)Clamp(num, 1, 5000000); break;
                case "hash": b.MaxHashBytes = (long)Clamp(num * 1048576.0, 1, 17179869184.0); break;
                case "time": b.MaxDuration = TimeSpan.FromSeconds(Clamp(num, 0.1, 86400.0)); break;
                case "rows": b.MaxPendingRows = (int)Clamp(num, 1, 65536); break;
                case "batch": b.BatchSize = (int)Clamp(num, 1, 4096); break;
                case "sessionrows": b.MaxSessionRows = (int)Clamp(num, 1, 5000000); break;
                case "park": b.MaxParkedDuration = TimeSpan.FromSeconds(Clamp(num, 0.1, 3600.0)); break;
            }
        }
        return b;
    }
}
