using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ABS = AnalysisBudgetState;
using Outcome = EnumerationOutcome;
using Rem = RemainderState;
using RFE = RecursiveFileEnumerator;
using SR = ScanStopReason;
public enum EntryState { Discovered, Analyzed, Failed, NotAnalyzed }
public enum EnumerationOutcome { NotStarted, InProgress, Completed, TruncatedByBudget, Cancelled, Failed }
public enum RemainderState { Unknown = 0, None, Exists }
public enum ScanStopReason {
    None = 0, Completed, TopLevelBudget, AnalysisBudget, TimeBudget, Cancelled, EnumerationFailed, ParkTimeout, FatalError
}
public sealed class ScanBudget {
    public bool Recursive;
    public int MaxTopLevelEntries = 20000, MaxAnalyzedEntries = 20000, MaxSessionRows = 200000;
    public int MaxPendingBatches = 8, MaxPendingRows = 4096, BatchSize = 64, DirSizeMaxFiles = 5000, DirSizeMaxDirs = 20000;
    public long MaxHashBytes = 256L * 1024 * 1024, MaxFileStats = 200000, MaxDirVisits = 200000;
    public TimeSpan MaxDuration = TimeSpan.FromSeconds(20), MaxParkedDuration = TimeSpan.FromSeconds(60);
}
public sealed class ScanProgress {
    public EnumerationOutcome Enumeration = Outcome.NotStarted;
    public ScanStopReason Stop = SR.None, SliceStop;
    public RemainderState Remainder = Rem.Unknown;
    public int Discovered, Analyzed, Failed, NotAnalyzed, ContentUnverified, FilesDiscovered, DirectoryEntries;
    public long BytesAnalyzed, HashBytesUsed, FileStats, DirVisits;
    public int BatchesProduced, RowsProduced, RowsDelivered, RowsDropped, BatchesPending, RowsPending, BatchesDropped;
    public bool Resumable, HashBudgetExhausted;
    public int Rounds = 1, ParkSeconds;
    public string ResumeBlocked = "", CurrentPath = "";
    public long SessionRowsLimit, FileStatsLimit, DirVisitsLimit, HashBytesLimit;
    public ScanCoverage Coverage;
    private bool DoneStop { get { return Stop == SR.Completed || Stop == SR.None; } }
    public bool EnumerationCompleted { get { return Enumeration == Outcome.Completed; } }
    public bool HasKnownTotal { get { return EnumerationCompleted && NotAnalyzed == 0; } }
    public bool RemainderPossible { get { return Remainder != Rem.None; } }
    public bool AllDiscoveredProcessed { get { return NotAnalyzed == 0; } }
    public bool EvidenceComplete { get { return ContentUnverified == 0; } }
    public bool HadAnalysisFailures { get { return Failed > 0; } }
    public bool IsScanExhaustive { get { return EnumerationCompleted && NotAnalyzed == 0 && DoneStop; } }
    internal ScanProgress Clone() { return (ScanProgress)MemberwiseClone(); }
}
public sealed class ScanBatch { public int Index; public readonly List<ListRow> Rows = new List<ListRow>(); }
public interface IFileEnumerator { IEnumerable<FsEntry> Enumerate(string directory); }
public sealed class FsEntry {
    public string FullName = "", Name = "", MetadataError = "";
    internal string InternedParentDir;
    public bool IsDirectory;
    public long Length;
    public DateTime LastWriteUtc;
    public FileAttributes Attributes;
    public bool IsReparse { get { return (Attributes & FileAttributes.ReparsePoint) != 0; } }
}
public sealed class ScanCoverage {
    public string Root = "", CurrentDirectory = "";
    public int DirectoriesStarted, DirectoriesCompleted, UnreadableDirectories;
    public int ReparseSkipped, MetadataFailures, PendingDirectories;
    public bool Closed;
    public string[] PriorityPaths = new string[0], PendingPaths = new string[0], SkippedPaths = new string[0];
}
internal static class EngineWin32 {
    private const string K32 = "kernel32.dll";
    private const CharSet U = CharSet.Unicode;
    internal static readonly IntPtr INVALID = new IntPtr(-1);
    internal const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu, DELETE = 0x00010000u, FILE_READ_ATTRIBUTES = 0x80u;
    internal const uint GENERIC_READ = 0x80000000u, GENERIC_WRITE = 0x40000000u;
    internal const uint SHARE_READ = 1u, SHARE_WRITE = 2u, SHARE_DELETE = 4u, SHARE_ALL = 7u;
    internal const uint OPEN_EXISTING = 3u, OPEN_ALWAYS = 4u, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
    internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u, FILE_FLAG_WRITE_THROUGH = 0x80000000u;
    internal const uint FILE_ATTRIBUTE_READONLY = 0x01u, FILE_ATTRIBUTE_DIRECTORY = 0x10u, FILE_ATTRIBUTE_REPARSE_POINT = 0x400u;
    internal const int FindExInfoBasic = 1, FindExSearchNameMatch = 0, FIND_FIRST_EX_LARGE_FETCH = 2;
    internal const int ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3, ERROR_ACCESS_DENIED = 5, ERROR_NO_MORE_FILES = 18;
    internal const int FileRenameInfo = 3, FileDispositionInfo = 4, FileDispositionInfoEx = 21;
    internal const long MaxValidFileTime = 2650467743999999999L;
    private static volatile bool posixDeleteUnsupported;
    [StructLayout(LayoutKind.Sequential)] internal struct BY_HANDLE_FILE_INFORMATION {
        public uint dwFileAttributes, ftCreationLow, ftCreationHigh, ftAccessLow, ftAccessHigh, ftWriteLow, ftWriteHigh;
        public uint dwVolumeSerialNumber, nFileSizeHigh, nFileSizeLow, nNumberOfLinks, nFileIndexHigh, nFileIndexLow;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct WIN32_FILE_ATTRIBUTE_DATA {
        public uint dwFileAttributes, ftCreationTimeLow, ftCreationTimeHigh, ftLastAccessTimeLow, ftLastAccessTimeHigh;
        public uint ftLastWriteTimeLow, ftLastWriteTimeHigh, nFileSizeHigh, nFileSizeLow;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = U)] internal struct WIN32_FIND_DATAW {
        public uint dwFileAttributes, ftCreationTimeLow, ftCreationTimeHigh, ftLastAccessTimeLow, ftLastAccessTimeHigh;
        public uint ftLastWriteTimeLow, ftLastWriteTimeHigh, nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
    }
    [DllImport(K32, SetLastError = true, CharSet = U)]
    internal static extern IntPtr CreateFileW(string n, uint acc, uint sh, IntPtr sa, uint disp, uint flg, IntPtr tmpl);
    [DllImport(K32, SetLastError = true)]
    internal static extern bool GetFileInformationByHandle(IntPtr h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport(K32, SetLastError = true)]
    internal static extern bool SetFileInformationByHandle(IntPtr h, int cls, ref uint v, int sz);
    [DllImport(K32, SetLastError = true)]
    internal static extern bool SetFileInformationByHandle(IntPtr h, int cls, IntPtr p, uint sz);
    [DllImport(K32, SetLastError = true)] internal static extern bool ReadFile(IntPtr h, byte[] b, uint n, out uint r, IntPtr ov);
    [DllImport(K32, SetLastError = true)] internal static extern bool SetFilePointerEx(IntPtr h, long d, out long np, uint m);
    [DllImport(K32)] internal static extern bool CloseHandle(IntPtr h);
    [DllImport(K32, SetLastError = true, CharSet = U)] internal static extern uint GetFileAttributesW(string name);
    [DllImport(K32, SetLastError = true, CharSet = U)]
    internal static extern bool GetFileAttributesExW(string name, int level, out WIN32_FILE_ATTRIBUTE_DATA data);
    [DllImport(K32, SetLastError = true, CharSet = U, ExactSpelling = true)]
    internal static extern IntPtr FindFirstFileExW(string n, int lvl, out WIN32_FIND_DATAW d, int op, IntPtr flt, int flg);
    [DllImport(K32, SetLastError = true, CharSet = U)]
    internal static extern bool FindNextFileW(IntPtr h, out WIN32_FIND_DATAW d);
    [DllImport(K32, SetLastError = true)] internal static extern bool FindClose(IntPtr h);
    [DllImport(K32, SetLastError = true, CharSet = U)]
    internal static extern bool GetVolumeNameForVolumeMountPointW(string mp, StringBuilder sb, uint cch);
    [DllImport(K32, SetLastError = true, CharSet = U)]
    internal static extern uint QueryDosDeviceW(string dev, StringBuilder sb, uint max);
    internal static bool IsInvalid(IntPtr h) { return h == INVALID || h == IntPtr.Zero; }
    internal static string LastWin32Message() { return new Win32Exception(Marshal.GetLastWin32Error()).Message; }
    internal static IntPtr OpenNoReparse(string path, uint access, uint share, uint disp, uint extraFlags) {
        return CreateFileW(path, access, share, IntPtr.Zero, disp, extraFlags | FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
    }
    internal static bool MatchesFinalDosPath(IntPtr h, string canon, out string expectedLong) {
        string actual; expectedLong = "";
        return PathGuard.TryGetFinalDosPath(h, out actual) && PathGuard.TryGetLongCanonicalPath(canon, out expectedLong)
            && string.Equals(actual, expectedLong, StringComparison.OrdinalIgnoreCase);
    }
    internal static bool DisposeStandard(IntPtr h) {
        uint del = 1u; return SetFileInformationByHandle(h, FileDispositionInfo, ref del, 1);
    }
    internal static bool MarkHandleForImmediateDelete(IntPtr h) {
        uint ex = 3u;
        if (!posixDeleteUnsupported && SetFileInformationByHandle(h, FileDispositionInfoEx, ref ex, 4)) return true;
        int err = posixDeleteUnsupported ? 0 : Marshal.GetLastWin32Error();
        if (err == 87 || err == 50 || err == 1) posixDeleteUnsupported = true;
        return DisposeStandard(h);
    }
    internal static Exception CreateWin32IoException(int err) {
        string msg = new Win32Exception(err).Message;
        if (err == ERROR_ACCESS_DENIED) return new UnauthorizedAccessException(msg);
        return (err == ERROR_PATH_NOT_FOUND || err == ERROR_FILE_NOT_FOUND)
            ? (Exception)new DirectoryNotFoundException(msg) : new IOException(msg);
    }
    internal static void ReadDirectory(string dir, List<FsEntry> into, bool knownDir, out int err) {
        err = 0; WIN32_FIND_DATAW d;
        string sep = (dir.Length > 0 && dir[dir.Length - 1] == '\\') ? dir : (dir + "\\"), interned = PathPool.InternDir(dir);
        IntPtr h = FindFirstFileExW(sep + "*", FindExInfoBasic, out d,
            FindExSearchNameMatch, IntPtr.Zero, FIND_FIRST_EX_LARGE_FETCH);
        if (IsInvalid(h)) {
            int fe = Marshal.GetLastWin32Error(); err = (knownDir && fe == ERROR_FILE_NOT_FOUND) ? 0 : fe; return;
        }
        try {
            do {
                string fn = d.cFileName;
                if (string.IsNullOrEmpty(fn) || (fn[0] == '.' && (fn.Length == 1 || (fn.Length == 2 && fn[1] == '.')))) continue;
                uint a = d.dwFileAttributes;
                bool isDir = (a & FILE_ATTRIBUTE_DIRECTORY) != 0, isRep = (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                long ft = ((long)d.ftLastWriteTimeHigh << 32) | (long)(ulong)d.ftLastWriteTimeLow;
                long sz = (!isDir && !isRep) ? (((long)d.nFileSizeHigh << 32) | (long)(ulong)d.nFileSizeLow) : 0L;
                DateTime wt = (ft >= 0L && ft <= MaxValidFileTime) ? DateTime.FromFileTimeUtc(ft) : DateTime.MinValue;
                into.Add(new FsEntry {
                    Name = fn, InternedParentDir = interned, FullName = sep + fn,
                    Attributes = (FileAttributes)a, IsDirectory = isDir, Length = sz, LastWriteUtc = wt
                });
            } while (FindNextFileW(h, out d));
            int ne = Marshal.GetLastWin32Error();
            if (ne != ERROR_NO_MORE_FILES && ne != 0 && !(knownDir && ne == ERROR_FILE_NOT_FOUND && into.Count == 0)) err = ne;
        } finally { FindClose(h); }
    }
}
public sealed class RecursiveFileEnumerator : IFileEnumerator {
    private const int MaxPendingCap = 200000;
    private static readonly int MaxWaveDirs = Math.Min(Math.Max(16, Environment.ProcessorCount * 4), 64);
    private sealed class DirSlot {
        public string Dir; public bool Deep, IsReparse; public int Err;
        public readonly List<FsEntry> Entries = new List<FsEntry>(64);
    }
    private readonly object gate = new object();
    private readonly Queue<string> pending = new Queue<string>();
    private readonly List<string> skipped = new List<string>(), priorities = new List<string>();
    private readonly List<FsEntry> waveEntries = new List<FsEntry>(512);
    private readonly HashSet<string> scheduled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> deepSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> topRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<Tuple<uint, uint, uint>> visitedIds = new HashSet<Tuple<uint, uint, uint>>();
    internal readonly Stack<FsEntry> Pushback = new Stack<FsEntry>();
    private string root = "", active = "";
    private bool closed, initialized;
    private int failedRoots, started, completed, denied, links, waveIndex, wavesExecuted;
    public ScanCoverage Snapshot() {
        lock (gate) {
            List<string> paths = new List<string>(64);
            if (active.Length > 0) paths.Add(active);
            foreach (string p in pending) { if (paths.Count >= 64) break; paths.Add(p); }
            return new ScanCoverage {
                Root = root, CurrentDirectory = active, DirectoriesStarted = started, DirectoriesCompleted = completed,
                UnreadableDirectories = denied, ReparseSkipped = links, MetadataFailures = 0, Closed = closed,
                PendingDirectories = pending.Count + (active.Length > 0 ? 1 : 0),
                PriorityPaths = priorities.ToArray(), PendingPaths = paths.ToArray(), SkippedPaths = skipped.ToArray()
            };
        }
    }
    private void EnqueueIfNew(string d, bool prio) {
        if (pending.Count >= MaxPendingCap || !scheduled.Add(d)) return;
        pending.Enqueue(d); if (prio) { priorities.Add(d); deepSet.Add(d); }
    }
    public IEnumerable<FsEntry> Enumerate(string directory) { return EnumerateMany(new string[] { directory }); }
    public IEnumerable<FsEntry> EnumerateMany(IList<string> dirs) {
        InitializeSession(dirs); try { FsEntry e; while (TryMoveNextCore(out e)) yield return e; } finally { CloseSession(); }
    }
    internal void InitializeSession(IList<string> dirs) {
        if (initialized) return;
        initialized = true;
        List<string> targets = new List<string>();
        for (int i = 0; dirs != null && i < dirs.Count; i++) {
            string d = PathGuard.Canonical(dirs[i]);
            if (d.Length > 0 && PathGuard.IsLocalDrivePath(d) && topRoots.Add(d)) { targets.Add(d); deepSet.Add(d); }
        }
        string[] cacheDirs = CacheRoots.ScanDirectories();
        lock (gate) {
            closed = false;
            root = targets.Count == 0 ? "" : (targets.Count == 1 ? targets[0] : (targets[0] + " 等 " + targets.Count + " 个位置"));
            for (int r = 0; r < targets.Count; r++) {
                for (int k = 0; k < cacheDirs.Length; k++) {
                    string cc = PathGuard.CanonicalFast(cacheDirs[k]);
                    if (cc.Length > 0 && PathGuard.IsLocalDrivePath(cc) && PathGuard.IsInside(targets[r], cc)
                        && Directory.Exists(cc) && !PathGuard.IsReparsePoint(cc) && !PathGuard.HasAnyReparseComponent(cc))
                        EnqueueIfNew(cc, true);
                }
                EnqueueIfNew(targets[r], false);
            }
        }
    }
    internal void CloseSession() { lock (gate) { active = ""; closed = true; } }
    internal int FillChunk(FsEntry[] dest, int maxCount, long maxFileRemain, long maxDirRemain) {
        int count = 0; long fUsed = 0, dUsed = 0; FsEntry next;
        while (count < maxCount && TryMoveNextCore(out next)) {
            if (next.IsDirectory ? (dUsed >= maxDirRemain) : (fUsed >= maxFileRemain)) { Pushback.Push(next); break; }
            if (next.IsDirectory) dUsed++; else fUsed++;
            dest[count++] = next;
        }
        return count;
    }
    internal bool TryMoveNextCore(out FsEntry entry) {
        while (true) {
            if (Pushback.Count > 0) { entry = Pushback.Pop(); return true; }
            if (waveIndex < waveEntries.Count) { entry = waveEntries[waveIndex++]; return true; }
            if (!RefillWave()) { entry = null; return false; }
        }
    }
    private void NoteSkip(string note) { if (skipped.Count < 64) skipped.Add(note); }
    private void NoteReparse(string p) { links++; NoteSkip(p + " · 重解析点不跟随，其内部内容未覆盖"); }
    private bool RefillWave() {
        waveEntries.Clear(); waveIndex = 0;
        while (waveEntries.Count == 0) {
            int desired = wavesExecuted == 0 ? 1 : (wavesExecuted == 1 ? 4 : MaxWaveDirs); wavesExecuted++;
            List<DirSlot> wave;
            lock (gate) {
                if (pending.Count == 0) { active = ""; return false; }
                wave = new List<DirSlot>(Math.Min(desired, pending.Count));
                for (int i = 0, take = wave.Capacity; i < take; i++) {
                    string d = pending.Dequeue(); bool deep = deepSet.Contains(d); started++;
                    FileIdentity id = deep ? FileIdentityProbe.Capture(d) : default(FileIdentity);
                    if (!id.Ok || visitedIds.Add(Tuple.Create(id.VolumeSerial, id.IndexHigh, id.IndexLow)))
                        wave.Add(new DirSlot { Dir = d, Deep = deep });
                }
                active = wave.Count > 0 ? wave[wave.Count - 1].Dir : "";
            }
            if (wave.Count == 0) continue;
            if (wave.Count == 1) ScanSlot(wave[0]);
            else Parallel.For(0, wave.Count, delegate(int idx) { ScanSlot(wave[idx]); });
            Exception fatal = null;
            lock (gate) {
                for (int i = 0; i < wave.Count; i++) {
                    DirSlot s = wave[i];
                    if (s.IsReparse) { NoteReparse(s.Dir); continue; }
                    for (int j = 0; j < s.Entries.Count; j++) {
                        FsEntry e = s.Entries[j];
                        if (e.IsReparse) NoteReparse(e.FullName);
                        else if (e.IsDirectory && pending.Count >= MaxPendingCap) { denied++; NoteSkip(e.FullName + " · 待扫描目录队列达到上限，已跳过"); }
                        else if (e.IsDirectory) EnqueueIfNew(e.FullName, false);
                        waveEntries.Add(e);
                    }
                    if (s.Err == 0) { completed++; continue; }
                    Exception ex = EngineWin32.CreateWin32IoException(s.Err);
                    denied++; NoteSkip(s.Dir + " · " + ex.Message);
                    bool allFailed = ++failedRoots >= topRoots.Count && completed == 0 && pending.Count == 0;
                    if (fatal == null && topRoots.Contains(s.Dir) && (topRoots.Count == 1 || allFailed)) fatal = ex;
                }
                if (pending.Count == 0) active = "";
            }
            if (fatal != null) throw fatal;
        }
        return waveEntries.Count > 0;
    }
    private static void ScanSlot(DirSlot s) {
        uint da = EngineWin32.GetFileAttributesW(s.Dir); bool ex = da != EngineWin32.INVALID_FILE_ATTRIBUTES;
        if (ex && ((da & EngineWin32.FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (s.Deep && PathGuard.HasAnyReparseComponent(s.Dir))))
            s.IsReparse = true;
        else EngineWin32.ReadDirectory(s.Dir, s.Entries, ex && (da & EngineWin32.FILE_ATTRIBUTE_DIRECTORY) != 0, out s.Err);
    }
}
public sealed class RealFileEnumerator : IFileEnumerator {
    public IEnumerable<FsEntry> Enumerate(string directory) {
        string canon = PathGuard.Canonical(directory);
        if (canon.Length == 0 || !PathGuard.IsLocalDrivePath(canon)) throw new IOException("扫描根目录路径无效");
        if (PathGuard.IsReparsePoint(canon) || PathGuard.HasAnyReparseComponent(canon)) throw new IOException("扫描根目录或其上级包含符号链接或重解析点");
        uint attr = EngineWin32.GetFileAttributesW(canon);
        if (attr == EngineWin32.INVALID_FILE_ATTRIBUTES) throw EngineWin32.CreateWin32IoException(Marshal.GetLastWin32Error());
        if ((attr & EngineWin32.FILE_ATTRIBUTE_DIRECTORY) == 0) throw new IOException("扫描根目录不是文件夹");
        List<FsEntry> list = new List<FsEntry>(64); int err;
        EngineWin32.ReadDirectory(canon, list, true, out err);
        for (int i = 0; i < list.Count; i++) yield return list[i];
        if (err != 0) throw EngineWin32.CreateWin32IoException(err);
    }
}
public sealed class AnalysisBudgetState {
    public readonly ScanBudget Budget;
    public readonly HashBudget Hash;
    public long FileStats, DirVisits;
    public Func<bool> Cancelled;
    public AnalysisBudgetState(ScanBudget b) { Budget = b; Hash = new HashBudget(b.MaxHashBytes); }
    public bool IsCancelled() { return Cancelled != null && Cancelled(); }
    public long FileStatsRemaining { get { return Math.Max(0L, Budget.MaxFileStats - FileStats); } }
    public long DirVisitsRemaining { get { return Math.Max(0L, Budget.MaxDirVisits - DirVisits); } }
}
public sealed class AnalysisResult {
    public EntryState State = EntryState.Analyzed;
    public ListRow Row;
    public string Reason = "";
    public bool ContentUnverified;
    public static AnalysisResult Of(ListRow row) { return new AnalysisResult { State = EntryState.Analyzed, Row = row }; }
    public static AnalysisResult Fail(string r) { return new AnalysisResult { State = EntryState.Failed, Reason = r }; }
    public static AnalysisResult NotAnalyzed(string r) {
        return new AnalysisResult { State = EntryState.NotAnalyzed, Reason = r };
    }
}
public interface IEntryAnalyzer { AnalysisResult Analyze(FsEntry entry, string scanRoot, AnalysisBudgetState res); }
public sealed class RealEntryAnalyzer : IEntryAnalyzer {
    public AnalysisResult Analyze(FsEntry e, string root, ABS res) { return AnalyzeCore(e, res, DateTime.UtcNow); }
    internal static void InitRowPath(ListRow r, FsEntry e) {
        bool ok = e.InternedParentDir != null && e.Name != null && e.Name.IndexOf('\\') < 0 && e.Name.IndexOf('/') < 0;
        if (ok) r.InitPreSplit(e.InternedParentDir, e.Name); else { r.Name = e.Name; r.Path = e.FullName; }
    }
    internal static AnalysisResult AnalyzeCore(FsEntry e, ABS res, DateTime nowUtc) {
        if (res.IsCancelled()) return AnalysisResult.NotAnalyzed("扫描已取消，本项目未分析");
        if (!string.IsNullOrEmpty(e.MetadataError)) return AnalysisResult.Fail(e.MetadataError);
        int days = Math.Max(0, (int)(nowUtc - e.LastWriteUtc).TotalDays);
        ScanItem item = new ScanItem {
            Path = e.FullName, Name = e.Name, IsDirectory = e.IsDirectory,
            LastWriteUtc = e.LastWriteUtc, IsReparse = e.IsReparse, Days = days
        };
        SizeScanResult size = null;
        if (!e.IsDirectory) item.Bytes = e.Length;
        else if (res.Budget.Recursive) { item.Bytes = 0; item.SizeComplete = false; item.HasChildren = true; }
        else {
            int mf = (int)Math.Min(res.FileStatsRemaining, res.Budget.DirSizeMaxFiles);
            int md = (int)Math.Min(res.DirVisitsRemaining, res.Budget.DirSizeMaxDirs);
            item.Bytes = DirScan.SizeBounded(e.FullName, out size, new SizeLimits(mf, md), res.Cancelled);
            res.FileStats += size.FileStats; res.DirVisits += size.DirVisits;
            item.SizeComplete = size.Complete; item.HasChildren = size.HasChildren;
        }
        Evidence pre = (!e.IsDirectory && !e.IsReparse) ? EvidenceRules.Evaluate(item.Name, item.Path, days) : null;
        FileIdentity prefId = default(FileIdentity); byte[] prefH = null; long prefL = 0; DateTime prefW = DateTime.MinValue;
        bool repRec = e.IsReparse && res.Budget.Recursive;
        LockState ls = e.IsDirectory ? LockState.Free : repRec ? LockState.Unknown
            : (pre != null && pre.Risk == EvidenceRules.RiskSafe)
                ? FileIdentityProbe.ProbeLockAndPrefetch(e.FullName, e.Attributes, out prefId, out prefH, out prefL, out prefW)
                : LockState.Free;
        Evidence ev = SafetyPolicy.DecideWithOwnedPrefetch(item, ls, res.Hash, res.Cancelled, pre, prefH, prefL, prefW, nowUtc);
        string evDet = ev.ContentVerified ? ("已通过：" + ev.EvidenceDetail)
            : (ev.EvidenceDetail.Length > 0 ? ("未通过：" + ev.EvidenceDetail) : "无内容级证据");
        ListRow r = new ListRow {
            IsDirectory = e.IsDirectory, Bytes = item.Bytes, Days = days, Risk = ev.Risk, App = ev.App,
            Reason = ev.Reason, Consequence = ev.Consequence, PolicyEligible = ev.PolicyEligible,
            LockedCleanableCache = ev.LockedCleanableCache, DenyReason = ev.DenyReason, RuleId = ev.RuleId,
            Scope = ev.Scope, Excludes = ev.Excludes, SizeComplete = item.SizeComplete,
            SizeReason = (size == null || size.Complete) ? "" : size.Explain(), EvidenceDetail = evDet,
            ContentVerified = ev.ContentVerified, LastWriteUtc = item.LastWriteUtc,
            WasReadOnly = !e.IsDirectory && (e.Attributes & FileAttributes.ReadOnly) != 0,
            Id = (ls == LockState.Free && ev.PolicyEligible && !repRec)
                ? (prefId.Ok ? prefId : FileIdentityProbe.Capture(item.Path)) : default(FileIdentity)
        };
        InitRowPath(r, e);
        bool unv = ev.EvidenceKind != EvidenceKind.None && !ev.ContentVerified;
        return new AnalysisResult { State = EntryState.Analyzed, Row = r, ContentUnverified = unv };
    }
}
public sealed class ScanEngine {
    public const int BackpressureWaitMs = 50;
    private const int ParallelChunkCap = 4096;
    static ScanEngine() { CacheRuleRegistry.EnsureHighConcurrencyThreadPool(); }
    private readonly string[] roots;
    private readonly ScanBudget budget;
    private readonly IFileEnumerator enumerator;
    private readonly IEntryAnalyzer analyzer;
    private readonly Queue<ScanBatch> ready = new Queue<ScanBatch>();
    private readonly object gate = new object();
    private readonly Stopwatch clock = new Stopwatch();
    private volatile bool cancel, consumerGone, exited, parked;
    private string lastError = "", resumeBlocked = "";
    private int sliceDiscovered, sliceAnalyzed, rounds = 1, pendingRows;
    private int batchesProduced, rowsProduced, rowsDelivered, rowsDropped, droppedBatches;
    private bool resumeRequested, producerDone;
    private Thread thread;
    private ABS resState;
    private ScanProgress snapshot = new ScanProgress(), cachedProgress;
    private long stateVersion = 1, builtProgressVersion;
    public ScanEngine(string r, ScanBudget b) : this(new string[] { r }, b, new RealFileEnumerator(), new RealEntryAnalyzer()) { }
    public ScanEngine(string r, ScanBudget b, IFileEnumerator e, IEntryAnalyzer a) : this(new string[] { r }, b, e, a) { }
    public ScanEngine(IList<string> roots, ScanBudget b) : this(roots, b, null, null) { }
    public ScanEngine(IList<string> roots, ScanBudget b, IFileEnumerator enumerator, IEntryAnalyzer analyzer) {
        this.roots = (roots == null || roots.Count == 0) ? new string[] { "" } : new string[roots.Count];
        for (int i = 0; roots != null && i < roots.Count; i++) this.roots[i] = roots[i] ?? "";
        this.budget = b ?? new ScanBudget();
        this.enumerator = enumerator ?? (this.budget.Recursive ? (IFileEnumerator)new RFE() : new RealFileEnumerator());
        this.analyzer = analyzer ?? new RealEntryAnalyzer();
    }
    public ScanProgress Progress {
        get {
            ScanProgress p; long ver;
            lock (gate) {
                if (cachedProgress != null && builtProgressVersion == stateVersion) return cachedProgress;
                ver = stateVersion; ABS rs = resState; p = snapshot.Clone();
                p.BatchesProduced = batchesProduced; p.RowsProduced = rowsProduced;
                p.RowsDelivered = rowsDelivered; p.RowsDropped = rowsDropped;
                p.BatchesPending = ready.Count; p.RowsPending = pendingRows; p.BatchesDropped = droppedBatches;
                p.HashBytesUsed = (rs == null || rs.Hash.IsUnlimited) ? 0 : Math.Max(0L, rs.Hash.Total - rs.Hash.Remaining);
                p.Resumable = parked; p.Rounds = rounds; p.ResumeBlocked = resumeBlocked;
                p.SessionRowsLimit = budget.MaxSessionRows; p.FileStatsLimit = budget.MaxFileStats;
                p.DirVisitsLimit = budget.MaxDirVisits; p.HashBytesLimit = budget.MaxHashBytes;
                p.ParkSeconds = (int)budget.MaxParkedDuration.TotalSeconds;
                p.HashBudgetExhausted = rs != null && rs.Hash != null && (rs.Hash.Denied || rs.Hash.Exhausted);
            }
            RFE tree = enumerator as RFE;
            if (tree != null) p.Coverage = tree.Snapshot();
            lock (gate) { if (stateVersion == ver) { cachedProgress = p; builtProgressVersion = ver; } }
            return p;
        }
    }
    public bool CancelRequested { get { return cancel; } }
    public bool HasExited { get { return exited; } }
    public string LastError { get { return lastError; } }
    public ScanBudget Budget { get { return budget; } }
    public string Root { get { return roots[0]; } }
    public IList<string> Roots { get { return roots; } }
    public bool IsProducerDone { get { lock (gate) { return producerDone; } } }
    public int PendingBatches { get { lock (gate) { return ready.Count; } } }
    public bool ProducerIsBackground { get { Thread t = thread; return t == null || t.IsBackground; } }
    public bool IsParked { get { lock (gate) { return parked; } } }
    public string ResumeBlocked { get { return resumeBlocked; } }
    public int Rounds { get { lock (gate) { return rounds; } } }
    private void Signal() { stateVersion++; Monitor.PulseAll(gate); }
    private List<ListRow> NewBuf() { return new List<ListRow>(Math.Max(64, budget.BatchSize)); }
    public void Start() { (thread = new Thread(ProducerLoop) { IsBackground = true, Name = "can-i-delete-scan" }).Start(); }
    public void RequestCancel() { lock (gate) { cancel = true; Signal(); } }
    public void StopConsuming() { lock (gate) { consumerGone = cancel = true; Signal(); } }
    public bool WaitForExit(TimeSpan timeout) { Thread t = thread; return t == null || t.Join(timeout); }
    public int AbandonPending() {
        lock (gate) {
            int n = 0;
            for (int c; ready.Count > 0; n += c) {
                c = ready.Dequeue().Rows.Count; pendingRows -= c; rowsDropped += c; droppedBatches++;
            }
            Signal(); return n;
        }
    }
    public bool TryTakeBatch(out ScanBatch batch, int timeoutMs) {
        lock (gate) {
            while (ready.Count == 0 && !producerDone) if (!Monitor.Wait(gate, timeoutMs)) { batch = null; return false; }
            if (ready.Count == 0) { batch = null; return false; }
            batch = ready.Dequeue(); pendingRows -= batch.Rows.Count; rowsDelivered += batch.Rows.Count; Signal(); return true;
        }
    }
    public bool RequestResume() {
        lock (gate) {
            if (!parked || producerDone || cancel || consumerGone) return false;
            resumeRequested = true; Signal(); return true;
        }
    }
    private SR Trunc(ScanProgress c, SR s, string b, ref SR sess, bool prb, out bool probes) {
        c.Enumeration = Outcome.TruncatedByBudget; if (b != null) { resumeBlocked = b; sess = s; } probes = prb; return s;
    }
    private SR CheckSliceBudget(ScanProgress c, ref SR sess, out bool probes) {
        probes = false;
        if (cancel) { c.Enumeration = Outcome.Cancelled; c.Remainder = Rem.Unknown; return SR.Cancelled; }
        if (c.Discovered >= budget.MaxSessionRows)
            return Trunc(c, SR.AnalysisBudget, "全会话累计结果上限（" + budget.MaxSessionRows.ToString("N0") + " 项）已耗尽", ref sess, false, out probes);
        if (budget.Recursive && (resState.FileStats >= budget.MaxFileStats || resState.DirVisits >= budget.MaxDirVisits))
            return Trunc(c, SR.AnalysisBudget, "全会话属性读取或目录访问预算已耗尽，请选择未扫位置分段分析", ref sess, false, out probes);
        if (sliceDiscovered >= budget.MaxTopLevelEntries) return Trunc(c, SR.TopLevelBudget, null, ref sess, true, out probes);
        if (sliceAnalyzed >= budget.MaxAnalyzedEntries) return Trunc(c, SR.AnalysisBudget, null, ref sess, true, out probes);
        return clock.Elapsed >= budget.MaxDuration ? Trunc(c, SR.TimeBudget, null, ref sess, false, out probes) : SR.None;
    }
    private void FailEnum(ScanProgress c, string pfx, Exception ex, string blocked, out SR sess) {
        lastError = pfx + ex.Message; c.Enumeration = Outcome.Failed; resumeBlocked = blocked; sess = SR.EnumerationFailed;
    }
    private int PullAndAnalyze(bool fast, RFE ft, IEnumerator<FsEntry> it, ref FsEntry peek,
        FsEntry[] ents, AnalysisResult[] resArr, ScanProgress c, ref SR sliceStop, ref SR sessStop, ref bool probes) {
        FsEntry se = null;
        try {
            if (fast) {
                int maxTop = Math.Min(budget.MaxTopLevelEntries - sliceDiscovered, budget.MaxAnalyzedEntries - sliceAnalyzed);
                int maxPull = Math.Min(ParallelChunkCap, Math.Min(maxTop, budget.MaxSessionRows - c.Discovered));
                long remStat = budget.MaxFileStats - resState.FileStats, remDir = budget.MaxDirVisits - resState.DirVisits;
                int count = ft.FillChunk(ents, maxPull, remStat, remDir);
                if (count > 0) { AnalyzeChunk(ents, resArr, count, resState); return count; }
                if (remStat <= 0 || remDir <= 0) sliceStop = CheckSliceBudget(c, ref sessStop, out probes);
                else { c.Enumeration = Outcome.Completed; sessStop = SR.Completed; }
                return 0;
            }
            if ((se = peek) != null) peek = null;
            else if (!it.MoveNext()) { c.Enumeration = Outcome.Completed; sessStop = SR.Completed; return 0; }
            else se = it.Current;
        } catch (Exception ex) { FailEnum(c, "枚举中断： ", ex, "枚举中断，游标已释放", out sessStop); return 0; }
        if (budget.Recursive) { if (se.IsDirectory) resState.DirVisits++; else resState.FileStats++; }
        c.CurrentPath = se.FullName; ents[0] = se;
        try { resArr[0] = analyzer.Analyze(se, ResolveScanRoot(se.FullName), resState); }
        catch (Exception ex) { resArr[0] = AnalysisResult.Fail("分析异常：" + ex.GetType().Name); }
        return 1;
    }
    private void ProducerLoop() {
        ScanProgress c = new ScanProgress();
        resState = new ABS(budget) { Cancelled = delegate { return cancel; } };
        RFE ft = budget.Recursive ? (enumerator as RFE) : null;
        bool useFast = ft != null && (analyzer is RealEntryAnalyzer);
        List<ListRow> buffer = NewBuf();
        IEnumerator<FsEntry> it = null; FsEntry peek = null; SR sessStop = SR.None;
        FsEntry[] ents = new FsEntry[useFast ? ParallelChunkCap : 1];
        AnalysisResult[] resArr = new AnalysisResult[ents.Length];
        try {
            try { if (useFast) ft.InitializeSession(roots); else it = OpenEnumerator(); }
            catch (Exception ex) { FailEnum(c, "无法开始枚举： ", ex, "无法开始枚举，游标不可用", out sessStop); }
            while (sessStop == SR.None) {
                sliceDiscovered = sliceAnalyzed = 0; clock.Restart();
                c.Stop = c.SliceStop = SR.None; c.Enumeration = Outcome.InProgress; Publish(c);
                SR sStop = SR.None; bool probes = false;
                while ((sStop = CheckSliceBudget(c, ref sessStop, out probes)) == SR.None) {
                    int count = PullAndAnalyze(useFast, ft, it, ref peek, ents, resArr, c, ref sStop, ref sessStop, ref probes);
                    if (count == 0) break;
                    for (int i = 0; i < count; i++) {
                        FsEntry e = ents[i]; AnalysisResult ar = resArr[i]; ents[i] = null; resArr[i] = null;
                        if (RecordItem(e, ar, useFast, c, ref buffer)) continue;
                        for (int k = count - 1; useFast && k > i; k--) if (ents[k] != null) ft.Pushback.Push(ents[k]);
                        if (useFast) { Array.Clear(ents, i + 1, count - i - 1); Array.Clear(resArr, i + 1, count - i - 1); }
                        sStop = SR.Cancelled; c.Enumeration = Outcome.Cancelled; c.Remainder = Rem.Unknown; break;
                    }
                    if (sStop != SR.None) break;
                    if (useFast || (c.Discovered & 63) == 0) Publish(c);
                }
                c.SliceStop = sStop;
                if (sessStop != SR.None) break;
                int pr = (probes && (useFast || it != null)) ? ProbeNext(useFast, ft, it, ref peek) : -2;
                if (pr == 0) { c.Enumeration = Outcome.Completed; c.Remainder = Rem.None; sessStop = SR.Completed; break; }
                if (pr == -1) { c.Remainder = Rem.Unknown; resumeBlocked = "探测剩余时枚举出错，游标已释放"; sessStop = sStop; break; }
                c.Remainder = pr > 0 ? Rem.Exists : Rem.Unknown;
                if (buffer.Count > 0) { Enqueue(buffer, true, c); buffer = NewBuf(); }
                Publish(c);
                SR parkWhy; if (!Park(c, out parkWhy)) { sessStop = parkWhy; break; }
            }
        } catch (Exception ex) {
            lastError = ex.GetType().Name + ": " + ex.Message; sessStop = SR.FatalError;
            if (c.Enumeration == Outcome.InProgress) c.Enumeration = Outcome.Failed;
        } finally {
            if (useFast) { try { ft.CloseSession(); } catch { } }
            if (it != null) { try { it.Dispose(); } catch { } }
            if (buffer.Count > 0) Enqueue(buffer, true, c);
            if (sessStop == SR.Completed) c.Remainder = Rem.None;
            if (sessStop == SR.Cancelled) c.Remainder = Rem.Unknown;
            if (c.Remainder == Rem.None && c.Enumeration != Outcome.Completed) c.Enumeration = Outcome.TruncatedByBudget;
            c.Stop = sessStop;
            lock (gate) { parked = false; snapshot = c.Clone(); producerDone = true; Signal(); }
            exited = true; clock.Stop();
        }
    }
    private static AnalysisResult AnalyzeSafe(FsEntry e, ABS res, DateTime nowUtc) {
        try { return RealEntryAnalyzer.AnalyzeCore(e, res, nowUtc); }
        catch (Exception ex) { return AnalysisResult.Fail("分析异常：" + ex.GetType().Name); }
    }
    private static void AnalyzeChunk(FsEntry[] entries, AnalysisResult[] results, int count, ABS res) {
        DateTime nowUtc = DateTime.UtcNow;
        int workers = Math.Min(Math.Min(32, Math.Max(Environment.ProcessorCount * 2, 24)), (count + 15) / 16), cursor = 0;
        if (workers <= 1) { for (int i = 0; i < count; i++) results[i] = AnalyzeSafe(entries[i], res, nowUtc); return; }
        Parallel.For(0, workers, new ParallelOptions { MaxDegreeOfParallelism = workers }, delegate(int w) {
            for (int s; (s = Interlocked.Add(ref cursor, 8) - 8) < count;)
                for (int i = s, end = Math.Min(count, s + 8); i < end; i++) results[i] = AnalyzeSafe(entries[i], res, nowUtc);
        });
    }
    private bool RecordItem(FsEntry e, AnalysisResult ar, bool addStat, ScanProgress c, ref List<ListRow> buf) {
        if (ar == null) ar = AnalysisResult.Fail("分析器未返回结果");
        c.Discovered++; sliceDiscovered++;
        if (e.IsDirectory) c.DirectoryEntries++; else c.FilesDiscovered++;
        if (addStat) { if (e.IsDirectory) resState.DirVisits++; else resState.FileStats++; }
        c.CurrentPath = e.FullName;
        if (ar.State != EntryState.Analyzed) {
            bool cancelledNow = cancel && ar.State == EntryState.NotAnalyzed;
            if (ar.State == EntryState.Failed) c.Failed++; else c.NotAnalyzed++;
            string def = ar.State == EntryState.Failed ? "分析失败" : (cancelledNow ? "扫描已取消" : "未分析");
            buf.Add(Placeholder(e, ar.State, string.IsNullOrEmpty(ar.Reason) ? def : ar.Reason));
            if (cancelledNow) return false;
        } else {
            c.Analyzed++; sliceAnalyzed++;
            if (ar.Row != null) { ar.Row.State = EntryState.Analyzed; c.BytesAnalyzed += ar.Row.Bytes; buf.Add(ar.Row); }
            else buf.Add(Placeholder(e, EntryState.Analyzed, "分析器未返回行"));
            if (ar.ContentUnverified) c.ContentUnverified++;
        }
        c.FileStats = resState.FileStats; c.DirVisits = resState.DirVisits;
        if (buf.Count >= budget.BatchSize) { Enqueue(buf, false, c); buf = NewBuf(); }
        return true;
    }
    private bool Park(ScanProgress c, out SR why) {
        lock (gate) {
            parked = true; snapshot = c.Clone(); stateVersion++;
            long limitMs = (long)budget.MaxParkedDuration.TotalMilliseconds;
            Stopwatch sw = Stopwatch.StartNew();
            try {
                while (!cancel) {
                    if (resumeRequested) { resumeRequested = false; rounds++; resumeBlocked = ""; why = SR.None; return true; }
                    long remain = limitMs - sw.ElapsedMilliseconds;
                    if (remain <= 0) {
                        resumeBlocked = "暂停等待已超过 " + (limitMs >= 1000 ? (limitMs / 1000) + " 秒" : limitMs + " 毫秒") + "，游标已释放";
                        why = SR.ParkTimeout; return false;
                    }
                    Monitor.Wait(gate, (int)Math.Min(200, remain));
                }
                why = SR.Cancelled; return false;
            } finally { parked = false; stateVersion++; }
        }
    }
    private static int ProbeNext(bool fastMode, RFE tree, IEnumerator<FsEntry> it, ref FsEntry peeked) {
        try {
            FsEntry e = null;
            if (fastMode) { if (!tree.TryMoveNextCore(out e)) return 0; tree.Pushback.Push(e); return 1; }
            if (!it.MoveNext()) return 0; peeked = it.Current; return 1;
        } catch { return -1; }
    }
    private IEnumerator<FsEntry> OpenEnumerator() {
        if (roots.Length <= 1) return enumerator.Enumerate(roots[0]).GetEnumerator();
        RFE tree = enumerator as RFE;
        return (tree != null ? tree.EnumerateMany(roots) : EnumerateSequential()).GetEnumerator();
    }
    private IEnumerable<FsEntry> EnumerateSequential() {
        for (int i = 0; i < roots.Length; i++) foreach (FsEntry e in enumerator.Enumerate(roots[i])) yield return e;
    }
    private string ResolveScanRoot(string fullPath) {
        string best = "";
        for (int i = 0; roots.Length > 1 && i < roots.Length; i++)
            if (!string.IsNullOrEmpty(roots[i]) && PathGuard.IsInside(roots[i], fullPath) && roots[i].Length > best.Length)
                best = roots[i];
        return best.Length > 0 ? best : roots[0];
    }
    private static ListRow Placeholder(FsEntry e, EntryState st, string reason) {
        ListRow r = new ListRow {
            IsDirectory = e.IsDirectory, Bytes = e.IsDirectory ? 0 : e.Length, Risk = "需复核", App = "未分析",
            Reason = (st == EntryState.Failed ? "分析失败" : "未分析") + "：" + reason,
            Consequence = "本项目没有被分析，结果中不含任何关于它的结论；不要据此判断它可以删除。",
            DenyReason = reason, EvidenceDetail = "未分析（引擎未对该项产出结论）", SizeComplete = false,
            SizeReason = st == EntryState.Failed ? "分析失败，未统计" : "未分析，未统计", State = st
        };
        RealEntryAnalyzer.InitRowPath(r, e); return r;
    }
    private bool Enqueue(List<ListRow> rows, bool force, ScanProgress c) {
        if (rows.Count == 0) return true;
        ScanBatch b = new ScanBatch(); b.Rows.AddRange(rows);
        lock (gate) {
            if (c != null) snapshot = c.Clone();
            rowsProduced += rows.Count; stateVersion++;
            while (!force && !cancel && !consumerGone && (ready.Count >= budget.MaxPendingBatches
                   || (pendingRows > 0 && pendingRows + b.Rows.Count > budget.MaxPendingRows)))
                Monitor.Wait(gate, BackpressureWaitMs);
            if (consumerGone || (cancel && !force)) { droppedBatches++; rowsDropped += rows.Count; stateVersion++; return false; }
            b.Index = ++batchesProduced; ready.Enqueue(b); pendingRows += b.Rows.Count; Signal(); return true;
        }
    }
    private void Publish(ScanProgress c) { lock (gate) { snapshot = c.Clone(); stateVersion++; } }
}
