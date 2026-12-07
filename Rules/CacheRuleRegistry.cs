using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

internal static class RulesWin32 {
    public const uint FILE_READ_DATA = 0x0001u, FILE_READ_ATTRIBUTES = 0x0080u, SYNCHRONIZE = 0x00100000u;
    public const uint GENERIC_READ = 0x80000000u, GENERIC_WRITE = 0x40000000u, SHARE_ALL = 0x07u, OPEN_EXISTING = 3u;
    public const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000u, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000u;
    public const uint FILE_ATTR_DIRECTORY = 0x00000010u, FILE_ATTR_REPARSE_POINT = 0x00000400u;
    public const uint INVALID_FILE_ATTRIBUTES = 0xFFFFFFFFu, FILE_NAME_NORMALIZED = 0x0u;
    public const int FIND_FIRST_EX_LARGE_FETCH = 2;
    public const int ERROR_FILE_NOT_FOUND = 2, ERROR_PATH_NOT_FOUND = 3;
    public const int ERROR_SHARING_VIOLATION = 32, ERROR_LOCK_VIOLATION = 33;
    public static readonly IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);
    [StructLayout(LayoutKind.Sequential)]
    public struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct WIN32_FIND_DATAW {
        public uint dwFileAttributes, ftCreationTimeLow, ftCreationTimeHigh, ftLastAccessTimeLow, ftLastAccessTimeHigh;
        public uint ftLastWriteTimeLow, ftLastWriteTimeHigh, nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string cFileName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string cAlternateFileName;
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetFileInformationByHandle(IntPtr handle, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadFile(IntPtr handle, byte[] buffer, uint bytesToRead, out uint bytesRead, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetFileAttributesW(string lpFileName);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern uint GetLongPathNameW(string lpszShortPath, StringBuilder lpszLongPath, uint cchBuffer);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "GetFinalPathNameByHandleW")]
    public static extern uint GetFinalPathNameByHandleChars(IntPtr hFile, [Out] char[] buf, uint cch, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr FindFirstFileExW(
        string name, int level, out WIN32_FIND_DATAW data, int op, IntPtr flt, int flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool FindNextFileW(IntPtr hFindFile, out WIN32_FIND_DATAW data);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool FindClose(IntPtr hFindFile);
    public static bool IsInvalidHandle(IntPtr h) { return h == IntPtr.Zero || h == INVALID_HANDLE_VALUE; }
    public static void CloseIfValid(IntPtr h) { if (!IsInvalidHandle(h)) { try { CloseHandle(h); } catch { } } }
    public static LockState ClassifyOpenFailure(int err) {
        return (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION) ? LockState.Occupied : LockState.Unknown;
    }
    public static bool TryGetCleanHandleFileInfo(IntPtr h, out BY_HANDLE_FILE_INFORMATION info) {
        return GetFileInformationByHandle(h, out info)
            && (info.FileAttributes & (FILE_ATTR_DIRECTORY | FILE_ATTR_REPARSE_POINT)) == 0;
    }
}
public enum RuleMatchStage { BeforeUserDoc = 0, BeforeUserConfig = 1, StandardCache = 2, AfterNamedReviews = 3 }
public sealed class RuleMatchPattern {
    public RuleMatchStage Stage = RuleMatchStage.StandardCache;
    public string Pattern = "", App = "", Reason = "", Consequence = "", Scope = "", Excludes = "";
    public bool NameOnly = true;
    public EvidenceKind Evidence = EvidenceKind.MagicHeader;
    public int MinAgeHours = -1;
}
public sealed class CacheRuleSpec {
    public string Id = "", CategoryId = "", CategoryName = "", GroupTitle = "", GroupCost = "";
    public int Order, MinAgeHours;
    public bool RequiresSeparateConfirm, RootBound = true, ReportHeaderInDetail;
    public string ConfirmLabel = "", SeparateConfirmError = "", RuleLabel = "";
    public string ExplainType = "", ExplainPurpose = "", ExplainRiskText = "";
    public string[] ExplainSteps = new string[0];
    public RuleMatchPattern[] MatchPatterns = new RuleMatchPattern[0];
    public Func<CacheRoots.Root[]> DiscoverDefaultRoots;
    public Func<string, HashBudget, Func<bool>, ContentEvidence> VerifyFile;
    public Func<string, Stream, string> VerifyStream;
}
public static class CacheRuleRegistry {
    private struct FastSubDir { public string Name, FullPath; public FileAttributes Attributes; }
    private sealed class ExistingRootsSnapshot {
        public CacheRoots.Root[] Roots;
        public long CreatedStamp;
        public int Generation, Epoch;
    }
    private static readonly HashSet<string> SkippedAppTopNames = AsciiFast.CsvSet(
        "temp,tmp,packages,programs,microsoft edge,bravesoftware,vivaldi,opera software,mozilla,application data,history,temporary internet files,"
        + "connecteddevicesplatform,comms,publishers,virtualstore,d3dscache,crashdumps,npm-cache,pnpm-cache,go-build,uv,pip,nuget,yarn,"
        + "nvidia,nvidia corporation,amd,intel,tencent,wechat,wxwork,qq,1password,bitwarden,keepass,gnupg,ledger live,exodus,canidelete,can-i-delete,anping");
    private static readonly HashSet<string> SingleAppMarkerDirs = AsciiFast.CsvSet(
        "Local Storage,Session Storage,IndexedDB,blob_storage,Crashpad,User,Dictionaries,Service Worker,Network,logs,config,plugins,bin,lib");
    private static readonly HashSet<string> MsProtectedSubDirs = AsciiFast.CsvSet(
        "credentials,protect,vault,crypto,systemcertificates,tokenbroker,identitycache,oneauth,cryptneturlcache,internet explorer");
    private static readonly string[] StdSteps = { "可以用「清理」永久删除。", "正在使用的文件会自动跳过。" };
    private static readonly string[] DumpSteps = { "如果正在向软件厂商反馈这次崩溃，先把文件发给他们。", "否则可以用「清理」删除。" };
    private static readonly CacheRuleSpec[] specs = BuildSpecs();
    private static readonly Dictionary<string, CacheRuleSpec> byId = BuildLookup(specs);
    private static List<string> quickScanOverrideForTest;
    private static readonly long ExistingRootsTtlStamps = Math.Max(1L, Stopwatch.Frequency * 5L);
    private static readonly object rootsCacheGate = new object(), elevationGate = new object();
    private static volatile ExistingRootsSnapshot currentExistingSnapshot;
    private static int cachedExistingGeneration = 1;
    private static volatile int refreshEpoch = 1;
    private static bool elevationChecked, isElevatedCached;
    [ThreadStatic] private static int tlsExistingTickSkip;
    static CacheRuleRegistry() { EnsureHighConcurrencyThreadPool(); }
    internal static void EnsureHighConcurrencyThreadPool() {
        try {
            int minW, minIo;
            ThreadPool.GetMinThreads(out minW, out minIo);
            int target = Math.Min(32, Math.Max(24, Environment.ProcessorCount * 2));
            int targetW = Math.Max(minW, target), targetIo = Math.Max(minIo, target);
            if (targetW > minW || targetIo > minIo) ThreadPool.SetMinThreads(targetW, targetIo);
        } catch { }
    }
    internal static int CurrentRefreshEpoch { get { return refreshEpoch; } }
    internal static int PeekExistingGeneration {
        get { ExistingRootsSnapshot s = currentExistingSnapshot; return s != null ? s.Generation : 0; }
    }
    public static CacheRuleSpec[] All { get { return specs; } }
    public static bool IsCleanableRule(string ruleId) { return Find(ruleId) != null; }
    public static CacheRuleSpec Find(string ruleId) {
        CacheRuleSpec s;
        return (!string.IsNullOrEmpty(ruleId) && byId.TryGetValue(ruleId, out s)) ? s : null;
    }
    public static bool IsCurrentProcessElevated() {
        if (elevationChecked) return isElevatedCached;
        lock (elevationGate) {
            if (!elevationChecked) {
                try {
                    using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                        isElevatedCached = id != null && new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                } catch { isElevatedCached = false; }
                elevationChecked = true;
            }
            return isElevatedCached;
        }
    }
    public static bool HasSystemAdminCacheTargets() {
        try {
            string winDir = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.Windows);
            return winDir.Length > 0 && (PathGuard.IsCleanExistingDir(Path.Combine(winDir, "SoftwareDistribution", "Download"))
                || PathGuard.IsCleanExistingDir(Path.Combine(winDir, "Temp")));
        } catch { return false; }
    }
    public static string MapRuleToCategory(string ruleId) {
        if (string.IsNullOrEmpty(ruleId)) return "tmp";
        CacheRuleSpec spec = Find(ruleId);
        if (spec != null && !string.IsNullOrEmpty(spec.CategoryId)) return spec.CategoryId;
        if (ruleId == "REVIEW-CHATTEMP") return "wx";
        if (ruleId == "REVIEW-INSTALLERLOG") return "log";
        if (ruleId == "REVIEW-OFFICEDRAFT") return "draft";
        if (ruleId == "REVIEW-PARTIALDL") return "dl";
        if (ruleId == "REVIEW-VSCODEUPD") return "upd";
        return (ruleId.StartsWith("KEEP-", StringComparison.Ordinal) || ruleId.StartsWith("USER-", StringComparison.Ordinal))
            && (ruleId == "KEEP-SYSTEM" || ruleId == "KEEP-LOCK" || ruleId == "KEEP-MSICACHE" || ruleId == "KEEP-CHATDB"
                || ruleId == "USER-DOC" || ruleId == "USER-CONFIG" || ruleId == "USER-SCRIPT") ? "user" : "tmp";
    }
    public static void RefreshRootsCache() {
        lock (rootsCacheGate) { currentExistingSnapshot = null; cachedExistingGeneration++; refreshEpoch++; }
        PathGuard.InvalidateControlledRootsCache();
        CacheRoots.InvalidateCompiledCache();
        ContentVerifier.ClearDirectoryVerifyCache();
    }
    public static CacheRoots.Root[] DiscoverExistingRoots() {
        int gen;
        CacheRoots.Root[] arr = DiscoverExistingRootsCached(out gen);
        if (arr.Length == 0) return arr;
        CacheRoots.Root[] copy = new CacheRoots.Root[arr.Length];
        Array.Copy(arr, copy, arr.Length);
        return copy;
    }
    private static bool IsSnapshotFresh(ExistingRootsSnapshot snap) {
        return snap != null && snap.Epoch == refreshEpoch
            && (ulong)(Stopwatch.GetTimestamp() - snap.CreatedStamp) < (ulong)ExistingRootsTtlStamps;
    }
    internal static CacheRoots.Root[] DiscoverExistingRootsCached(out int generation) {
        ExistingRootsSnapshot fast = currentExistingSnapshot;
        if (fast != null && fast.Epoch == refreshEpoch && (((++tlsExistingTickSkip) & 255) != 0 || IsSnapshotFresh(fast))) {
            generation = fast.Generation;
            return fast.Roots;
        }
        CacheRoots.Root[] probed = null;
        for (int attempt = 0; attempt < 3; attempt++) {
            int epochSnap;
            lock (rootsCacheGate) {
                if (IsSnapshotFresh(currentExistingSnapshot)) {
                    generation = currentExistingSnapshot.Generation; return currentExistingSnapshot.Roots;
                }
                epochSnap = refreshEpoch;
            }
            probed = ProbeExistingRootsFromDisk();
            lock (rootsCacheGate) {
                if (refreshEpoch == epochSnap) {
                    currentExistingSnapshot = new ExistingRootsSnapshot {
                        Roots = probed, CreatedStamp = Stopwatch.GetTimestamp(),
                        Generation = ++cachedExistingGeneration, Epoch = epochSnap
                    };
                    generation = currentExistingSnapshot.Generation;
                    return probed;
                }
                if (attempt < 2 && currentExistingSnapshot != null) {
                    generation = currentExistingSnapshot.Generation; return currentExistingSnapshot.Roots;
                }
            }
        }
        generation = 0;
        return probed ?? new CacheRoots.Root[0];
    }

    private static CacheRoots.Root[] ProbeExistingRootsFromDisk() {
        CacheRoots.Root[][] perSpec = new CacheRoots.Root[specs.Length][];
        Parallel.For(0, specs.Length, delegate(int i) {
            if (specs[i].DiscoverDefaultRoots != null) { try { perSpec[i] = specs[i].DiscoverDefaultRoots(); } catch { } }
        });
        List<CacheRoots.Root> list = new List<CacheRoots.Root>(128);
        for (int i = 0; i < perSpec.Length; i++) {
            CacheRoots.Root[] roots = perSpec[i];
            for (int k = 0; roots != null && k < roots.Length; k++)
                if (roots[k] != null && !string.IsNullOrEmpty(roots[k].Directory)) list.Add(roots[k]);
        }
        return list.ToArray();
    }
    public static string[] GetQuickScanRoots() {
        if (quickScanOverrideForTest != null) return NormalizeQuickScanRoots(quickScanOverrideForTest);
        if (CacheRoots.HasInjectedForTest) return NormalizeQuickScanRoots(CacheRoots.GetInjectedDirectoriesForTest());
        CacheRoots.Root[] existing = DiscoverExistingRoots();
        string[] raw = new string[existing.Length];
        for (int i = 0; i < existing.Length; i++) raw[i] = existing[i].Directory;
        return NormalizeQuickScanRoots(raw);
    }
    public static string[] NormalizeQuickScanRoots(IEnumerable<string> candidates) {
        if (candidates == null) return new string[0];
        List<string> unique = new List<string>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string dir in candidates) {
            string canon = string.IsNullOrEmpty(dir) ? "" : PathGuard.Canonical(dir);
            try { if (PathGuard.IsCleanExistingDir(canon) && seen.Add(canon)) unique.Add(canon); } catch { }
        }
        string[] snap = unique.ToArray();
        unique.RemoveAll(delegate(string cur) {
            for (int j = 0; j < snap.Length; j++)
                if (!object.ReferenceEquals(snap[j], cur) && PathGuard.IsInside(snap[j], cur)) return true;
            return false;
        });
        return unique.ToArray();
    }
    public static void SetQuickScanRootsForTest(IEnumerable<string> roots) {
        quickScanOverrideForTest = roots == null ? null : new List<string>(roots);
        RefreshRootsCache();
    }
    public static void ClearQuickScanRootsForTest() { quickScanOverrideForTest = null; RefreshRootsCache(); }

    private static RuleMatchPattern Pat(RuleMatchStage stage, bool nameOnly, string pattern, string app, string reason,
        string consequence, string scope, string excludes, EvidenceKind ev = EvidenceKind.MagicHeader, int minAge = -1) {
        return new RuleMatchPattern {
            Stage = stage, NameOnly = nameOnly, Pattern = pattern, App = app, Reason = reason,
            Consequence = consequence, Scope = scope, Excludes = excludes, Evidence = ev, MinAgeHours = minAge
        };
    }
    private static RuleMatchPattern PatDoc(string p, string app, string rsn, string csq, string scp, string ex, int age = -1) {
        return Pat(RuleMatchStage.BeforeUserDoc, false, p, app, rsn, csq, scp, ex, EvidenceKind.MagicHeader, age);
    }
    private static RuleMatchPattern PatCfg(string p, string app, string rsn, string csq, string scp, string ex) {
        return Pat(RuleMatchStage.BeforeUserConfig, false, p, app, rsn, csq, scp, ex);
    }
    private static RuleMatchPattern PatStd(string p, string app, string rsn, string csq, string scp, string ex, int age = -1) {
        return Pat(RuleMatchStage.StandardCache, false, p, app, rsn, csq, scp, ex, EvidenceKind.MagicHeader, age);
    }

    private static CacheRuleSpec Spec(string id, string catId, string catName, string groupTitle, string groupCost,
        string ruleLabel, string expType, string expPurpose, string expRiskText, int minAgeHours, bool reportHeader,
        Func<CacheRoots.Root[]> discover, Func<string, HashBudget, Func<bool>, ContentEvidence> verifyFile,
        Func<string, Stream, string> verifyStream, params RuleMatchPattern[] patterns) {
        return new CacheRuleSpec {
            Id = id, CategoryId = catId, CategoryName = catName, GroupTitle = groupTitle, GroupCost = groupCost,
            RuleLabel = ruleLabel, ExplainType = expType, ExplainPurpose = expPurpose, ExplainRiskText = expRiskText,
            ExplainSteps = StdSteps, RootBound = true, MinAgeHours = minAgeHours, ReportHeaderInDetail = reportHeader,
            DiscoverDefaultRoots = discover, VerifyFile = verifyFile, VerifyStream = verifyStream, MatchPatterns = patterns
        };
    }
    private static CacheRuleSpec WithConfirm(CacheRuleSpec s, string[] steps, string label, string err) {
        s.ExplainSteps = steps; s.RequiresSeparateConfirm = true; s.ConfirmLabel = label; s.SeparateConfirmError = err;
        return s;
    }
    private static Func<CacheRoots.Root[]> SysRoots(bool isTemp) { return delegate { return DiscoverSystemOrWinRoots(isTemp); }; }

    private static Func<CacheRoots.Root[]> LocalRoots(string ruleId, bool dedup, params string[] relAndWhyPairs) {
        return delegate { return DiscoverLocalSubRoots(ruleId, dedup, relAndWhyPairs); };
    }
    private static CacheRuleSpec[] BuildSpecs() {
        CacheRuleSpec[] raw = new CacheRuleSpec[] {
            Spec("TMP-PKGCACHE", "pkg", "开发包管理器缓存", "开发包管理器缓存 · npm / pip / NuGet / Yarn / Go / uv", "下次安装依赖或编译时会自动重新获取；离线或私有源不可达时无法从本地读取。", "开发包管理器缓存", "开发包管理器缓存项", "npm、pip、NuGet、Yarn、Go 或 uv 等保存的包与编译缓存。", "下次安装或编译时会自动重下重建；离线或私有源不可达时无法本地读取。", 0, false,
                LocalRoots("TMP-PKGCACHE", false, "npm-cache\\_cacache\\content-v2\\sha512", "npm 的 cacache 内容库：路径结构与内容哈希双重校验", "pip\\cache", "Python pip 包与 HTTP 缓存目录，须校验 ZIP 包头或缓存体结构", "NuGet\\v3-cache", "NuGet v3 HTTP 缓存目录，须校验包头或响应缓存结构", "Yarn\\Cache", "Yarn 本地包缓存目录，须校验 GZIP/ZIP 包头或元数据结构", "pnpm-cache", "pnpm 本地包与元数据缓存目录，须校验压缩流、哈希或 JSON 元数据", "go-build", "Go 编译缓存目录，须校验哈希分片路径与非文档结构", "uv\\cache", "Python uv 包与元数据缓存目录，须校验压缩包头或序列化结构"),
                ContentVerifier.VerifyPkgCache, ContentVerifier.VerifyPkgCacheStream,
                PatDoc(@"[\\/](yarn[\\/]cache|yarn-cache|pnpm-cache|pnpm[\\/]cache)[\\/].+\.(tgz|zip)$", "开发工具（Yarn / pnpm）", "Yarn 或 pnpm 包缓存归档（GZIP 或 ZIP 包头校验通过）", "删除后下次安装依赖时会自动重新下载；离线或私有源不可达时无法从本地读取。", "Yarn\\Cache 或 pnpm-cache 下的压缩缓存包", "非缓存根、Office 文档头或损坏包"),
                PatDoc(@"[\\/]go-build[\\/]([0-9a-f]{2}[\\/][0-9a-f]{64}-[ad]|trim\.txt|README)$", "开发工具（Go 编译器）", "Go 编译缓存项（哈希路径与非文档头结构校验通过）", "删除后下次执行 go build 或 go test 时会自动重新编译生成。", "%LOCALAPPDATA%\\go-build 下的编译产物与动作索引", "非缓存根、伪造文档/数据库头或被占用项"),
                PatCfg(@"[\\/](nuget[\\/]v3-cache|v3-cache|nuget[-_a-z0-9]*)[\\/].+\.(dat|nupkg)$", "开发工具（npm / pip / NuGet / Yarn / pnpm）", "NuGet HTTP 缓存项（包头或缓存响应结构校验通过）", "删除后下次还原依赖时会自动重新下载；离线或私有源不可达时将无法从本地缓存读取。", "%LOCALAPPDATA%\\NuGet\\v3-cache 下的 .dat / .nupkg", "非缓存根、伪造空壳、文档头或被占用项"),
                PatCfg(@"[\\/](yarn[\\/]cache|yarn-cache|pnpm-cache|pnpm[\\/]cache)[\\/].+\.(tgz|dat|json)$", "开发工具（Yarn / pnpm）", "Yarn 或 pnpm 缓存项（压缩流或 JSON 元数据结构校验通过）", "删除后下次安装依赖时会自动重新拉取；离线或私有源不可达时将无法本地安装。", "%LOCALAPPDATA%\\Yarn\\Cache 与 pnpm-cache 缓存项", "非缓存根、伪造文本、用户文档头或锁文件"),
                PatCfg(@"[\\/]uv[\\/]cache[\\/].+\.(whl|tar\.gz|tgz|msgpack|http)$", "开发工具（Python uv）", "Python uv 包与元数据缓存项（压缩包头或缓存结构校验通过）", "删除后下次使用 uv 安装或同步环境时会自动重新下载。", "%LOCALAPPDATA%\\uv\\cache 下的 wheel、归档与元数据缓存", "非缓存根、重要文档/数据库/PE 头或被占用项"),
                Pat(RuleMatchStage.StandardCache, true, @"_cacache|npm-cache|yarn-|pnpm-|^[0-9a-fA-F]{124}$|\.(whl|nupkg|tgz)$", "开发工具（npm / pip / NuGet / Yarn / pnpm）", "开发包管理器缓存项（内容哈希或压缩包头结构校验通过）", "删除后该缓存项需重新下载生成。离线安装、私有源不可达或网络受限时，对应包将无法从本地缓存取得，需重新联网下载或改用本地镜像。", "npm/pip/NuGet/Yarn/pnpm/uv 受控缓存根内且结构通过", "非指定缓存根、哈希或包头不符、超限或被占用项", EvidenceKind.ContentAddressedHash),
                PatStd(@"[\\/]pip[\\/]cache[\\/](http|http-v2)[\\/].+$", "开发工具（Python pip）", "pip HTTP 缓存项（缓存序列化头或包体结构校验通过）", "删除后下次使用 pip 安装包时会自动重新联网拉取；离线时无法从本地缓存读取。", "%LOCALAPPDATA%\\pip\\cache\\http(-v2) 内缓存项", "非缓存根、结构不符或被占用文件"),
                PatStd(@"[\\/](pnpm-cache|pnpm[\\/]cache)[\\/].+$", "开发工具（pnpm）", "pnpm 缓存数据项（压缩流或元数据结构校验通过）", "删除后下次使用 pnpm 安装依赖时会自动重新联网获取。", "%LOCALAPPDATA%\\pnpm-cache 内受控缓存项", "非缓存根、用户文档头、纯文本或被占用项")),
            Spec("TMP-BROWSERCACHE", "br", "浏览器缓存", "浏览器缓存 · Edge / Chrome / Firefox 等", "网页图片与脚本缓存会自动重新加载；不包含 Cookie、密码和浏览记录。", "浏览器缓存", "浏览器网页与渲染缓存", "Edge、Chrome 或 Firefox 等保存的网页与渲染缓存。", "下次打开网页会自动重新加载；不含登录状态、密码与书签。", 0, true,
                DiscoverBrowserRoots, ContentVerifier.VerifyBrowserCache, ContentVerifier.VerifyBrowserCacheStream,
                PatStd(@"[\\/](microsoft[\\/]edge|edge[\\/]user data|google[\\/]chrome|chrome[\\/]user data|bravesoftware|brave-browser|brave[\\/]user data|vivaldi|opera software|opera stable|opera gx)[\\/](?:[^\\/]+[\\/]){0,4}(cache[\\/]cache_data|code cache|gpucache|dawncache)[\\/].+$", "浏览器（Edge / Chrome / Brave / Vivaldi / Opera）", "浏览器网页或渲染缓存项（Chromium 缓存魔数与结构校验通过）", "删除后下次访问网页时会自动重新加载资源；不包含 Cookie、密码、历史记录与书签。", "各浏览器配置下的 Cache_Data、Code Cache、GPUCache、DawnCache 纯缓存子目录", "Cookies、Login Data、历史书签、扩展及伪造头"),
                PatStd(@"[\\/]cache2[\\/]entries[\\/][0-9a-f]{40}$", "Mozilla Firefox 浏览器", "Firefox 网页响应缓存条目（cache2 哈希分片与安全头校验通过）", "删除后下次访问网页时会自动重新加载；不包含 cookies.sqlite、书签与保存的密码。", "Firefox Profiles\\*\\cache2\\entries 下的 40 位十六进制缓存项", "cookies.sqlite、places.sqlite、logins.json、key4.db 等个人数据"),
                PatStd(@"[\\/]startupcache[\\/].+\.(little|bin)$", "Mozilla Firefox 浏览器", "Firefox 启动字节码与界面缓存（二进制帧头校验通过）", "删除后下次启动 Firefox 时会自动重建缓存；不影响登录与书签。", "Firefox Profiles\\*\\startupCache 下的 .little / .bin", "文档头、SQLite 数据库头、纯文本或非缓存目录项")),
            Spec("TMP-CHATCACHE", "wx", "微信 / 办公聊天缓存", "聊天软件纯缓存 · 朋友圈 / 小程序 / 内置网页", "朋友圈看过的图片视频缓存与小程序运行包会按需重新加载；绝不触碰聊天记录与接收文件。", "聊天软件缓存", "聊天软件朋友圈与小程序缓存", "微信、企业微信或 QQ 自动缓存的朋友圈媒体与小程序包。", "再次浏览朋友圈或小程序时会自动重下；不含聊天文件与记录。", 0, true,
                ChatStorageLocator.DiscoverPureChatCacheRoots,
                ContentVerifier.VerifyChatCache, ContentVerifier.VerifyChatCacheStream,
                PatCfg(@"[\\/](sns[\\/]cache|cache[\\/]sns)[\\/](?!.*\.(?:lock|lck|lockfile|db|db-wal|db-shm|db-journal|sqlite|sqlite-wal|sqlite-shm|exe|dll|sys|ini|cfg|config|key|pem|pfx|p12|cer|crt|env|kdbx)$).+$", "微信或企业微信（朋友圈缓存）", "朋友圈图片或视频预览缓存（纯缓存子目录与媒体/二进制帧结构校验通过）", "删除后再次翻看旧朋友圈时会自动重新加载；绝不触碰聊天记录与聊天接收文件。", "微信/企业微信 Sns\\Cache 纯缓存子目录", "Msg 聊天数据库、FileStorage\\File|Video|Image|MsgAttach、文档/压缩包/程序头"),
                PatCfg(@"[\\/](applet|wmpfruntime|xplugin|xweb|radium[\\/]web[\\/]cache|cefcache|webkit_cache|nt_qq[\\/]global[\\/]nt_temp|nt_temp)[\\/](?!.*\.(?:lock|lck|lockfile|db|db-wal|db-shm|db-journal|sqlite|sqlite-wal|sqlite-shm|exe|dll|sys|ini|cfg|config|key|pem|pfx|p12|cer|crt|env|kdbx)$).+$", "微信 / 企业微信 / QQ（小程序与内置网页缓存）", "聊天软件小程序运行包或内置网页缓存（纯缓存子目录与安全头结构校验通过）", "删除后下次打开对应小程序或内置网页时会自动重新下载；不含聊天记录与接收原件。", "Applet、WMPFRuntime、XPlugin、xweb、CefCache、webkit_cache、nt_temp 纯缓存子目录", "聊天数据库、FileRecv/FileStorage 接收原件、Office/PDF/SQLite/PE 头")),
            Spec("TMP-APPCACHE", "app", "桌面软件缓存", "桌面软件与组件缓存 · VS Code / 社交办公 / WebView2", "下次打开软件时会自动重建；不含账号登录、聊天记录与个人配置。", "桌面软件缓存", "桌面软件与组件缓存", "桌面软件或 WebView2 组件保存的网页、脚本与渲染缓存。", "下次打开软件时会自动重建；不含账号登录、聊天记录与个人配置。", 0, true,
                DiscoverAppCacheRoots, ContentVerifier.VerifyAppCache, ContentVerifier.VerifyAppCacheStream,
                PatDoc(@"[\\/](code|cursor)[\\/]cachedextensionvsixs[\\/][^\\/]+$", "桌面开发工具（VS Code / Cursor）", "编辑器已安装插件的离线安装包缓存（ZIP/VSIX 包头校验通过）", "删除后不影响已安装的插件运行；重装同版本插件时会自动重新下载。", "%APPDATA%\\Code|Cursor\\CachedExtensionVsiXs 下的插件包缓存", "settings.json、workspaceStorage、Office OpenXML 文档头或损坏包"),
                PatStd(@"[\\/](cache[\\/]cache_data|code cache|gpucache|dawncache)[\\/].+$", "桌面软件或 WebView2 组件", "桌面软件或 WebView2 网页与渲染缓存（Chromium 缓存结构校验通过）", "删除后下次打开对应软件时会自动重新加载缓存；不含登录凭据、聊天记录与个人设置。", "受控桌面软件及 EBWebView 下的 Cache_Data / Code Cache / GPUCache / DawnCache", "Cookies、Local Storage、IndexedDB、settings.json、state.vscdb 等用户数据"),
                PatStd(@"[\\/](code|cursor)[\\/]cacheddata[\\/][0-9a-f]{8,64}[\\/].+$", "桌面开发工具（VS Code / Cursor）", "编辑器版本编译字节码缓存（V8 CachedData 结构校验通过）", "删除后下次启动编辑器时会自动重建字节码缓存；不影响代码与个人配置。", "%APPDATA%\\Code|Cursor\\CachedData\\<commit> 下的编译缓存", "用户配置、工作区状态、文档/数据库/可执行程序头")),
            Spec("TMP-THUMBCACHE", "thumb", "缩略图与图标缓存", "缩略图与图标缓存", "Windows 会自动重建，下次打开文件夹时预览稍慢。正在使用的文件会跳过。", "缩略图/图标缓存", "缩略图与图标缓存", "资源管理器保存的图片、视频预览小图。", "资源管理器会自动重新生成，下次打开文件夹时预览稍慢。", 0, true,
                LocalRoots("TMP-THUMBCACHE", false, "Microsoft\\Windows\\Explorer", "Windows 缩略图/图标缓存目录，文件头必须是 CMMM"),
                ContentVerifier.VerifyThumbcache, ContentVerifier.VerifyThumbcacheStream,
                PatDoc(@"[\\/]microsoft[\\/]windows[\\/]explorer[\\/](thumbcache|iconcache)_[^\\/]*\.db$", "Windows 资源管理器", "Windows 缩略图/图标缓存（结构校验通过）", "删除后资源管理器会自动重新生成，下次打开文件夹时预览图会稍慢。正被资源管理器占用的文件会自动跳过。", "Explorer 目录下的 thumbcache_*/iconcache_*.db", "索引文件(*_idx.db)、结构不符、占用或目录外同名项")),
            Spec("TMP-SHADERCACHE", "shader", "图形与着色器缓存", "图形与着色器缓存 · DirectX / NVIDIA / AMD", "游戏或图形程序下次启动时会自动重新编译着色器。", "图形与着色器缓存", "图形与着色器缓存", "DirectX 或显卡驱动保存的已编译着色器缓存。", "游戏或图形软件下次启动时会自动重新编译着色器。", 0, true,
                LocalRoots("TMP-SHADERCACHE", true, "D3DSCache", "DirectX 着色器缓存目录，须通过二进制头与定界结构校验", "NVIDIA\\DXCache", "NVIDIA DirectX 着色器缓存目录，须通过二进制帧头校验", "NVIDIA\\GLCache", "NVIDIA OpenGL 着色器缓存目录，须通过二进制帧头校验", "NVIDIA Corporation\\NV_Cache", "NVIDIA 传统着色器缓存目录，须通过二进制帧头校验", "AMD\\DxCache", "AMD DirectX 着色器缓存目录，须通过二进制帧头校验", "AMD\\DxcCache", "AMD DXC 着色器缓存目录，须通过二进制帧头校验", "AMD\\GLCache", "AMD OpenGL 着色器缓存目录，须通过二进制帧头校验", "AMD\\VkCache", "AMD Vulkan 着色器缓存目录，须通过二进制帧头校验", "Intel\\ShaderCache", "Intel 图形着色器缓存目录，须通过二进制帧头校验"),
                ContentVerifier.VerifyShaderCache, ContentVerifier.VerifyShaderCacheStream,
                Pat(RuleMatchStage.StandardCache, true, @"\.(val|idx|dxbc|nvph|parc)$", "DirectX 或显卡图形驱动", "图形着色器缓存文件（二进制头与非空定界结构校验通过）", "删除后游戏或图形软件下次启动时会自动重新编译着色器，首次加载可能稍慢。", "D3DSCache 与显卡着色器缓存目录下的着色器缓存项", "*.lock、纯文本或文档头、非着色器缓存目录"),
                PatStd(@"[\\/](d3dscache|dxcache|dxccache|glcache|nv_cache|vkcache|shadercache)[\\/](?!.*\.lock$).+\.(val|idx|bin|toc|parc|dxbc|nvph)$", "显卡图形驱动（DirectX / NVIDIA / AMD / Intel）", "显卡着色器编译缓存（二进制帧头与防文档头校验通过）", "删除后游戏或 3D 软件下次运行时会自动重新编译着色器。", "NVIDIA / AMD / Intel / DirectX 受控着色器缓存目录", "*.lock、Office/PDF/ZIP/PE/图片头、纯文本或被占用项"),
                PatStd(@"[\\/](dxcache|dxccache|glcache|nv_cache|vkcache|shadercache)[\\/][0-9a-fA-F_]{6,64}(\.(?!lock$)[a-z0-9]{1,6})?$", "显卡图形驱动（NVIDIA / AMD / Intel）", "显卡哈希命名着色器缓存块（二进制结构校验通过）", "删除后图形程序下次启动时会自动重建着色器缓存。", "显卡驱动 DXCache / GLCache / VkCache / ShaderCache 目录内哈希块", "*.lock、个人文档头、数据库头或空壳文件")),
            Spec("TMP-SYSTEMP", "systmp", "系统与软件临时文件", "系统与软件临时文件 · 过期残留与临时日志", "临时目录中超过冷却期且未占用的临时残留与日志；正在使用的文件会跳过。", "系统与软件临时文件", "过期的系统与软件临时文件", "用户临时目录中超过冷却期未修改的临时文件与日志。", "软件遗留的过期临时残留；近期文件与占用项会自动跳过。", 24, false,
                SysRoots(true), ContentVerifier.VerifySystemTemp, ContentVerifier.VerifySystemTempStream,
                PatDoc(@"[\\/]temp[\\/](is-[a-z0-9]+\.tmp|ns[a-z0-9]+\.tmp|squirreltemp|scoped_dir[0-9]+_[0-9]+|msi[0-9a-f]+\.tmp|\{[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}\}|(edge|chrome)_bits_[0-9]+_[0-9]+|(msedge|chrome)_installer[^\\/]*|pip-(unpack|ephem|req-build)-[^\\/]+|npm-[0-9]+-[0-9a-f]+|pyinstaller-[^\\/]+)[\\/](?!.*(?:^|[\\/])(?:\~\$|\~df|\~wr)).+\.(exe|dll|cab|nupkg|zip|7z|tgz|pak|dat|bin|json|xml|js|css|tmp|temp|log|etl)$", "安装或更新程序临时解包目录", "用户临时目录内专用安装/更新解包沙盒中超过 48 小时未修改的残留文件", "删除后旧安装解包残留不再保留；未满 48 小时或正在运行的安装文件会自动跳过。", "%LOCALAPPDATA%\\Temp 下专用安装/更新沙盒子目录内满 48 小时的解包残留", "7zO*/Rar$* 压缩预览目录、未满 48h、Office/PDF/PSD/SQLite/证书头", 48),
                PatStd(@"[\\/]temp[\\/](?:[^\\/]+[\\/])*(?!~\$|~df|~wr)[^\\/]+\.(log|etl)$", "系统或软件临时诊断日志", "用户临时目录中超过 24 小时未修改的临时日志或跟踪记录", "删除后旧临时日志不再保留；正在写入或未满 24 小时的日志会自动跳过。", "仅限 %LOCALAPPDATA%\\Temp 下满 24 小时的 .log / .etl", "非 Temp 目录日志、未满 24h、Office 草稿及文档/程序/压缩包头", 24),
                Pat(RuleMatchStage.AfterNamedReviews, true, @"^(?!~\$|~df|~wr).+\.(tmp|temp)$", "系统或软件临时文件", "当前用户临时目录中超过 24 小时未修改的临时文件", "删除后旧临时数据不再保留；正在使用或未满 24 小时的文件会自动跳过。", "仅限 %LOCALAPPDATA%\\Temp 下满 24 小时的 .tmp/.temp", "系统 Temp、未满 24h、Office 草稿及文档/程序头", EvidenceKind.MagicHeader, 24)),
            Spec("TMP-WER", "dump", "系统转储与诊断日志", "Windows 错误报告历史 · WER 归档", "清理旧诊断报告记录不影响系统或软件正常运行。", "错误报告历史", "Windows 错误报告记录", "程序异常或卡死时 Windows 自动生成的历史诊断报告。", "清理旧报告记录不影响系统或软件正常运行。", 0, true,
                LocalRoots("TMP-WER", false, "Microsoft\\Windows\\WER\\ReportArchive", "Windows 错误报告历史归档目录，须通过 WER/MSCF/MDMP 头结构校验", "Microsoft\\Windows\\WER\\ReportQueue", "Windows 错误报告待处理队列目录，须通过 WER/MSCF/MDMP 头结构校验"),
                ContentVerifier.VerifyWer, ContentVerifier.VerifyWerStream,
                PatDoc(@"[\\/]wer[\\/](reportarchive|reportqueue)[\\/].+\.(wer|cab|dmp|mdmp|hdmp)$", "Windows 错误报告服务", "Windows 历史错误报告与诊断归档（WER/MSCF/MDMP 头结构校验通过）", "删除后旧错误报告记录不再保留；不影响系统与软件正常运行。", "%LOCALAPPDATA%\\Microsoft\\Windows\\WER\\ReportArchive 与 ReportQueue", "非 WER 目录、伪造文档头、内核转储头或被占用文件")),
            Spec("TMP-WINUPDATE", "winupd", "Windows 更新缓存", "Windows 更新下载缓存 · SoftwareDistribution", "已下载超过 48 小时的系统更新安装包缓存；不影响已安装的系统补丁。", "系统更新缓存", "Windows 更新下载缓存", "Windows Update 下载的系统更新安装包缓存副本。", "清理满 48 小时的旧下载包不影响已安装的系统更新。", 48, true,
                SysRoots(false), ContentVerifier.VerifyWinUpdate, ContentVerifier.VerifyWinUpdateStream,
                PatDoc(@"[\\/]softwaredistribution[\\/]download[\\/](?!.*(?:^|[\\/])datastore(?:[\\/]|$))(?!.*\.(?:lock|lck|lockfile|edb|docx|doc|xlsx|xls|pptx|ppt|pdf|psd|rtf|pfx|p12|cer|crt|key|pem|kdbx|jpg|jpeg|png|gif|bmp|webp|heic|mp4|mov|avi|mkv|sqlite|sqlite3|sqlite-wal|sqlite-shm|db|db-wal|db-shm|db-journal)$).+$", "Windows Update 服务", "Windows Update 下载缓存包（满 48 小时且通过更新包或清单头校验）", "删除满 48 小时的旧更新下载副本不影响已安装的系统补丁；未满 48 小时或占用项会自动跳过。", "%WINDIR%\\SoftwareDistribution\\Download 下满 48 小时的系统更新下载包", "DataStore 目录、未满 48h、Office/PDF/PSD/SQLite/证书头或被占用文件", 48)),
            WithConfirm(Spec("TMP-CRASHDUMP", "dump", "系统转储与诊断日志", "系统转储与诊断日志 · 崩溃转储", "删除后无法再把这次崩溃报告发给软件厂商。默认不选。", "崩溃转储", "程序崩溃转储", "程序崩溃时保存的内存状态，供开发者查问题。", "删除后无法再把这次崩溃报告发给软件厂商。", 0, true,
                LocalRoots("TMP-CRASHDUMP", false, "CrashDumps", "Windows 崩溃转储目录，文件头必须是 MDMP 结构"),
                ContentVerifier.VerifyCrashDump, ContentVerifier.VerifyCrashDumpStream,
                Pat(RuleMatchStage.StandardCache, true, @"^crashdumps$|\.dmp$", "Windows 错误报告", "程序崩溃时生成的转储文件（MDMP 结构校验通过）", "删除后无法再把这次崩溃报告发给软件厂商；不影响程序本身运行。", "%LOCALAPPDATA%\\CrashDumps 下结构合法的 MDMP 转储", "结构不符、内核转储头、不在 CrashDumps 内的 .dmp")),
                DumpSteps, "我确认不再需要这份崩溃报告", "请单独确认删除崩溃转储的后果。")
        };
        for (int i = 0; i < raw.Length; i++) raw[i].Order = i;
        return raw;
    }

    private static Dictionary<string, CacheRuleSpec> BuildLookup(CacheRuleSpec[] list) {
        Dictionary<string, CacheRuleSpec> map = new Dictionary<string, CacheRuleSpec>(StringComparer.Ordinal);
        for (int i = 0; i < list.Length; i++) map[list[i].Id] = list[i];
        return map;
    }
    private static List<FastSubDir> EnumerateSubDirsFast(string parentDir, int maxResults) {
        List<FastSubDir> result = new List<FastSubDir>(16);
        if (string.IsNullOrEmpty(parentDir)) return result;
        string prefix = parentDir[parentDir.Length - 1] == '\\' ? parentDir : (parentDir + "\\");
        string pattern = prefix.Length >= 240 && !prefix.StartsWith("\\\\?\\", StringComparison.Ordinal)
            ? ("\\\\?\\" + prefix + "*") : (prefix + "*");
        RulesWin32.WIN32_FIND_DATAW fd;
        IntPtr h = RulesWin32.FindFirstFileExW(pattern, 1, out fd, 0, IntPtr.Zero, RulesWin32.FIND_FIRST_EX_LARGE_FETCH);
        if (h == RulesWin32.INVALID_HANDLE_VALUE)
            h = RulesWin32.FindFirstFileExW(pattern, 0, out fd, 0, IntPtr.Zero, 0);
        if (h == RulesWin32.INVALID_HANDLE_VALUE) return result;
        try {
            do {
                if ((fd.dwFileAttributes & RulesWin32.FILE_ATTR_DIRECTORY) == 0) continue;
                string name = fd.cFileName;
                if (string.IsNullOrEmpty(name) || name == "." || name == "..") continue;
                result.Add(new FastSubDir {
                    Name = name, FullPath = prefix + name, Attributes = (FileAttributes)fd.dwFileAttributes
                });
                if (maxResults > 0 && result.Count >= maxResults) break;
            } while (RulesWin32.FindNextFileW(h, out fd));
        } finally { RulesWin32.FindClose(h); }
        return result;
    }
    private static bool TryAddCleanDir(List<CacheRoots.Root> list, HashSet<string> seen, string rule, string path, string why) {
        string canon = PathGuard.CanonicalFast(path);
        if (canon.Length == 0 || (!object.ReferenceEquals(canon, path) && PathGuard.HasAnyReparseComponent(canon))) return false;
        if (seen == null || seen.Add(canon)) list.Add(new CacheRoots.Root { RuleId = rule, Directory = canon, Why = why });
        return true;
    }
    private static bool TryAddChildDir(List<CacheRoots.Root> list, HashSet<string> seen, string r, string path, string why) {
        uint attr = RulesWin32.GetFileAttributesW(path);
        return attr != RulesWin32.INVALID_FILE_ATTRIBUTES && (attr & RulesWin32.FILE_ATTR_DIRECTORY) != 0
            && (attr & RulesWin32.FILE_ATTR_REPARSE_POINT) == 0 && TryAddCleanDir(list, seen, r, path, why);
    }
    private static string ValidateSafeChildBase(string anchor, string dir) {
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return "";
        string canon = PathGuard.Canonical(dir);
        if (!PathGuard.IsCleanExistingDir(canon)) return "";
        return (!string.IsNullOrEmpty(anchor) && PathGuard.IsInside(anchor, canon) && PathGuard.HasReparseAncestor(anchor, canon))
            ? "" : canon;
    }
    private static bool AddIfValid(List<CacheRoots.Root> list, HashSet<string> seen, string anc, string r, string d, string why) {
        try {
            string canon = ValidateSafeChildBase(anc, d);
            if (canon.Length == 0 || (seen != null && !seen.Add(canon))) return false;
            list.Add(new CacheRoots.Root { RuleId = r, Directory = canon, Why = why });
            return true;
        } catch { return false; }
    }
    private static CacheRoots.Root[] DiscoverLocalSubRoots(string ruleId, bool dedup, params string[] relAndWhyPairs) {
        List<CacheRoots.Root> list = new List<CacheRoots.Root>();
        string local = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.LocalApplicationData);
        if (local.Length == 0) return list.ToArray();
        HashSet<string> seen = dedup ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : null;
        for (int i = 0; i + 1 < relAndWhyPairs.Length; i += 2)
            AddIfValid(list, seen, local, ruleId, Path.Combine(local, relAndWhyPairs[i]), relAndWhyPairs[i + 1]);
        return list.ToArray();
    }
    private static CacheRoots.Root[] DiscoverSystemOrWinRoots(bool isTemp) {
        List<CacheRoots.Root> list = new List<CacheRoots.Root>();
        HashSet<string> seen = isTemp ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : null;
        if (isTemp) {
            string local = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.LocalApplicationData);
            if (local.Length > 0)
                AddIfValid(list, seen, local, "TMP-SYSTEMP", Path.Combine(local, "Temp"), "当前用户临时目录（按分级冷却时间与内容防误删规则核验）");
        }
        string winDir = IsCurrentProcessElevated() ? AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.Windows) : "";
        if (winDir.Length > 0) {
            if (isTemp)
                AddIfValid(list, seen, winDir, "TMP-SYSTEMP", Path.Combine(winDir, "Temp"), "Windows 系统临时目录（管理员模式下按分级冷却时间与内容防误删规则核验）");
            else
                AddIfValid(list, null, winDir, "TMP-WINUPDATE", Path.Combine(winDir, "SoftwareDistribution", "Download"),
                    "Windows Update 下载缓存目录（管理员模式下仅限满 48 小时的下载包，排除 DataStore）");
        }
        return list.ToArray();
    }
    private static CacheRoots.Root[] DiscoverBrowserRoots() {
        List<CacheRoots.Root> list = new List<CacheRoots.Root>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string local = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.LocalApplicationData);
        string roaming = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.ApplicationData);
        if (local.Length > 0) {
            string[] crPairs = { "Microsoft\\Edge\\User Data", "Microsoft Edge", "Google\\Chrome\\User Data", "Google Chrome",
                "BraveSoftware\\Brave-Browser\\User Data", "Brave 浏览器", "Vivaldi\\User Data", "Vivaldi 浏览器" };
            for (int i = 0; i < crPairs.Length; i += 2)
                CollectChromiumProfileCaches(list, seen, local, Path.Combine(local, crPairs[i]), crPairs[i + 1]);
            try {
                string ffBase = ValidateSafeChildBase(local, Path.Combine(local, "Mozilla", "Firefox", "Profiles"));
                List<FastSubDir> ff = ffBase.Length > 0 ? EnumerateSubDirsFast(ffBase, 0) : new List<FastSubDir>(0);
                for (int i = 0; i < ff.Count; i++) {
                    if ((ff[i].Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    TryAddChildDir(list, seen, "TMP-BROWSERCACHE", ff[i].FullPath + "\\cache2\\entries", "Mozilla Firefox 网页缓存子目录（排除 cookies.sqlite 与书签密码）");
                    TryAddChildDir(list, seen, "TMP-BROWSERCACHE", ff[i].FullPath + "\\startupCache", "Mozilla Firefox 启动字节码缓存子目录");
                }
            } catch { }
        }
        string[] opPairs = { "Opera Stable", "Opera 浏览器", "Opera GX Stable", "Opera GX 浏览器" };
        foreach (string anchor in new string[] { local, roaming }) {
            if (anchor.Length == 0) continue;
            for (int i = 0; i < opPairs.Length; i += 2) {
                try {
                    string op = ValidateSafeChildBase(anchor, Path.Combine(anchor, "Opera Software", opPairs[i]));
                    if (op.Length == 0) continue;
                    AddPureChromiumQuad(list, seen, op, "TMP-BROWSERCACHE", op, opPairs[i + 1]);
                    string defDir = Path.Combine(op, "Default");
                    if (Directory.Exists(defDir) && !PathGuard.IsReparsePoint(defDir))
                        AddPureChromiumQuad(list, seen, op, "TMP-BROWSERCACHE", defDir, opPairs[i + 1]);
                } catch { }
            }
        }
        return list.ToArray();
    }
    private static void CollectChromiumProfileCaches(List<CacheRoots.Root> list, HashSet<string> seen,
        string anchor, string userDataDir, string browserName) {
        try {
            string canonUser = ValidateSafeChildBase(anchor, userDataDir);
            if (canonUser.Length == 0) return;
            List<FastSubDir> profiles = EnumerateSubDirsFast(canonUser, 0);
            for (int i = 0; i < profiles.Count; i++) {
                if ((profiles[i].Attributes & FileAttributes.ReparsePoint) != 0
                    || !IsBrowserProfileName(profiles[i].Name)) continue;
                List<FastSubDir> children = EnumerateSubDirsFast(profiles[i].FullPath, 0);
                bool dummy = false;
                for (int k = 0; k < children.Count; k++)
                    if ((children[k].Attributes & FileAttributes.ReparsePoint) == 0)
                        TryMatchChromiumQuadChild(list, seen, "TMP-BROWSERCACHE", children[k], browserName,
                            "网页缓存子目录（排除凭据与记录）", ref dummy);
            }
        } catch { }
    }
    private static bool TryMatchChromiumQuadChild(List<CacheRoots.Root> list, HashSet<string> seen,
        string ruleId, FastSubDir ch, string label, string cacheDataSuffix, ref bool added) {
        string cn = ch.Name;
        if (AsciiFast.Equals(cn, "cache")) {
            if (TryAddChildDir(list, seen, ruleId, ch.FullPath + "\\Cache_Data", label + " " + cacheDataSuffix)) added = true;
            return true;
        }
        string why = AsciiFast.Equals(cn, "code cache") ? " 脚本字节码缓存子目录" : (AsciiFast.Equals(cn, "gpucache")
            ? " GPU 着色器缓存子目录" : (AsciiFast.Equals(cn, "dawncache") ? " WebGPU Dawn 缓存子目录" : null));
        if (why == null) return false;
        if (TryAddCleanDir(list, seen, ruleId, ch.FullPath, label + why)) added = true;
        return true;
    }
    private static void AddPureChromiumQuad(List<CacheRoots.Root> list, HashSet<string> seen,
        string anchor, string ruleId, string parentDir, string label) {
        string[] relWhy = { "Cache\\Cache_Data", " 网页缓存子目录（排除凭据与配置）", "Code Cache", " 脚本字节码缓存子目录",
            "GPUCache", " GPU 着色器缓存子目录", "DawnCache", " WebGPU Dawn 缓存子目录" };
        for (int i = 0; i < relWhy.Length; i += 2)
            AddIfValid(list, seen, anchor, ruleId, Path.Combine(parentDir, relWhy[i]), label + relWhy[i + 1]);
    }
    internal static bool IsBrowserProfileName(string name) {
        return !string.IsNullOrEmpty(name) && (AsciiFast.Equals(name, "default")
            || AsciiFast.StartsWith(name, "profile ") || AsciiFast.Equals(name, "guest profile"));
    }
    private static CacheRoots.Root[] DiscoverAppCacheRoots() {
        List<CacheRoots.Root> list = new List<CacheRoots.Root>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string local = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.LocalApplicationData);
        string roaming = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.ApplicationData);
        string selfDataDir = "", selfWebViewDir = "";
        try {
            string bd = PathGuard.Canonical(AppDomain.CurrentDomain.BaseDirectory);
            if (bd.Length > 0) selfDataDir = Path.Combine(bd, "data");
        } catch { }
        try { selfWebViewDir = PathGuard.Canonical(Environment.GetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER") ?? ""); } catch { }
        if (PathGuard.IsCleanExistingDir(roaming))
            ProbeBoundedAppDataBase(list, seen, roaming, true, selfDataDir, selfWebViewDir);
        if (PathGuard.IsCleanExistingDir(local)) {
            string steamHtml = Path.Combine(local, "Steam", "htmlcache");
            if (PathGuard.IsCleanExistingDir(steamHtml)) AddPureChromiumQuad(list, seen, local, "TMP-APPCACHE", steamHtml, "Steam 内置网页");
            ProbeBoundedAppDataBase(list, seen, local, false, selfDataDir, selfWebViewDir);
        }
        CacheRoots.Root[] result = list.ToArray();
        Array.Sort(result, delegate(CacheRoots.Root a, CacheRoots.Root b) {
            return StringComparer.OrdinalIgnoreCase.Compare(a.Directory, b.Directory);
        });
        return result;
    }
    private static void ProbeBoundedAppDataBase(List<CacheRoots.Root> list, HashSet<string> seen, string baseAnchor,
        bool isRoaming, string selfData, string selfWv) {
        List<FastSubDir> topDirs = EnumerateSubDirsFast(baseAnchor, 256);
        if (topDirs.Count == 0) return;
        object mergeGate = new object();
        Parallel.For(0, topDirs.Count, delegate(int i) {
            FastSubDir top = topDirs[i];
            try {
                if ((top.Attributes & FileAttributes.ReparsePoint) != 0 || ShouldSkipAppTopLevelName(top.Name)
                    || IsExcludedSelfOrProtectedAppRoot(top.FullPath, top.Name, selfData, selfWv)) return;
                List<FastSubDir> topChildren = EnumerateSubDirsFast(top.FullPath, 0);
                if (topChildren.Count == 0) return;
                List<CacheRoots.Root> localHits = new List<CacheRoots.Root>(4);
                bool looksLikeSingleApp;
                bool isEditor = isRoaming && (AsciiFast.Equals(top.Name, "code") || AsciiFast.Equals(top.Name, "cursor"));
                bool hit1 = InspectAppDirChildren(localHits, null, top.Name, topChildren,
                    isEditor, selfData, selfWv, out looksLikeSingleApp);
                if (!hit1 && !looksLikeSingleApp && topChildren.Count <= 16) {
                    for (int k = 0; k < topChildren.Count; k++) {
                        FastSubDir sub = topChildren[k];
                        try {
                            if ((sub.Attributes & FileAttributes.ReparsePoint) != 0 || ShouldSkipVendorSubDir(top.Name, sub.Name)
                                || IsExcludedSelfOrProtectedAppRoot(sub.FullPath, sub.Name, selfData, selfWv)) continue;
                            List<FastSubDir> subChildren = EnumerateSubDirsFast(sub.FullPath, 0);
                            bool subLooksApp;
                            if (subChildren.Count > 0)
                                InspectAppDirChildren(localHits, null, sub.Name, subChildren,
                                    false, selfData, selfWv, out subLooksApp);
                        } catch { }
                    }
                }
                if (localHits.Count > 0) {
                    lock (mergeGate) {
                        for (int m = 0; m < localHits.Count; m++) if (seen.Add(localHits[m].Directory)) list.Add(localHits[m]);
                    }
                }
            } catch { }
        });
    }
    private static bool InspectAppDirChildren(List<CacheRoots.Root> list, HashSet<string> seen, string appLabel,
        List<FastSubDir> children, bool checkEditorCaches, string selfData, string selfWv, out bool looksLikeSingleApp) {
        looksLikeSingleApp = false;
        bool found = false;
        for (int i = 0; i < children.Count; i++) {
            FastSubDir ch = children[i];
            if ((ch.Attributes & FileAttributes.ReparsePoint) != 0) continue;
            string n = ch.Name;
            if (TryMatchChromiumQuadChild(list, seen, "TMP-APPCACHE", ch, appLabel, "网页缓存子目录（排除凭据与配置）", ref found)) {
                looksLikeSingleApp = true;
            } else if (AsciiFast.Equals(n, "ebwebview")) {
                looksLikeSingleApp = true;
                if (!IsExcludedSelfOrProtectedAppRoot(ch.FullPath, n, selfData, selfWv)
                    && InspectEbWebViewDir(list, seen, ch.FullPath, appLabel, selfData, selfWv)) found = true;
            } else if (checkEditorCaches && (AsciiFast.Equals(n, "cacheddata") || AsciiFast.Equals(n, "cachedextensionvsixs"))) {
                looksLikeSingleApp = true;
                string why = AsciiFast.Equals(n, "cacheddata") ? " V8 编译缓存子目录" : " 插件安装包缓存子目录";
                if (TryAddCleanDir(list, seen, "TMP-APPCACHE", ch.FullPath, appLabel + why)) found = true;
            } else if (SingleAppMarkerDirs.Contains(n)) {
                looksLikeSingleApp = true;
            }
        }
        return found;
    }
    private static bool InspectEbWebViewDir(List<CacheRoots.Root> list, HashSet<string> seen,
        string ebWebViewPath, string appLabel, string selfData, string selfWv) {
        bool found = false;
        try {
            List<FastSubDir> profiles = EnumerateSubDirsFast(ebWebViewPath, 16);
            for (int i = 0; i < profiles.Count; i++) {
                FastSubDir wp = profiles[i];
                if ((wp.Attributes & FileAttributes.ReparsePoint) != 0 || !IsBrowserProfileName(wp.Name)
                    || IsExcludedSelfOrProtectedAppRoot(wp.FullPath, wp.Name, selfData, selfWv)) continue;
                List<FastSubDir> wpChildren = EnumerateSubDirsFast(wp.FullPath, 0);
                bool dummy;
                if (wpChildren.Count > 0
                    && InspectAppDirChildren(list, seen, appLabel + " WebView2", wpChildren, false, selfData, selfWv, out dummy))
                    found = true;
            }
        } catch { }
        return found;
    }
    private static bool ShouldSkipAppTopLevelName(string name) {
        return string.IsNullOrEmpty(name) || name[0] == '.' || name[0] == '{'
            || AsciiFast.StartsWith(name, "keepass") || SkippedAppTopNames.Contains(name);
    }
    private static bool ShouldSkipVendorSubDir(string vendorName, string subName) {
        if (string.IsNullOrEmpty(subName) || subName[0] == '.') return true;
        string v = (vendorName ?? "").ToLowerInvariant(), s = subName.ToLowerInvariant();
        if (s == "temp" || s == "tmp" || s == "logs" || s == "crashpad" || s == "crashdumps") return true;
        if (v == "google" && (s == "chrome" || s.StartsWith("chrome ", StringComparison.Ordinal))) return true;
        return v == "microsoft" && (s.StartsWith("edge", StringComparison.Ordinal)
            || s.StartsWith("windows", StringComparison.Ordinal)
            || s.StartsWith("clr_v", StringComparison.Ordinal) || MsProtectedSubDirs.Contains(s));
    }
    private static bool IsExcludedSelfOrProtectedAppRoot(string fullPath, string leafName, string selfData, string selfWv) {
        if (AsciiFast.Equals(leafName, "anping") || AsciiFast.Contains(fullPath, "canidelete")
            || AsciiFast.Contains(fullPath, "can-i-delete") || AsciiFast.Contains(fullPath, "\\anping\\")) return true;
        return PathGuard.Overlaps(fullPath, selfData) || PathGuard.Overlaps(fullPath, selfWv);
    }
}
