using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32.SafeHandles;

public sealed class AnPingBridge : IDisposable {
    public delegate bool RelaunchAdminDelegate(string autoActionArg, out bool cancelledByUser, out string error);
    private const int WM_NCLBUTTONDOWN = 0xA1, HTCAPTION = 0x2, MaxFilesPerCategory = 500;
    private const double GbDiv = 1024.0 * 1024.0 * 1024.0;
    private readonly Form hostForm; private readonly WebView2 webView;
    private readonly JavaScriptSerializer inboundSerializer = new JavaScriptSerializer { MaxJsonLength = 262144, RecursionLimit = 16 };
    private readonly object diagnosticLock = new object();
    private readonly ManualResetEventSlim activeFileOpDone = new ManualResetEventSlim(true);
    private readonly ScanSessionHost session = new ScanSessionHost();
    private readonly ScanBudget scanBudget;
    private readonly List<ListRow> allRows = new List<ListRow>();
    private readonly Dictionary<int, ListRow> idMap = new Dictionary<int, ListRow>();
    private readonly Dictionary<int, string> projectedJsonById = new Dictionary<int, string>();
    private readonly Dictionary<ListRow, int> rowIds = new Dictionary<ListRow, int>();
    private readonly List<string> selectedTargets = new List<string>(), currentScanRoots = new List<string>();
    private readonly System.Windows.Forms.Timer progressTimer = new System.Windows.Forms.Timer { Interval = 30 };
    private readonly string diagnosticFile = AppDataPaths.Diagnostics;
    private DirectorySummary directorySummary; private List<string> pendingStart; private List<ListRow> detailSnapshot;
    private Dictionary<string, CategoryAccumulator> liveCatMap; private List<CategoryAccumulator> liveCatOrder;
    private LargeFilesCacheEntry cachedLargeFiles; private ReviewGroupsCacheEntry cachedReviewGroups;
    private FilesPageCacheEntry cachedFilesPage; private IRecycleBin customTestRecycleBin;
    private string customDeleteLogPathForTest, currentScanRoot = "", currentDriveLabel = "", cleanLockedReason = "";
    private Action<string> messageCaptureForTest; private RelaunchAdminDelegate relaunchHandlerForTest;
    private int inFlightFileTech, nextFileId = 1, deliveredFiles, lastDirectorySummaryUpdateCount;
    private int snapshotVersion, rowsMutationVersion = 1, diagnosticCount, lastAggregatedRowCount;
    private long scanSessionId, lockedCacheBytes, currentDriveFreeBytes, currentDriveTotalBytes;
    private bool scanOpen, stopRequested, budgetReached, pendingQuickScan, pendingChatScan, cachedIsAdmin, cachedHasAdminTargets;
    private volatile bool cleaning, recyclingSingle, closingOrDisposed, isClosingGracefully, cleanStopRequested;
    private volatile object lastPostedPayload;
    private static readonly object[] emptyFilesArray = new object[0];
    private static readonly StringComparer ZhCnNameComparer = StringComparer.Create(CultureInfo.GetCultureInfo("zh-CN"), false);
    private static readonly string StaticInstallerCacheDir;
    private static readonly Dictionary<string, string> StaticMsiPurposeDict;
    private static readonly KeyValuePair<string, string>[] StaticCategoryDefinitions;
    private static readonly HashSet<string> StaticAllowedCategorySet;

    static AnPingBridge() {
        try {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            StaticInstallerCacheDir = PathGuard.Canonical(Path.Combine(win, "Installer"));
        } catch { StaticInstallerCacheDir = ""; }
        StaticMsiPurposeDict = new Dictionary<string, string> {
            { "title", "Windows Installer 安装维护缓存" },
            { "basis", "位置与扩展名符合 Windows Installer 默认缓存位置；这是目录用途说明，不是该文件内容或归属的验证。" },
            { "use", "微软说明：此缓存保存已安装应用的重要文件，用于软件修复、更新和卸载。缺失后可能直到进行这些操作时才暴露问题。" },
            { "owner", "尚未核实具体所属软件；不能从随机文件名或体积推断，也不能据此判断为孤立残留。" },
            { "advice", "不建议手动删除。若不再需要对应软件，请使用其正式卸载入口；缓存异常应联系软件厂商，不要逐个试删。" },
            { "source", "微软官方 · KB 2667628" },
            { "url", "https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/missing-windows-installer-cache" }
        };
        var list = new List<KeyValuePair<string, string>>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        Action<string, string> add = delegate(string id, string name) {
            if (!string.IsNullOrEmpty(id) && seen.Add(id)) list.Add(new KeyValuePair<string, string>(id, name));
        };
        add("wx", "微信 / 办公聊天缓存");
        foreach (CacheRuleSpec s in CacheRuleRegistry.All)
            if (s.CategoryId != "tmp") add(s.CategoryId, string.IsNullOrEmpty(s.CategoryName) ? s.RuleLabel : s.CategoryName);
        add("log", "安装与系统更新日志"); add("draft", "办公草稿与自动保存");
        add("dl", "未完成下载残留"); add("upd", "应用程序更新残留");
        add("user", "受保护系统/用户数据"); add("tmp", "其他未识别文件");
        StaticCategoryDefinitions = list.ToArray(); StaticAllowedCategorySet = seen;
    }
    public AnPingBridge(Form form, WebView2 wv) {
        hostForm = form; webView = wv;
        ScanBudget budget = null;
        try {
            string env = Program.IsCurrentProcessAdmin() ? null : Environment.GetEnvironmentVariable("CANIDELETE_SCAN_LIMITS");
            budget = ScanSessionHost.BudgetFromEnvironment(env);
        } catch { budget = ScanSessionHost.BudgetFromEnvironment(null); }
        scanBudget = budget ?? ScanSessionHost.BudgetFromEnvironment(null);
        scanBudget.Recursive = true; ResetLiveAccumulators(); progressTimer.Tick += OnProgressTick;
        string sysDrive = Path.GetPathRoot(Environment.SystemDirectory);
        if (!string.IsNullOrEmpty(sysDrive)) selectedTargets.Add(sysDrive);
    }

    public void SetRecycleBinForTest(IRecycleBin bin) { customTestRecycleBin = bin; }
    public void SetDeleteLogPathForTest(string logPath) { customDeleteLogPathForTest = logPath; }
    public void SetMessageCaptureForTest(Action<string> handler) { messageCaptureForTest = handler; }
    public void SetRelaunchHandlerForTest(RelaunchAdminDelegate handler) { relaunchHandlerForTest = handler; }
    internal void PumpForTest() { OnProgressTick(this, EventArgs.Empty); }
    public bool IsBusyWithFileOp { get { return cleaning || recyclingSingle; } }
    internal static string SerializePayloadForTest(object payload) { return FastJson.Serialize(payload); }
    internal static string FormatGb(long b) { return Math.Max(0.0, b / GbDiv).ToString("0.0", CultureInfo.InvariantCulture) + " GB"; }
    private string GetDeleteLogPath() {
        return string.IsNullOrEmpty(customDeleteLogPathForTest) ? DeleteEngine.DefaultLogPath() : customDeleteLogPathForTest;
    }
    private void ClearSessionRowCaches() {
        idMap.Clear(); rowIds.Clear(); projectedJsonById.Clear(); InvalidateDerivedQueryCaches();
    }
    private void InvalidateDerivedQueryCaches() {
        rowsMutationVersion++; cachedLargeFiles = null; cachedReviewGroups = null; cachedFilesPage = null;
    }
    private void PostError(string act, object req, string err) { PostMessage(new { action = act, request = req, error = err }); }
    private void PostScanRejected(string err) { PostMessage(new { action = "scanRejected", error = err }); }
    private void PostFileAction(string op, int id, bool ok, string err) {
        PostMessage(new { action = "fileActionResult", op = op, id = id, success = ok, error = ok ? "" : err });
    }
    private static object GetRequestToken(Dictionary<string, object> m) { object v; return m != null && m.TryGetValue("request", out v) ? v : null; }
    private static string GetStr(Dictionary<string, object> m, string k) {
        object v; return m != null && m.TryGetValue(k, out v) && v != null ? (Convert.ToString(v) ?? "") : "";
    }
    private static string FmtI(int v) { return v.ToString(CultureInfo.InvariantCulture); }
    private static string FmtL(long v) { return v.ToString(CultureInfo.InvariantCulture); }
    private static char NextNonWs(string s, int len, ref int i) { while (i < len && s[i] <= ' ') i++; return i < len ? s[i] : '\0'; }
    private static bool TryGetInt64(Dictionary<string, object> msg, string key, out long value) {
        value = 0L; object raw;
        if (msg == null || !msg.TryGetValue(key, out raw) || raw == null) return false;
        if (raw is int) { value = (int)raw; return true; }
        if (raw is long) { value = (long)raw; return true; }
        return false;
    }
    private static bool TryGetInt32(Dictionary<string, object> msg, string key, out int value) {
        long l; value = 0;
        if (!TryGetInt64(msg, key, out l) || l < int.MinValue || l > int.MaxValue) return false;
        value = (int)l; return true;
    }
    private static void HandleJsLog(Dictionary<string, object> msg) {
        string raw = GetStr(msg, "level").Trim().ToLowerInvariant(), text = GetStr(msg, "msg");
        string level = (raw == "info" || raw == "warn" || raw == "error" || raw == "fatal") ? raw : "info";
        var clean = new StringBuilder(Math.Min(text.Length, 512));
        for (int i = 0; i < text.Length && clean.Length < 512; i++) {
            char ch = text[i];
            if (ch >= 0x20 && ch != 0x7F) clean.Append(ch);
            else if (ch == '\t' || ch == '\r' || ch == '\n') clean.Append(' ');
        }
        Console.WriteLine("[JS " + level + "] " + clean.ToString());
    }
    private static Dictionary<string, object> TryParseFlatInboundJson(string s) {
        if (string.IsNullOrEmpty(s) || s.Length > 262144) return null;
        int len = s.Length, i = 0;
        if (NextNonWs(s, len, ref i) != '{') return null;
        i++;
        var dict = new Dictionary<string, object>(8, StringComparer.Ordinal);
        while (true) {
            char c = NextNonWs(s, len, ref i);
            if (c == '\0') return null;
            if (c == '}') { i++; return NextNonWs(s, len, ref i) == '\0' ? dict : null; }
            if (dict.Count > 0) { if (c != ',') return null; i++; if (NextNonWs(s, len, ref i) == '\0') return null; }
            string key;
            if (!TryReadSimpleJsonString(s, len, ref i, out key) || NextNonWs(s, len, ref i) != ':') return null;
            i++; c = NextNonWs(s, len, ref i);
            if (c == '\0') return null;
            object val;
            if (c == '"') { string sv; if (!TryReadSimpleJsonString(s, len, ref i, out sv)) return null; val = sv; }
            else if (c == '-' || (c >= '0' && c <= '9')) {
                int start = i; if (c == '-') i++;
                if (i >= len || s[i] < '0' || s[i] > '9') return null;
                while (i < len && s[i] >= '0' && s[i] <= '9') i++;
                long lv;
                if ((i < len && (s[i] == '.' || s[i] == 'e' || s[i] == 'E'))
                    || !long.TryParse(s.Substring(start, i - start), NumberStyles.Integer, CultureInfo.InvariantCulture, out lv))
                    return null;
                val = (lv >= int.MinValue && lv <= int.MaxValue) ? (object)(int)lv : lv;
            } else if (c == 't' && i + 4 <= len && string.CompareOrdinal(s, i, "true", 0, 4) == 0) { val = true; i += 4; }
            else if (c == 'f' && i + 5 <= len && string.CompareOrdinal(s, i, "false", 0, 5) == 0) { val = false; i += 5; }
            else if (c == 'n' && i + 4 <= len && string.CompareOrdinal(s, i, "null", 0, 4) == 0) { val = null; i += 4; }
            else if (c == '[') {
                i++; var arr = new ArrayList(8);
                while (true) {
                    char ac = NextNonWs(s, len, ref i);
                    if (ac == '\0') return null;
                    if (ac == ']') { i++; break; }
                    if (arr.Count > 0) { if (ac != ',') return null; i++; if (NextNonWs(s, len, ref i) == '\0') return null; }
                    string elem; if (!TryReadSimpleJsonString(s, len, ref i, out elem)) return null;
                    arr.Add(elem);
                }
                val = arr;
            } else return null;
            dict[key] = val;
        }
    }
    private static bool TryReadSimpleJsonString(string s, int len, ref int i, out string result) {
        result = null;
        if (i >= len || s[i++] != '"') return false;
        for (int start = i; i < len; i++) {
            char c = s[i];
            if (c == '"') { result = s.Substring(start, i++ - start); return true; }
            if (c == '\\' || c < 0x20) return false;
        }
        return false;
    }

    private void DispatchFileIdOp(Dictionary<string, object> msg, string op, Action<int> handler) {
        int id;
        if (TryGetInt32(msg, "id", out id) && id >= 0) handler(id); else PostFileAction(op, -1, false, "无效的文件标识。");
    }
    public void HandleWebMessage(string json) {
        if (closingOrDisposed || isClosingGracefully) return;
        try {
            Dictionary<string, object> msg = TryParseFlatInboundJson(json)
                ?? inboundSerializer.Deserialize<Dictionary<string, object>>(json);
            if (msg == null || !msg.ContainsKey("action")) return;
            switch (Convert.ToString(msg["action"])) {
                case "init":
                    SendInitState();
                    AnPingForm native = hostForm as AnPingForm; if (native != null) native.PublishSystemPreferences();
                    SendPendingCleanRecords();
                    string autoAct = Program.ConsumeStartupAutoAction();
                    if (string.Equals(autoAct, "quick", StringComparison.OrdinalIgnoreCase)) StartQuickScan();
                    else if (string.Equals(autoAct, "chat", StringComparison.OrdinalIgnoreCase)) StartChatScan();
                    break;
                case "log": HandleJsLog(msg); break;
                case "getDrives": SendAvailableDrives(); break;
                case "browseFolder": BrowseCustomFolder(); break;
                case "startScan":
                    var targets = new List<string>();
                    if (msg.ContainsKey("targets") && msg["targets"] is ArrayList)
                        foreach (object item in (ArrayList)msg["targets"]) {
                            string p = Convert.ToString(item); if (!string.IsNullOrEmpty(p)) targets.Add(p);
                        }
                    StartScan(targets); break;
                case "startQuickScan": StartQuickScan(); break;
                case "startChatScan": StartChatScan(); break;
                case "relaunchAdmin": HandleRelaunchAdmin(msg); break;
                case "snapshotStart":
                    detailSnapshot = new List<ListRow>(allRows); snapshotVersion++;
                    int fileCnt = 0;
                    for (int i = 0; i < detailSnapshot.Count; i++) { if (!detailSnapshot[i].IsDirectory) fileCnt++; }
                    PostMessage(new {
                        action = "snapshotReady", scanSessionId = scanSessionId, request = GetRequestToken(msg),
                        snapshot = snapshotVersion, count = fileCnt, categories = AggregateCategories(false)
                    });
                    break;
                case "reviewGroups": SendReviewGroups(msg); break;
                case "filesPage": SendFilesPage(msg); break;
                case "directoriesPage": SendDirectoriesPage(msg); break;
                case "largeFiles": SendLargeFiles(msg); break;
                case "fileTech": SendFileTech(msg); break;
                case "continueScan": ContinueScan(); break;
                case "stopScan": StopScan(); break;
                case "revealFile": DispatchFileIdOp(msg, "reveal", RevealFileById); break;
                case "copyPath": DispatchFileIdOp(msg, "copy", CopyPathById); break;
                case "cleanSummary": SendCleanSummary(msg); break;
                case "cleanEligible": CleanEligible(msg); break;
                case "stopClean": if (cleaning) cleanStopRequested = true; break;
                case "recycleSingleFile": RecycleSingleFile(msg); break;
                case "window": if (msg.ContainsKey("op")) HandleWindowOp(Convert.ToString(msg["op"])); break;
                case "drag":
                    if (hostForm != null) {
                        HostWin32.ReleaseCapture();
                        HostWin32.SendMessage(hostForm.Handle, WM_NCLBUTTONDOWN, (IntPtr)HTCAPTION, IntPtr.Zero);
                    }
                    break;
            }
        } catch (Exception ex) {
            Console.WriteLine("[Bridge Error] " + ex.GetType().Name); WriteDiagnostic("incoming", "dispatch", ex);
        }
    }

    private void CloseHostFormSafe() {
        if (hostForm == null || hostForm.IsDisposed || hostForm.Disposing) return;
        Action act = delegate { try { if (!hostForm.IsDisposed && !hostForm.Disposing) hostForm.Close(); } catch { } };
        if (hostForm.IsHandleCreated) { try { hostForm.BeginInvoke(act); return; } catch { } }
        act();
    }
    private void HandleWindowOp(string op) {
        if (hostForm == null) return;
        if (op == "min") hostForm.WindowState = FormWindowState.Minimized;
        else if (op == "max")
            hostForm.WindowState = hostForm.WindowState == FormWindowState.Maximized ? FormWindowState.Normal : FormWindowState.Maximized;
        else if (op == "close" && !isClosingGracefully) CloseHostFormSafe();
    }
    private void RefreshAdminStateCache() {
        cachedIsAdmin = Program.IsCurrentProcessAdmin(); cachedHasAdminTargets = CacheRuleRegistry.HasSystemAdminCacheTargets();
    }
    private void ApplyDriveSpaceFromRoot(string root, bool setLabel) {
        if (string.IsNullOrEmpty(root)) return;
        try {
            var di = new DriveInfo(root);
            if (di.IsReady && di.TotalSize > 0) {
                if (setLabel) currentDriveLabel = di.Name.TrimEnd('\\', '/');
                currentDriveFreeBytes = di.AvailableFreeSpace; currentDriveTotalBytes = di.TotalSize;
            }
        } catch { if (setLabel) { currentDriveLabel = ""; currentDriveFreeBytes = 0L; currentDriveTotalBytes = 0L; } }
    }
    private void UpdateCurrentDriveContext(IList<string> roots) {
        currentDriveLabel = ""; currentDriveFreeBytes = 0L; currentDriveTotalBytes = 0L;
        string sysDrive = "";
        try { sysDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? ""; } catch { }
        var driveRoots = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (roots != null)
            foreach (string r in roots) {
                if (string.IsNullOrEmpty(r)) continue;
                try { string dr = Path.GetPathRoot(r); if (!string.IsNullOrEmpty(dr) && seen.Add(dr)) driveRoots.Add(dr); } catch { }
            }
        string chosen = sysDrive;
        if (driveRoots.Count == 1) chosen = driveRoots[0];
        else if (driveRoots.Count > 1 && (string.IsNullOrEmpty(sysDrive) || !seen.Contains(sysDrive))) {
            chosen = "";
            foreach (string dr in driveRoots) {
                try { var d = new DriveInfo(dr); if (d.DriveType == DriveType.Fixed && d.IsReady) { chosen = dr; break; } } catch { }
            }
            if (string.IsNullOrEmpty(chosen)) chosen = driveRoots[0];
        }
        ApplyDriveSpaceFromRoot(chosen, true);
    }
    private void RefreshCurrentDriveSpace() {
        if (!string.IsNullOrEmpty(currentDriveLabel)) ApplyDriveSpaceFromRoot(currentDriveLabel + "\\", false);
    }
    private void HandleRelaunchAdmin(Dictionary<string, object> msg) {
        if (cleaning || recyclingSingle) {
            PostMessage(new { action = "relaunchAdminResult", ok = false, cancelled = false, error = "正在执行文件操作，请完成后再切换管理员模式。" });
            return;
        }
        string arg = string.Equals(GetStr(msg, "mode"), "chat", StringComparison.OrdinalIgnoreCase) ? "--chat-scan" : "--quick-scan", err;
        bool cancelled;
        RelaunchAdminDelegate h = relaunchHandlerForTest;
        if (h != null ? h(arg, out cancelled, out err) : Program.TryRelaunchAsAdmin(arg, out cancelled, out err)) {
            Program.ReleaseInstanceMutexForRelaunch();
            PostMessage(new { action = "relaunchAdminResult", ok = true }); CloseHostFormSafe();
        } else PostMessage(new { action = "relaunchAdminResult", ok = false, cancelled = cancelled, error = err ?? "" });
    }
    private static List<object> BuildChatFolderDtos() {
        ChatStorageLocator.ChatDataFolder[] chats = ChatStorageLocator.DiscoverChatDataFolders();
        var list = new List<object>(chats != null ? chats.Length : 0);
        if (chats != null)
            foreach (ChatStorageLocator.ChatDataFolder c in chats)
                if (c != null && !string.IsNullOrEmpty(c.Path))
                    list.Add(new { appName = c.AppName ?? "", kind = c.Kind ?? "", path = c.Path });
        return list;
    }
    private void SendInitState() {
        RefreshAdminStateCache(); UpdateCurrentDriveContext(selectedTargets);
        PostMessage(new {
            action = "initState", appName = "按平", isReadOnly = true, defaultDrive = Path.GetPathRoot(Environment.SystemDirectory),
            driveLabel = currentDriveLabel, driveFreeBytes = currentDriveFreeBytes, driveTotalBytes = currentDriveTotalBytes,
            chatFolderCount = BuildChatFolderDtos().Count, isAdmin = cachedIsAdmin, hasAdminTargets = cachedHasAdminTargets
        });
    }
    private void SendAvailableDrives() {
        string sysRoot = Path.GetPathRoot(Environment.SystemDirectory);
        var driveList = new List<object>();
        foreach (DriveInfo di in DriveInfo.GetDrives()) {
            if (di.DriveType != DriveType.Fixed || !di.IsReady) continue;
            bool isSys = string.Equals(di.Name, sysRoot, StringComparison.OrdinalIgnoreCase);
            string label = string.IsNullOrEmpty(di.VolumeLabel) ? "" : " (" + di.VolumeLabel + ")";
            driveList.Add(new {
                path = di.Name, title = di.Name.TrimEnd('\\') + (isSys ? " 系统盘" : " 数据盘" + label),
                desc = "可用 " + FormatGb(di.AvailableFreeSpace) + " / 共 " + FormatGb(di.TotalSize), selected = isSys
            });
        }
        PostMessage(new { action = "drivesList", drives = driveList, chatFolders = BuildChatFolderDtos() });
    }
    private void BrowseCustomFolder() {
        using (var fbd = new FolderBrowserDialog { Description = "选择要用「按平」进行分析的文件夹", ShowNewFolderButton = false })
            if (fbd.ShowDialog(hostForm) == DialogResult.OK && !string.IsNullOrEmpty(fbd.SelectedPath)) {
                string path = fbd.SelectedPath, title = Path.GetFileName(path);
                PostMessage(new {
                    action = "folderAdded",
                    folder = new { path = path, title = string.IsNullOrEmpty(title) ? path : title, desc = path, selected = true }
                });
            }
    }

    private bool CheckCanStartScan(List<string> queueTargets, bool queueQuick, bool queueChat) {
        if (budgetReached && scanOpen && session.IsPaused) {
            pendingStart = queueTargets; pendingQuickScan = queueQuick; pendingChatScan = queueChat; StopScan(); return false;
        }
        if (cleaning || recyclingSingle) { PostScanRejected("正在处理文件，请稍候再扫描。"); return false; }
        if (scanOpen || (session.IsBusy && !session.IsPaused)) { PostScanRejected("上一轮扫描正在收尾，请稍后再试。"); return false; }
        return true;
    }
    private void BeginScanSessionState(
        IList<string> selTargets, IList<string> scanRoots, string rootTitle, bool multiRoot, bool active, bool isQuick, bool isChat) {
        selectedTargets.Clear(); if (selTargets != null) selectedTargets.AddRange(selTargets);
        currentScanRoots.Clear(); if (scanRoots != null) currentScanRoots.AddRange(scanRoots);
        currentScanRoot = rootTitle; RefreshAdminStateCache(); UpdateCurrentDriveContext(currentScanRoots);
        allRows.Clear(); ResetLiveAccumulators();
        detailSnapshot = null; snapshotVersion++; deliveredFiles = 0; lastDirectorySummaryUpdateCount = 0;
        ClearSessionRowCaches(); scanSessionId++;
        directorySummary = multiRoot ? new DirectorySummary(currentScanRoots, currentScanRoot) : new DirectorySummary(currentScanRoot);
        directorySummary.StartScan(scanSessionId);
        cleanLockedReason = ""; stopRequested = false; budgetReached = false; scanOpen = active;
        if (active) progressTimer.Start();
        PostMessage(new {
            action = "scanStarted", scanSessionId = scanSessionId, target = currentScanRoot, quick = isQuick, chat = isChat,
            driveLabel = currentDriveLabel, driveFreeBytes = currentDriveFreeBytes, driveTotalBytes = currentDriveTotalBytes,
            isAdmin = cachedIsAdmin, hasAdminTargets = cachedHasAdminTargets
        });
    }
    private void StartScan(List<string> targets) {
        if (!CheckCanStartScan(targets, false, false)) return;
        if (targets == null || targets.Count != 1) { PostScanRejected("每次请选择一个扫描位置。"); return; }
        string rawTarget = targets[0] == null ? "" : targets[0].Trim(), why;
        if (!PathGuard.IsLocalDrivePath(rawTarget)) { PostScanRejected("仅支持扫描本地磁盘路径，不支持网络共享或设备路径。"); return; }
        CacheRuleRegistry.RefreshRootsCache();
        if (!session.Start(rawTarget, scanBudget, out why)) { PostScanRejected(why); return; }
        BeginScanSessionState(targets, session.Roots, targets[0], false, true, false, false);
    }
    private void StartQuickScan() {
        if (!CheckCanStartScan(null, true, false)) return;
        CacheRuleRegistry.RefreshRootsCache();
        StartMultiRootPresetScan(FilterOutSelfRoots(CacheRuleRegistry.GetQuickScanRoots()), "常见缓存位置", true, false);
    }
    private void StartChatScan() {
        if (!CheckCanStartScan(null, false, true)) return;
        CacheRuleRegistry.RefreshRootsCache();
        StartMultiRootPresetScan(DiscoverChatScanRoots(), "微信 / QQ 存储空间", false, true);
    }
    private static string[] DiscoverChatScanRoots() {
        var raw = new List<string>();
        ChatStorageLocator.ChatDataFolder[] dfs = ChatStorageLocator.DiscoverChatDataFolders();
        if (dfs != null) foreach (var f in dfs) if (f != null && !string.IsNullOrEmpty(f.Path)) raw.Add(f.Path);
        CacheRoots.Root[] prs = ChatStorageLocator.DiscoverPureChatCacheRoots();
        if (prs != null) foreach (var r in prs) if (r != null && !string.IsNullOrEmpty(r.Directory)) raw.Add(r.Directory);
        return FilterOutSelfRoots(CacheRuleRegistry.NormalizeQuickScanRoots(raw));
    }
    private void StartMultiRootPresetScan(string[] roots, string titlePrefix, bool isQuick, bool isChat) {
        if (roots == null || roots.Length == 0) {
            BeginScanSessionState(null, null, titlePrefix + "（0 处）", true, false, isQuick, isChat);
            PostScanReportCore(null, false, false); return;
        }
        string why;
        if (!session.StartTargets(roots, scanBudget, out why)) { PostScanRejected(why); return; }
        BeginScanSessionState(session.Roots, session.Roots, titlePrefix + "（" + session.Roots.Count + " 处）", true, true, isQuick, isChat);
    }
    private static string CanonSafe(string p) {
        try { return string.IsNullOrEmpty(p) ? "" : PathGuard.Canonical(p); } catch { return ""; }
    }
    private static string[] FilterOutSelfRoots(string[] roots) {
        if (roots == null || roots.Length == 0) return roots;
        string lad = "";
        try { lad = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData); } catch { }
        string selfRoot = CanonSafe(AppDataPaths.Root), selfWv = CanonSafe(AppDataPaths.WebView);
        string legacy = string.IsNullOrEmpty(lad) ? "" : CanonSafe(Path.Combine(lad, "CanIDelete"));
        var safe = new List<string>(roots.Length);
        foreach (string r in roots) {
            if (string.IsNullOrEmpty(r)) continue;
            if ((!string.IsNullOrEmpty(selfRoot) && PathGuard.IsInside(selfRoot, r))
                || (!string.IsNullOrEmpty(selfWv) && PathGuard.IsInside(selfWv, r))
                || (!string.IsNullOrEmpty(legacy) && PathGuard.IsInside(legacy, r))) continue;
            safe.Add(r);
        }
        return safe.ToArray();
    }
    private void StopScan() {
        if (!scanOpen || stopRequested) return;
        stopRequested = true; session.RequestCancel(); PostMessage(new { action = "scanStopping", scanSessionId = scanSessionId });
    }
    private void ContinueScan() {
        string why;
        if (!scanOpen || !budgetReached || !session.CanContinue || !session.TryContinue(out why)) {
            PostMessage(new { action = "scanRejected", continueBlocked = true, error = "暂停游标已失效或无法继续，请重新选择扫描位置。" });
            return;
        }
        budgetReached = false; stopRequested = false;
        PostMessage(new { action = "scanContinued", scanSessionId = scanSessionId, target = currentScanRoot });
    }

    private void OnProgressTick(object sender, EventArgs e) {
        if (hostForm != null && (hostForm.IsDisposed || hostForm.Disposing)) { progressTimer.Stop(); return; }
        if (!scanOpen) return;
        int before = allRows.Count;
        session.Pump(allRows, 256, 131072);
        if (allRows.Count > before) {
            for (int i = before; i < allRows.Count; i++) { if (!allRows[i].IsDirectory) deliveredFiles++; }
            InvalidateDerivedQueryCaches();
        }
        EnsureLiveAccumulatorsUpdated();
        if (directorySummary != null && allRows.Count > lastDirectorySummaryUpdateCount) {
            directorySummary.UpdateFromRows(allRows, lastDirectorySummaryUpdateCount); lastDirectorySummaryUpdateCount = allRows.Count;
        }
        if (budgetReached) {
            if (!session.IsDrained) return;
            progressTimer.Stop(); FinishScanReport(true);
            if (pendingQuickScan) { pendingQuickScan = false; StartQuickScan(); }
            else if (pendingChatScan) { pendingChatScan = false; StartChatScan(); }
            else if (pendingStart != null) { List<string> next = pendingStart; pendingStart = null; StartScan(next); }
            return;
        }
        ScanProgress final;
        if (session.TryFinalize(out final)) {
            if (session.IsPaused) { budgetReached = true; PostScanReport(true, false); return; }
            progressTimer.Stop(); FinishScanReport(stopRequested); return;
        }
        if (session.State != ScanSessionState.Scanning && session.State != ScanSessionState.Cancelling) {
            progressTimer.Stop(); FinishScanReport(stopRequested); return;
        }
        ScanProgress cur = session.Progress;
        PostMessage(new {
            action = "scanProgress", scanSessionId = scanSessionId,
            discovered = cur != null ? cur.Discovered : allRows.Count, analyzed = cur != null ? cur.Analyzed : allRows.Count,
            delivered = session.Delivered, currentPath = cur.CurrentPath, fileCount = deliveredFiles,
            discoveredFiles = cur.FilesDiscovered, directoryCount = cur.DirectoryEntries, lockedCacheBytes = lockedCacheBytes,
            driveLabel = currentDriveLabel, driveFreeBytes = currentDriveFreeBytes, driveTotalBytes = currentDriveTotalBytes,
            isAdmin = cachedIsAdmin, hasAdminTargets = cachedHasAdminTargets,
            coverage = cur.Coverage, categories = AggregateCategories(false)
        });
    }
    private void FinishScanReport(bool stopped) { scanOpen = false; PostScanReport(false, stopped); }
    internal static string EndKind(ScanProgress progress, bool paused, bool stopped, string error) {
        if (paused) return "paused";
        if (!string.IsNullOrEmpty(error)) return "failed";
        if (stopped) return "stopped";
        if (!progress.IsScanExhaustive) return "failed";
        ScanCoverage c = progress.Coverage;
        bool hasCovErr = c != null && (c.UnreadableDirectories > 0 || c.ReparseSkipped > 0 || c.MetadataFailures > 0);
        return progress.Failed > 0 || progress.RowsDropped > 0 || hasCovErr ? "endedWithWarnings" : "ended";
    }
    private void PostScanReport(bool paused, bool stopped) {
        RefreshAdminStateCache(); RefreshCurrentDriveSpace(); PostScanReportCore(session.Progress, paused, stopped);
    }
    private void PostScanReportCore(ScanProgress p, bool paused, bool stopped) {
        ScanCoverage c = p == null ? new ScanCoverage { Root = currentScanRoot } : p.Coverage;
        bool covWarn = p != null && (!p.IsScanExhaustive
            || (c != null && (c.UnreadableDirectories > 0 || c.ReparseSkipped > 0 || c.MetadataFailures > 0)));
        bool locWarn = p != null && (p.Failed > 0 || p.RowsDropped > 0);
        if (p != null && directorySummary != null) directorySummary.SetPartial(paused || stopped || covWarn || locWarn);
        EnsureLiveAccumulatorsUpdated();
        string err = p == null ? "" : session.LastError, endKind = p == null ? "ended" : EndKind(p, paused, stopped, err);
        string budgetReason = p == null ? "" : (p.SliceStop == ScanStopReason.TimeBudget ? "本轮时间预算"
            : (p.SliceStop == ScanStopReason.TopLevelBudget ? "本轮枚举条目预算" : "本轮分析条目预算"));
        PostMessage(new {
            action = paused ? "scanPaused" : "scanComplete", scanSessionId = scanSessionId, endKind = endKind,
            stopped = stopped, limited = paused, completed = endKind == "ended" || endKind == "endedWithWarnings",
            failedOverall = endKind == "failed", analysisWarning = locWarn,
            canContinue = p != null && paused && session.CanContinue, budgetReason = budgetReason,
            resumeBlocked = p == null ? "" : p.ResumeBlocked, rounds = p == null ? 1 : p.Rounds,
            analyzed = p == null ? 0 : p.Analyzed, delivered = allRows.Count, fileCount = deliveredFiles,
            discoveredFiles = p == null ? 0 : p.FilesDiscovered, notAnalyzed = p == null ? 0 : p.NotAnalyzed,
            directoryCount = p == null ? 0 : p.DirectoryEntries, lockedCacheBytes = lockedCacheBytes,
            driveLabel = currentDriveLabel, driveFreeBytes = currentDriveFreeBytes, driveTotalBytes = currentDriveTotalBytes,
            isAdmin = cachedIsAdmin, hasAdminTargets = cachedHasAdminTargets, currentPath = p == null ? "" : p.CurrentPath,
            coverage = c, categories = p == null ? (object)emptyFilesArray : AggregateCategories(true),
            inaccessibles = c == null || c.SkippedPaths == null ? new string[0] : c.SkippedPaths,
            incomplete = covWarn, error = err, failed = p == null ? 0 : p.Failed,
            evidenceIncomplete = p == null ? 0 : p.ContentUnverified
        });
    }

    private void ResetLiveAccumulators() {
        KeyValuePair<string, string>[] defs = StaticCategoryDefinitions;
        liveCatMap = new Dictionary<string, CategoryAccumulator>(defs.Length * 2, StringComparer.Ordinal);
        liveCatOrder = new List<CategoryAccumulator>(defs.Length);
        for (int i = 0; i < defs.Length; i++) {
            var acc = new CategoryAccumulator { Id = defs[i].Key, Name = defs[i].Value, OrderIndex = i };
            liveCatMap[acc.Id] = acc; liveCatOrder.Add(acc);
        }
        lastAggregatedRowCount = 0; lockedCacheBytes = 0L;
    }
    private void EnsureLiveAccumulatorsUpdated() {
        if (liveCatMap == null || liveCatOrder == null || lastAggregatedRowCount > allRows.Count) ResetLiveAccumulators();
        for (int i = lastAggregatedRowCount; i < allRows.Count; i++) {
            ListRow r = allRows[i]; long bytes = Math.Max(0L, r.Bytes);
            if (!r.IsDirectory && r.LockedCleanableCache) lockedCacheBytes += bytes;
            if (scanBudget.Recursive && r.IsDirectory) continue;
            CategoryAccumulator acc;
            if (!liveCatMap.TryGetValue(CacheRuleRegistry.MapRuleToCategory(r.RuleId), out acc)) acc = liveCatMap["tmp"];
            acc.Count++;
            if (r.PolicyEligible && r.Risk == "安全") acc.OkBytes += bytes;
            else if (r.Risk == "需复核") acc.ReviewBytes += bytes;
            else acc.KeepBytes += bytes;
        }
        lastAggregatedRowCount = allRows.Count;
    }
    private void RebuildLiveAccumulators() { ResetLiveAccumulators(); EnsureLiveAccumulatorsUpdated(); }
    private List<object> AggregateCategories(bool includeFiles) {
        EnsureLiveAccumulatorsUpdated();
        BoundedFilesPageHeap[] heaps = null;
        if (includeFiles) {
            heaps = new BoundedFilesPageHeap[liveCatOrder.Count];
            for (int m = 0; m < liveCatOrder.Count; m++)
                if (liveCatOrder[m].Count > 0) heaps[m] = new BoundedFilesPageHeap(MaxFilesPerCategory, true, true);
            for (int i = 0; i < allRows.Count; i++) {
                ListRow r = allRows[i];
                if (scanBudget.Recursive && r.IsDirectory) continue;
                CategoryAccumulator acc;
                if (!liveCatMap.TryGetValue(CacheRuleRegistry.MapRuleToCategory(r.RuleId), out acc)) acc = liveCatMap["tmp"];
                if (heaps[acc.OrderIndex] != null) heaps[acc.OrderIndex].Offer(0, r, i);
            }
        }
        var result = new List<object>(liveCatOrder.Count);
        for (int m = 0; m < liveCatOrder.Count; m++) {
            CategoryAccumulator acc = liveCatOrder[m];
            if (acc.OkBytes + acc.ReviewBytes + acc.KeepBytes <= 0 && acc.Count <= 0) continue;
            double okGb = acc.OkBytes / GbDiv, revGb = acc.ReviewBytes / GbDiv, keepGb = acc.KeepBytes / GbDiv;
            object filesPayload = emptyFilesArray;
            if (includeFiles && heaps[m] != null) {
                ListRow[] topRows = heaps[m].ExtractSortedSlice(0, MaxFilesPerCategory);
                var proj = new object[topRows.Length];
                for (int k = 0; k < topRows.Length; k++) proj[k] = ProjectFile(topRows[k]);
                filesPayload = proj;
            }
            result.Add(new {
                id = acc.Id, name = acc.Name, ok = okGb, review = revGb, keep = keepGb,
                total = okGb + revGb + keepGb, count = acc.Count, files = filesPayload
            });
        }
        return result;
    }

    private static string GetRowDirectory(ListRow r) {
        return r == null ? "" : (!string.IsNullOrEmpty(r.DirectoryPath) ? r.DirectoryPath : (Path.GetDirectoryName(r.Path) ?? ""));
    }
    private FastJson.RawJson ProjectFile(ListRow r) {
        int id; if (!rowIds.TryGetValue(r, out id)) { id = nextFileId++; rowIds[r] = id; }
        idMap[id] = r; string cachedJson;
        if (projectedJsonById.TryGetValue(id, out cachedJson)) return new FastJson.RawJson { Json = cachedJson };
        string dir = GetRowDirectory(r); if (dir.Length > 0 && dir[dir.Length - 1] != '\\') dir += "\\";
        string why = !string.IsNullOrWhiteSpace(r.Reason) ? r.Reason : (!string.IsNullOrWhiteSpace(r.DenyReason) ? r.DenyReason : "未提供判断依据");
        CacheRuleSpec spec = CacheRuleRegistry.Find(r.RuleId);
        string mt = r.LastWriteUtc == DateTime.MinValue ? "未知" : r.LastWriteUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        string built = FastJson.Serialize(new {
            id = id, catId = CacheRuleRegistry.MapRuleToCategory(r.RuleId), n = r.Name, s = r.Bytes / GbDiv,
            p = dir, j = Judgement(r), r = ScanText.RuleLabel(r.RuleId), why = why, mt = mt,
            x = new {
                why2 = !r.PolicyEligible && r.DenyReason != why ? (r.DenyReason ?? "") : "", detail = AnPingExplanation.For(r),
                bytes = r.Bytes, ruleId = r.RuleId, ruleVersion = "未读取", created = "未读取", accessed = "未读取",
                attributes = r.WasReadOnly ? "只读（其他属性未读取）" : "完整属性未读取",
                header = (r.ContentVerified && spec != null && spec.ReportHeaderInDetail) ? r.EvidenceDetail : "未读取",
                process = "未读取", purpose = ExplainPurposeFast(r, dir), evidence = r.EvidenceDetail,
                conclusion = r.ContentVerified ? "高（内容结构已核对）" : "低（仅凭名称或位置，未授权删除）",
                sizeComplete = r.SizeComplete, scope = r.Scope, excludes = r.Excludes, consequence = r.Consequence,
                sizeReason = r.SizeComplete ? "" : (string.IsNullOrEmpty(r.SizeReason) ? "大小统计不完整" : r.SizeReason)
            }
        });
        if (projectedJsonById.Count < 100000) projectedJsonById[id] = built;
        return new FastJson.RawJson { Json = built };
    }
    private static Dictionary<string, string> ExplainPurposeFast(ListRow r, string dirSlash) {
        if (r.IsDirectory || StaticInstallerCacheDir.Length == 0) return null;
        string n = r.Name ?? "";
        if (!n.EndsWith(".msi", StringComparison.OrdinalIgnoreCase) && !n.EndsWith(".msp", StringComparison.OrdinalIgnoreCase))
            return null;
        int len = dirSlash.Length > 0 && dirSlash[dirSlash.Length - 1] == '\\' ? dirSlash.Length - 1 : dirSlash.Length;
        return len == StaticInstallerCacheDir.Length
            && string.Compare(dirSlash, 0, StaticInstallerCacheDir, 0, len, StringComparison.OrdinalIgnoreCase) == 0
            ? StaticMsiPurposeDict : null;
    }
    private static string Judgement(ListRow r) {
        return r.PolicyEligible && r.Risk == "安全" ? "ok" : (r.Risk == "需复核" ? "review" : "keep");
    }
    private static int CompareFileRows(sbyte rankA, ListRow a, sbyte rankB, ListRow b, bool bySize) {
        if (rankA != rankB) return rankA < rankB ? -1 : 1;
        int c = bySize ? b.Bytes.CompareTo(a.Bytes) : ZhCnNameComparer.Compare(a.Name, b.Name);
        if (c != 0) return c;
        c = StringComparer.OrdinalIgnoreCase.Compare(GetRowDirectory(a), GetRowDirectory(b));
        return c != 0 ? c : StringComparer.OrdinalIgnoreCase.Compare(a.Name, b.Name);
    }
    private bool ValidSnapshot(Dictionary<string, object> msg) {
        object value; int snap;
        return !msg.TryGetValue("snapshot", out value)
            || (TryGetInt32(msg, "snapshot", out snap) && (snap == 0 || (detailSnapshot != null && snap == snapshotVersion)));
    }

    private sealed class FilesPageCacheEntry { public int MutationVer, SnapVer; public string Key, EnvelopeSuffixJson; }
    private sealed class BoundedFilesPageHeap {
        private struct Node { public sbyte Rank; public int Idx; public ListRow Row; }
        private readonly int capacity;
        private readonly bool sortBySize, tieByIndex;
        private readonly Node[] heap;
        public int Count;
        public BoundedFilesPageHeap(int cap, bool bySize, bool byIdx = false) {
            capacity = cap; sortBySize = bySize; tieByIndex = byIdx; heap = new Node[cap];
        }
        private int CompareNodes(Node a, Node b) {
            return !tieByIndex ? CompareFileRows(a.Rank, a.Row, b.Rank, b.Row, sortBySize)
                : (a.Row.Bytes != b.Row.Bytes ? b.Row.Bytes.CompareTo(a.Row.Bytes) : a.Idx.CompareTo(b.Idx));
        }
        public void Offer(sbyte catRank, ListRow row, int rowIdx = 0) {
            var n = new Node { Rank = catRank, Idx = rowIdx, Row = row };
            if (Count < capacity) {
                int i = Count++;
                while (i > 0 && CompareNodes(n, heap[(i - 1) >> 1]) > 0) { heap[i] = heap[(i - 1) >> 1]; i = (i - 1) >> 1; }
                heap[i] = n; return;
            }
            if (CompareNodes(n, heap[0]) < 0) { heap[0] = n; SiftDown(0); }
        }
        public ListRow[] ExtractSortedSlice(int offset, int limit) {
            int n = Count; var sorted = new ListRow[n];
            for (int i = n - 1; i >= 0; i--) {
                sorted[i] = heap[0].Row; if (--Count > 0) { heap[0] = heap[Count]; SiftDown(0); }
            }
            int take = n == 0 ? 0 : Math.Min(limit, n - offset);
            if (offset == 0 && take == n) return sorted;
            var slice = new ListRow[Math.Max(0, take)];
            if (take > 0) Array.Copy(sorted, offset, slice, 0, take);
            return slice;
        }
        private void SiftDown(int i) {
            Node cur = heap[i]; int half = Count >> 1;
            while (i < half) {
                int l = (i << 1) + 1, rt = l + 1, w = (rt < Count && CompareNodes(heap[rt], heap[l]) > 0) ? rt : l;
                if (CompareNodes(cur, heap[w]) >= 0) break;
                heap[i] = heap[w]; i = w;
            }
            heap[i] = cur;
        }
    }
    private sealed class BoundedLargeFileHeap {
        private readonly int capacity;
        private readonly BoundedFilesPageHeap inner;
        public BoundedLargeFileHeap(int cap) { capacity = cap; inner = new BoundedFilesPageHeap(cap, true); }
        public void Offer(ListRow r) { inner.Offer(0, r); }
        public ListRow[] ExtractSorted() { return inner.ExtractSortedSlice(0, capacity); }
    }

    private void SendFilesPage(Dictionary<string, object> msg) {
        int request, offset, version = 0;
        if (!TryGetInt32(msg, "request", out request)) request = -1;
        if (!TryGetInt32(msg, "offset", out offset)) offset = -1;
        if (!ValidSnapshot(msg)) { PostError("filesPage", GetRequestToken(msg), "快照已失效，请重新打开。"); return; }
        if (msg.ContainsKey("snapshot") && !TryGetInt32(msg, "snapshot", out version)) {
            PostError("filesPage", request, "无效的明细参数"); return;
        }
        if (version != 0 && (version != snapshotVersion || detailSnapshot == null)) {
            PostError("filesPage", request, "明细快照已过期，请重新打开。"); return;
        }
        List<ListRow> source = version == 0 ? allRows : detailSnapshot;
        string filter = GetStr(msg, "filter"), sort = GetStr(msg, "sort");
        string query = GetStr(msg, "query"), group = GetStr(msg, "group");
        ArrayList raw = msg.ContainsKey("categories") ? msg["categories"] as ArrayList : null;
        bool validFilter = filter == "all" || filter == "ok" || filter == "review" || filter == "keep";
        if (request < 0 || offset < 0 || source == null || offset > source.Count || raw == null || raw.Count == 0
            || raw.Count > StaticCategoryDefinitions.Length || query.Length > 200 || group.Length > 32768
            || !validFilter || (sort != "size" && sort != "name")) { PostError("filesPage", request, "无效的明细参数"); return; }
        var catRankMap = new Dictionary<string, sbyte>(raw.Count * 2, StringComparer.Ordinal);
        var keySb = new StringBuilder(64);
        for (int i = 0; i < raw.Count; i++) {
            string c = Convert.ToString(raw[i]) ?? "";
            if (!StaticAllowedCategorySet.Contains(c) || catRankMap.ContainsKey(c)) {
                PostError("filesPage", request, "无效的明细参数"); return;
            }
            catRankMap[c] = (sbyte)i; if (i > 0) keySb.Append(','); keySb.Append(c);
        }
        string cacheKey = keySb.Append('|').Append(filter).Append('|').Append(sort)
            .Append('|').Append(offset).Append('|').Append(query).Append('|').Append(group).ToString();
        const int limit = 100;
        FilesPageCacheEntry fp = cachedFilesPage;
        if (fp != null && fp.MutationVer == rowsMutationVersion && fp.SnapVer == version && fp.Key == cacheKey) {
            PostRawJson("filesPage", "{\"action\":\"filesPage\",\"request\":" + FmtI(request) + fp.EnvelopeSuffixJson); return;
        }
        bool queryHasSep = query.Length > 0 && (query.IndexOf('\\') >= 0 || query.IndexOf('/') >= 0);
        var heap = new BoundedFilesPageHeap(Math.Max(1, Math.Min(source.Count, offset + limit)), sort == "size");
        int allCnt = 0, okCnt = 0, rvCnt = 0, kpCnt = 0, matchedTotal = 0; long logicalBytes = 0L;
        for (int i = 0; i < source.Count; i++) {
            ListRow r = source[i]; sbyte catRank;
            if (r.IsDirectory || !catRankMap.TryGetValue(CacheRuleRegistry.MapRuleToCategory(r.RuleId), out catRank)) continue;
            if (group.Length > 0 && !MatchesReviewGroupKeyFast(r, group)) continue;
            if (query.Length > 0 && r.Name.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0
                && GetRowDirectory(r).IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0
                && (!queryHasSep || r.Path.IndexOf(query, StringComparison.OrdinalIgnoreCase) < 0)) continue;
            allCnt++; string j = Judgement(r);
            if (j == "ok") okCnt++; else if (j == "review") rvCnt++; else kpCnt++;
            if (filter == "all" || j == filter) { matchedTotal++; logicalBytes += r.Bytes; heap.Offer(catRank, r); }
        }
        int effOffset = matchedTotal == 0 ? 0 : Math.Min(offset, ((matchedTotal - 1) / limit) * limit);
        ListRow[] pageRows = heap.ExtractSortedSlice(effOffset, limit);
        string fpSuffix = "," + FastJson.Serialize(new {
            snapshot = version, offset = effOffset, limit = limit, total = matchedTotal, logicalBytes = logicalBytes,
            counts = new { all = allCnt, ok = okCnt, review = rvCnt, keep = kpCnt },
            files = BuildProjectedArrayJson(pageRows, pageRows.Length)
        }).Substring(1);
        cachedFilesPage = new FilesPageCacheEntry {
            MutationVer = rowsMutationVersion, SnapVer = version, Key = cacheKey, EnvelopeSuffixJson = fpSuffix
        };
        PostRawJson("filesPage", "{\"action\":\"filesPage\",\"request\":" + FmtI(request) + fpSuffix);
    }
    private FastJson.RawJson BuildProjectedArrayJson(ListRow[] rows, int take) {
        if (take <= 0 || rows == null || rows.Length == 0) return new FastJson.RawJson { Json = "[]" };
        int n = Math.Min(take, rows.Length); var sb = new StringBuilder(n * 1100).Append('[');
        for (int i = 0; i < n; i++) { if (i > 0) sb.Append(','); sb.Append(ProjectFile(rows[i]).Json); }
        return new FastJson.RawJson { Json = sb.Append(']').ToString() };
    }
    private static bool MatchesReviewGroupKeyFast(ListRow r, string group) {
        string dir = GetRowDirectory(r), reason = r.Reason ?? "未知依据";
        return group.Length == dir.Length + 1 + reason.Length && group[dir.Length] == '\n'
            && string.CompareOrdinal(group, 0, dir, 0, dir.Length) == 0
            && string.CompareOrdinal(group, dir.Length + 1, reason, 0, reason.Length) == 0;
    }

    private sealed class ReviewGroupAcc {
        public string Key, Folder, Reason;
        public int Count, Incomplete, SampleCount;
        public long Bytes;
        public DateTime Oldest = DateTime.MaxValue, Newest = DateTime.MinValue;
        public bool HasValidTime;
        public readonly ListRow[] Samples = new ListRow[3];
        public void AddSample(ListRow r) {
            int pos = SampleCount;
            while (pos > 0 && r.Bytes > Samples[pos - 1].Bytes) { if (pos < 3) Samples[pos] = Samples[pos - 1]; pos--; }
            if (pos < 3) { Samples[pos] = r; if (SampleCount < 3) SampleCount++; }
        }
    }
    private struct ReviewGroupLookupKey : IEquatable<ReviewGroupLookupKey> {
        public string Dir, Reason;
        public bool Equals(ReviewGroupLookupKey o) {
            return (object.ReferenceEquals(Dir, o.Dir) || string.Equals(Dir, o.Dir, StringComparison.Ordinal))
                && (object.ReferenceEquals(Reason, o.Reason) || string.Equals(Reason, o.Reason, StringComparison.Ordinal));
        }
        public override bool Equals(object obj) { return obj is ReviewGroupLookupKey && Equals((ReviewGroupLookupKey)obj); }
        public override int GetHashCode() {
            int h1 = Dir != null ? Dir.GetHashCode() : 0, h2 = Reason != null ? Reason.GetHashCode() : 0;
            return ((h1 << 5) + h1) ^ h2;
        }
    }
    private sealed class ReviewGroupsCacheEntry {
        public int MutationVer, SnapVer, TotalReviewRows, CachedOffset;
        public long TotalReviewBytes; public FastJson.RawJson[] GroupJsons; public string CachedPageSuffix;
    }
    private void SendReviewGroups(Dictionary<string, object> msg) {
        int version = 0, offset = 0;
        bool snapOk = !msg.ContainsKey("snapshot") || TryGetInt32(msg, "snapshot", out version);
        bool offsetOk = !msg.ContainsKey("offset") || TryGetInt32(msg, "offset", out offset);
        List<ListRow> source = version == 0 ? allRows : detailSnapshot;
        if (!snapOk || !offsetOk || !ValidSnapshot(msg) || source == null || offset < 0 || offset > source.Count) {
            PostError("reviewGroups", GetRequestToken(msg), "分组快照已失效，请重新打开。"); return;
        }
        const int limit = 30;
        ReviewGroupsCacheEntry rg = cachedReviewGroups;
        if (rg == null || rg.MutationVer != rowsMutationVersion || rg.SnapVer != version) {
            var map = new Dictionary<ReviewGroupLookupKey, ReviewGroupAcc>(512);
            var list = new List<ReviewGroupAcc>(256);
            string lastDir = null, lastReason = null; ReviewGroupAcc lastAcc = null;
            int reviewCount = 0; long reviewBytes = 0L;
            for (int i = 0; i < source.Count; i++) {
                ListRow r = source[i];
                if (r.IsDirectory || Judgement(r) != "review") continue;
                reviewCount++; reviewBytes += r.Bytes;
                string dir = GetRowDirectory(r), reasonKey = r.Reason ?? "未知依据";
                ReviewGroupAcc acc;
                if (lastAcc != null && object.ReferenceEquals(dir, lastDir) && object.ReferenceEquals(reasonKey, lastReason)) acc = lastAcc;
                else {
                    var lk = new ReviewGroupLookupKey { Dir = dir, Reason = reasonKey };
                    if (!map.TryGetValue(lk, out acc)) {
                        acc = new ReviewGroupAcc { Key = dir + "\n" + reasonKey, Folder = dir, Reason = r.Reason };
                        map[lk] = acc; list.Add(acc);
                    }
                    lastDir = dir; lastReason = reasonKey; lastAcc = acc;
                }
                acc.Count++; acc.Bytes += r.Bytes; if (!r.SizeComplete) acc.Incomplete++;
                if (r.LastWriteUtc != DateTime.MinValue) {
                    if (!acc.HasValidTime) { acc.HasValidTime = true; acc.Oldest = acc.Newest = r.LastWriteUtc; }
                    else {
                        if (r.LastWriteUtc < acc.Oldest) acc.Oldest = r.LastWriteUtc;
                        if (r.LastWriteUtc > acc.Newest) acc.Newest = r.LastWriteUtc;
                    }
                }
                acc.AddSample(r);
            }
            list.Sort(delegate(ReviewGroupAcc a, ReviewGroupAcc b) { return b.Bytes.CompareTo(a.Bytes); });
            var groupJsons = new FastJson.RawJson[list.Count];
            for (int i = 0; i < list.Count; i++) {
                ReviewGroupAcc a = list[i]; var samples = new object[a.SampleCount];
                for (int s = 0; s < a.SampleCount; s++) {
                    ListRow sr = a.Samples[s];
                    samples[s] = new {
                        name = sr.Name, bytes = sr.Bytes, evidence = sr.EvidenceDetail, scope = sr.Scope, consequence = sr.Consequence
                    };
                }
                groupJsons[i] = new FastJson.RawJson { Json = FastJson.Serialize(new {
                    key = a.Key, folder = a.Folder, reason = a.Reason, count = a.Count, bytes = a.Bytes,
                    incomplete = a.Incomplete, oldest = a.HasValidTime ? a.Oldest : DateTime.MinValue,
                    newest = a.HasValidTime ? a.Newest : DateTime.MinValue, sample = samples
                }) };
            }
            cachedReviewGroups = rg = new ReviewGroupsCacheEntry {
                MutationVer = rowsMutationVersion, SnapVer = version, TotalReviewRows = reviewCount,
                TotalReviewBytes = reviewBytes, GroupJsons = groupJsons, CachedOffset = -1
            };
        }
        int totalGroups = rg.GroupJsons.Length;
        offset = totalGroups == 0 ? 0 : Math.Min(offset, ((totalGroups - 1) / limit) * limit);
        if (rg.CachedPageSuffix == null || rg.CachedOffset != offset) {
            int take = totalGroups == 0 ? 0 : Math.Min(limit, totalGroups - offset);
            var slice = new object[take];
            for (int i = 0; i < take; i++) slice[i] = rg.GroupJsons[offset + i];
            rg.CachedOffset = offset;
            rg.CachedPageSuffix = "," + FastJson.Serialize(new {
                count = rg.TotalReviewRows, bytes = rg.TotalReviewBytes,
                totalGroups = totalGroups, offset = offset, limit = limit, groups = slice
            }).Substring(1);
        }
        string reqPrefix = FastJson.Serialize(new { action = "reviewGroups", snapshot = version, request = GetRequestToken(msg) });
        PostRawJson("reviewGroups", reqPrefix.Substring(0, reqPrefix.Length - 1) + rg.CachedPageSuffix);
    }

    private static object ToCrumbDto(DirectorySummary.DirectoryBreadcrumb b) {
        return b == null ? null : new { id = b.DirectoryId, name = b.Name, path = b.Path };
    }
    private void SendDirectoriesPage(Dictionary<string, object> msg) {
        int request, directoryId, offset; long sessionId;
        if (!TryGetInt32(msg, "request", out request)) request = -1;
        if (!TryGetInt32(msg, "directoryId", out directoryId)) directoryId = -1;
        if (!TryGetInt32(msg, "offset", out offset)) offset = -1;
        if (!TryGetInt64(msg, "scanSessionId", out sessionId)) sessionId = -1L;
        if (request < 0 || directoryId < 0 || offset < 0 || sessionId < 0 || sessionId != scanSessionId || directorySummary == null) {
            PostError("directoriesPage", request, "无效的目录查询参数或会话不匹配"); return;
        }
        DirectorySummary.DirectoryPage page = directorySummary.Query(sessionId, directoryId, offset);
        if (page == null) { PostError("directoriesPage", request, "目录 ID 不存在或已过期"); return; }
        var crumbs = new object[page.Breadcrumb.Length];
        for (int i = 0; i < crumbs.Length; i++) crumbs[i] = ToCrumbDto(page.Breadcrumb[i]);
        var rowsData = new object[page.Rows.Length];
        for (int i = 0; i < rowsData.Length; i++) {
            DirectorySummary.DirectoryRow r = page.Rows[i];
            rowsData[i] = new {
                id = r.DirectoryId, isDirectory = r.IsDirectory, file = r.File == null ? (object)null : ProjectFile(r.File),
                name = r.Name, path = r.Path, bytes = r.Bytes, fileCount = r.FileCount, eligible = r.EligibleCount,
                review = r.ReviewCount, keep = r.KeepCount, eligibleBytes = r.EligibleBytes, reviewBytes = r.ReviewBytes,
                keepBytes = r.KeepBytes, partial = r.IsPartial, sizeComplete = r.SizeComplete
            };
        }
        var parentDto = page.ParentDirectory == null ? null : new { id = page.ParentDirectory.DirectoryId, name = page.ParentDirectory.Name, path = page.ParentDirectory.Path };
        PostMessage(new {
            action = "directoriesPage", request = request, scanSessionId = scanSessionId, directoryId = page.DirectoryId,
            currentPath = page.CurrentPath, currentName = page.CurrentName, parent = parentDto,
            breadcrumb = crumbs, totalBytes = page.TotalBytes, totalFileCount = page.TotalFileCount, totalRows = page.TotalRows,
            pageLimit = page.PageLimit, pageOffset = page.PageOffset, partial = page.IsPartial || scanOpen,
            eligible = page.EligibleCount, review = page.ReviewCount, keep = page.KeepCount,
            eligibleBytes = page.EligibleBytes, reviewBytes = page.ReviewBytes, keepBytes = page.KeepBytes,
            source = "只汇总本次已分析的文件；未进入的目录和空目录不在此列。", rows = rowsData
        });
    }

    private sealed class LargeFilesCacheEntry {
        public int MutationVer; public int[] Counts, CachedLimits = new int[3];
        public long[] Bytes; public ListRow[][] Tops; public FastJson.RawJson[] CachedJsons = new FastJson.RawJson[3];
    }
    private LargeFilesCacheEntry EnsureLargeFilesCache() {
        LargeFilesCacheEntry lf = cachedLargeFiles;
        if (lf != null && lf.MutationVer == rowsMutationVersion) return lf;
        int allCnt = 0, indepCnt = 0, chatCnt = 0; long allBytes = 0L, indepBytes = 0L, chatBytes = 0L;
        var topAll = new BoundedLargeFileHeap(200);
        var topIndep = new BoundedLargeFileHeap(200);
        var topChat = new BoundedLargeFileHeap(200);
        string lastDir = null; bool lastDirIsChatRecv = false;
        var chatDirCache = new Dictionary<string, bool>(256, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < allRows.Count; i++) {
            ListRow r = allRows[i];
            if (r.IsDirectory) continue;
            long b = Math.Max(0L, r.Bytes);
            allCnt++; allBytes += b; topAll.Offer(r);
            if (CacheRuleRegistry.IsCleanableRule(r.RuleId)) continue;
            indepCnt++; indepBytes += b; topIndep.Offer(r);
            bool isChatFile; string rDir = r.DirectoryPath;
            if (rDir.Length > 0 && r.PathLeaf.Length > 0) {
                bool dirIsRecv;
                if (object.ReferenceEquals(rDir, lastDir)) dirIsRecv = lastDirIsChatRecv;
                else {
                    if (!chatDirCache.TryGetValue(rDir, out dirIsRecv)) {
                        dirIsRecv = ChatStorageLocator.IsChatReceivedDirectoryOnly(rDir);
                        if (chatDirCache.Count < 32768) chatDirCache[rDir] = dirIsRecv;
                    }
                    lastDir = rDir; lastDirIsChatRecv = dirIsRecv;
                }
                isChatFile = dirIsRecv && !ChatStorageLocator.IsChatDbFileNameFast(r.PathLeaf);
            } else isChatFile = ChatStorageLocator.IsChatReceivedUserFile(r.Path);
            if (isChatFile) { chatCnt++; chatBytes += b; topChat.Offer(r); }
        }
        return cachedLargeFiles = new LargeFilesCacheEntry {
            MutationVer = rowsMutationVersion, Counts = new int[] { indepCnt, chatCnt, allCnt },
            Bytes = new long[] { indepBytes, chatBytes, allBytes },
            Tops = new ListRow[][] { topIndep.ExtractSorted(), topChat.ExtractSorted(), topAll.ExtractSorted() }
        };
    }
    private void SendLargeFiles(Dictionary<string, object> msg) {
        int request, parsedLimit; long sessionId;
        if (!TryGetInt32(msg, "request", out request)) request = -1;
        if (!TryGetInt64(msg, "scanSessionId", out sessionId)) sessionId = -1L;
        if (request < 0 || sessionId < 0 || sessionId != scanSessionId) {
            PostMessage(new { action = "largeFilesPage", request = request, scanSessionId = scanSessionId, error = "无效的大文件查询参数或会话不匹配" });
            return;
        }
        int limit = TryGetInt32(msg, "limit", out parsedLimit) ? Math.Max(1, Math.Min(200, parsedLimit)) : 100;
        bool excludeCacheShards = true; object exclObj; bool parsedBool;
        if (msg.TryGetValue("excludeCacheShards", out exclObj) && exclObj != null) {
            if (exclObj is bool) excludeCacheShards = (bool)exclObj;
            else if (bool.TryParse(Convert.ToString(exclObj), out parsedBool)) excludeCacheShards = parsedBool;
        }
        string rawMode = GetStr(msg, "filterMode").Trim().ToLowerInvariant(), filterMode = "";
        if (rawMode == "chat" || rawMode == "independent") { filterMode = rawMode; excludeCacheShards = true; }
        else if (rawMode == "all") { filterMode = "all"; excludeCacheShards = false; }
        else filterMode = excludeCacheShards ? "independent" : "all";
        int mIdx = filterMode == "chat" ? 1 : (filterMode == "all" ? 2 : 0);
        LargeFilesCacheEntry lf = EnsureLargeFilesCache();
        int take = Math.Min(limit, lf.Tops[mIdx].Length);
        if (lf.CachedJsons[mIdx].Json == null || lf.CachedLimits[mIdx] != take) {
            lf.CachedJsons[mIdx] = BuildProjectedArrayJson(lf.Tops[mIdx], take); lf.CachedLimits[mIdx] = take;
        }
        PostRawJson("largeFilesPage", FastJson.Serialize(new {
            action = "largeFilesPage", request = request, scanSessionId = scanSessionId, filterMode = filterMode,
            excludeCacheShards = excludeCacheShards, independentCount = lf.Counts[0], chatFileCount = lf.Counts[1],
            chatFileBytes = lf.Bytes[1], allFileCount = lf.Counts[2], totalFiles = lf.Counts[mIdx],
            totalBytes = lf.Bytes[mIdx], partial = scanOpen || budgetReached, files = lf.CachedJsons[mIdx]
        }));
    }

    private void PostFileTechFallback(int req, int id, string t) {
        PostMessage(new { action = "fileTechResult", request = req, id = id, created = t, accessed = t, attributes = t, process = t });
    }
    private void SendFileTech(Dictionary<string, object> msg) {
        int request, id; long reqSid;
        if (!TryGetInt32(msg, "request", out request)) request = -1;
        if (!TryGetInt32(msg, "id", out id)) id = -1;
        ListRow r;
        if ((msg.ContainsKey("scanSessionId") && (!TryGetInt64(msg, "scanSessionId", out reqSid) || reqSid != scanSessionId))
            || id < 0 || !idMap.TryGetValue(id, out r) || r == null || string.IsNullOrEmpty(r.Path)) {
            PostFileTechFallback(request, id, "无法读取"); return;
        }
        if (Interlocked.Increment(ref inFlightFileTech) > 4) {
            Interlocked.Decrement(ref inFlightFileTech); PostFileTechFallback(request, id, "繁忙，请稍候"); return;
        }
        string targetPath = r.Path; bool queued = false;
        try {
            queued = ThreadPool.QueueUserWorkItem(delegate {
                try {
                    if (closingOrDisposed) return;
                    FileTechInfo info = FileDetailProbe.Inspect(targetPath);
                    if (!closingOrDisposed)
                        PostMessage(new {
                            action = "fileTechResult", request = request, id = id, created = info.Created,
                            accessed = info.Accessed, attributes = info.Attributes, process = info.Process
                        });
                } finally { Interlocked.Decrement(ref inFlightFileTech); }
            });
        } catch { queued = false; }
        if (!queued) { Interlocked.Decrement(ref inFlightFileTech); PostFileTechFallback(request, id, "繁忙，请稍候"); }
    }
    private void RevealFileById(int id) {
        ListRow r; bool success = false; string error = "扫描结果已失效，请重新扫描。";
        if (idMap.TryGetValue(id, out r) && r != null) {
            string canonPath, why;
            if (Program.TryValidateLocalRevealPath(r.Path, out canonPath, out why)) {
                IntPtr pidl = IntPtr.Zero;
                try {
                    pidl = HostWin32.ILCreateFromPathW(canonPath);
                    if (pidl != IntPtr.Zero && HostWin32.SHOpenFolderAndSelectItems(pidl, 0, IntPtr.Zero, 0) == 0) success = true;
                } catch { } finally { if (pidl != IntPtr.Zero) { try { HostWin32.ILFree(pidl); } catch { } } }
                if (!success) {
                    string fn, args, cmdWhy;
                    if (Program.TryBuildRevealCommand(canonPath, out fn, out args, out cmdWhy)) {
                        try {
                            using (Process proc = Process.Start(Program.BuildRevealStartInfo(fn, args))) {
                                success = proc != null; if (!success) error = "无法打开资源管理器。";
                            }
                        } catch (Exception ex) { error = "无法打开资源管理器：" + ex.Message; }
                    } else error = cmdWhy;
                }
            } else error = why;
        }
        PostFileAction("reveal", id, success, error);
    }
    private void CopyPathById(int id) {
        ListRow r; bool success = false; string error = "扫描结果已失效，请重新扫描。";
        if (idMap.TryGetValue(id, out r)) {
            try { Clipboard.SetText(r.Path); success = true; } catch (Exception ex) { error = "无法复制路径：" + ex.Message; }
        }
        PostFileAction("copy", id, success, error);
    }

    private void WriteDiagnostic(string action, string stage, Exception error) {
        if (Interlocked.Increment(ref diagnosticCount) > 32) return;
        lock (diagnosticLock) {
            IntPtr h = IntPtr.Zero;
            try {
                string dir = Path.GetDirectoryName(diagnosticFile);
                if (string.IsNullOrEmpty(dir) || !PathGuard.IsLocalDrivePath(dir) || !PathGuard.IsLocalDrivePath(diagnosticFile)) return;
                string parentDir = Path.GetDirectoryName(dir.TrimEnd('\\', '/'));
                if (!Program.IsTrustedLocalPath(parentDir)) return;
                if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
                if (PathGuard.HasAnyReparseComponent(dir)) return;
                try {
                    if ((File.GetAttributes(diagnosticFile) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) return;
                } catch (FileNotFoundException) { } catch (DirectoryNotFoundException) { }
                h = HostWin32.CreateFileW(diagnosticFile, HostWin32.GENERIC_READ | HostWin32.GENERIC_WRITE,
                    HostWin32.FILE_SHARE_READ, IntPtr.Zero, HostWin32.OPEN_ALWAYS,
                    HostWin32.FILE_ATTRIBUTE_NORMAL | HostWin32.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
                if (h == IntPtr.Zero || h == new IntPtr(-1)) { h = IntPtr.Zero; return; }
                HostWin32.BY_HANDLE_FILE_INFORMATION info; string expectedLong, actualFinal;
                uint badAttrs = HostWin32.FILE_ATTR_REPARSE_POINT | HostWin32.FILE_ATTR_DIRECTORY;
                if (!HostWin32.GetFileInformationByHandle(h, out info) || (info.FileAttributes & badAttrs) != 0
                    || info.NumberOfLinks > 1 || !PathGuard.TryGetLongCanonicalPath(diagnosticFile, out expectedLong)
                    || !PathGuard.TryGetFinalDosPath(h, out actualFinal)
                    || !string.Equals(actualFinal, expectedLong, StringComparison.OrdinalIgnoreCase)) return;
                IntPtr owned = h; h = IntPtr.Zero;
                using (var sfh = new SafeFileHandle(owned, true))
                using (var fs = new FileStream(sfh, FileAccess.ReadWrite)) {
                    if (fs.Length > 16384) {
                        fs.SetLength(0); fs.Seek(0, SeekOrigin.Begin);
                        byte[] hdr = Encoding.UTF8.GetBytes("bounded log restarted\n"); fs.Write(hdr, 0, hdr.Length);
                    } else fs.Seek(0, SeekOrigin.End);
                    string errCode = error == null ? "Unavailable" : error.GetType().Name + "/" + error.HResult.ToString("X");
                    byte[] lineBytes = Encoding.UTF8.GetBytes(DateTime.UtcNow.ToString("o") + " action=" + action
                        + " stage=" + stage + " session=" + scanSessionId + " error=" + errCode + Environment.NewLine);
                    fs.Write(lineBytes, 0, lineBytes.Length); fs.Flush();
                }
            } catch (IOException) { } catch (UnauthorizedAccessException) { }
            finally { HostWin32.SafeCloseHandle(h); }
        }
    }

    public void StopFileOpGracefully(int maxWaitMs) {
        closingOrDisposed = true; isClosingGracefully = true; cleanStopRequested = true;
        if (IsBusyWithFileOp && maxWaitMs > 0) { try { activeFileOpDone.Wait(maxWaitMs); } catch (ObjectDisposedException) { } }
    }
    private static bool IsCleanEligibleRow(ListRow r) {
        return r.PolicyEligible && !r.IsDirectory && r.SizeComplete && !string.IsNullOrEmpty(r.RuleId);
    }
    private void SendCleanSummary(Dictionary<string, object> msg) {
        object request = GetRequestToken(msg); long sid;
        if (!TryGetInt64(msg, "scanSessionId", out sid) || sid != scanSessionId || scanOpen || cleaning || recyclingSingle) {
            PostMessage(new { action = "cleanSummary", request = request, scanSessionId = scanSessionId, error = "扫描或清理状态已变化，请稍后重新打开清单。" });
            return;
        }
        var buckets = new Dictionary<string, List<ListRow>>(StringComparer.Ordinal);
        for (int i = 0; i < allRows.Count; i++) {
            ListRow r = allRows[i]; if (!IsCleanEligibleRow(r)) continue;
            List<ListRow> list; if (!buckets.TryGetValue(r.RuleId, out list)) buckets[r.RuleId] = list = new List<ListRow>();
            list.Add(r);
        }
        var groups = new List<object>();
        foreach (CacheRuleSpec spec in CacheRuleRegistry.All) {
            List<ListRow> list; if (!buckets.TryGetValue(spec.Id, out list) || list.Count == 0) continue;
            long totalBytes = 0; var locSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase); var locations = new List<string>(3);
            for (int k = 0; k < list.Count; k++) {
                totalBytes += list[k].Bytes;
                if (locations.Count < 3) { string d = GetRowDirectory(list[k]); if (!string.IsNullOrEmpty(d) && locSet.Add(d)) locations.Add(d); }
            }
            groups.Add(new {
                rule = spec.Id, title = spec.GroupTitle, cost = spec.GroupCost, requiresConfirm = spec.RequiresSeparateConfirm,
                confirmLabel = spec.ConfirmLabel, count = list.Count, bytes = totalBytes, locations = locations.ToArray()
            });
        }
        RefreshAdminStateCache(); EnsureLiveAccumulatorsUpdated();
        PostMessage(new {
            action = "cleanSummary", request = request, scanSessionId = scanSessionId, lockedCacheBytes = lockedCacheBytes,
            isAdmin = cachedIsAdmin, hasAdminTargets = cachedHasAdminTargets, groups = groups.ToArray()
        });
    }
    private static DeleteRequest ToDeleteRequest(ListRow r, bool wasDir) {
        return new DeleteRequest {
            Path = r.Path, WasDirectory = wasDir, BytesAtScan = r.Bytes, LastWriteUtcAtScan = r.LastWriteUtc,
            WasReadOnly = r.WasReadOnly, PolicyEligible = r.PolicyEligible, Risk = r.Risk, IdAtScan = r.Id
        };
    }
    private string[] GetRootsSnapshot() {
        return currentScanRoots.Count > 0 ? currentScanRoots.ToArray() : (string.IsNullOrEmpty(currentScanRoot) ? new string[0] : new string[] { currentScanRoot });
    }
    private void StartFileOpWorker(string opName, bool sta, ThreadStart body, Action onStartFail) {
        activeFileOpDone.Reset(); var worker = new Thread(body) { IsBackground = false };
        if (sta) worker.SetApartmentState(ApartmentState.STA);
        try { worker.Start(); }
        catch (Exception ex) { ClearBusyOp(opName); try { activeFileOpDone.Set(); } catch (ObjectDisposedException) { } WriteDiagnostic(opName, "start", ex); onStartFail(); }
    }
    private void CleanEligible(Dictionary<string, object> msg) {
        object request = GetRequestToken(msg); string[] rules;
        string selErr = CleanSelection.Validate(msg, scanSessionId, out rules);
        if (selErr != null) { PostError("cleanResult", request, selErr); return; }
        if (cleaning || recyclingSingle) { PostError("cleanResult", request, "正在清理，请稍候。"); return; }
        if (cleanLockedReason.Length > 0) { PostError("cleanResult", request, cleanLockedReason); return; }
        if (scanOpen || session.IsBusy) { PostError("cleanResult", request, "扫描尚未结束，请等扫描完成后再清理。"); return; }
        var ruleSet = new HashSet<string>(rules, StringComparer.Ordinal);
        var picked = new List<ListRow>();
        for (int i = 0; i < allRows.Count; i++) {
            ListRow r = allRows[i]; if (IsCleanEligibleRow(r) && ruleSet.Contains(r.RuleId)) picked.Add(r);
        }
        if (picked.Count == 0) { PostError("cleanResult", request, "没有符合清理规则的文件。"); return; }
        var reqs = new List<DeleteRequest>(picked.Count);
        var reqCats = new Dictionary<DeleteRequest, string>(picked.Count);
        for (int i = 0; i < picked.Count; i++) {
            DeleteRequest dr = ToDeleteRequest(picked[i], false);
            reqs.Add(dr); reqCats[dr] = CacheRuleRegistry.MapRuleToCategory(picked[i].RuleId);
        }
        string[] rootsSnapshot = GetRootsSnapshot(); long session0 = scanSessionId; string logPath = GetDeleteLogPath();
        cleaning = true; cleanStopRequested = false;
        PostMessage(new { action = "cleanProgress", request = request, done = 0, total = reqs.Count, deleted = 0, deletedBytes = 0L, currentPath = "" });
        object progSync = new object();
        StartFileOpWorker("cleanEligible", false, delegate {
            List<DeleteOutcome> res = null; Exception fail = null;
            int deletedCount = 0, prunedDirs = 0; long deletedBytes = 0L, lastTicks = 0L, minGap = Math.Max(1L, Stopwatch.Frequency / 20L);
            var deletedByCat = new Dictionary<string, long>();
            try {
                res = DeleteEngine.Execute(reqs, rootsSnapshot, new PermanentDeleteBin(), logPath, null,
                    delegate(int done, int total, DeleteRequest req, DeleteOutcome outcome) {
                        lock (progSync) {
                            if (outcome != null && outcome.Status == DeleteStatus.DeletedVerified) {
                                long b = Math.Max(0, req.BytesAtScan); deletedCount++; deletedBytes += b;
                                string cid; long prev;
                                if (reqCats.TryGetValue(req, out cid)) { deletedByCat.TryGetValue(cid, out prev); deletedByCat[cid] = prev + b; }
                            }
                            long now = Stopwatch.GetTimestamp();
                            if (done == 1 || done == total || (now - lastTicks) >= minGap) {
                                lastTicks = now;
                                PostMessage(new {
                                    action = "cleanProgress", request = request, done = done, total = total, deleted = deletedCount,
                                    deletedBytes = deletedBytes, currentPath = req != null ? req.Path : "",
                                    deletedByCat = new Dictionary<string, long>(deletedByCat)
                                });
                            }
                        }
                    }, delegate { return cleanStopRequested; });
                if (res != null && rootsSnapshot.Length > 0 && !isClosingGracefully) {
                    var verified = new List<string>(deletedCount);
                    foreach (DeleteOutcome o in res)
                        if (o != null && o.Status == DeleteStatus.DeletedVerified && !string.IsNullOrEmpty(o.Path)) verified.Add(o.Path);
                    if (verified.Count > 0) { try { prunedDirs = DeleteEngine.PruneEmptyParentDirs(verified, rootsSnapshot); } catch { } }
                }
            } catch (Exception ex) { fail = ex; }
            finally { try { activeFileOpDone.Set(); } catch (ObjectDisposedException) { } }
            DispatchToUiThread(delegate { FinishClean(request, session0, picked, res, prunedDirs, fail); }, "cleanEligible");
        }, delegate { PostError("cleanResult", request, "无法启动清理任务，请重试。"); });
    }

    private void PostRecycleFail(object req, int id, bool locked, string err) {
        if (locked) PostMessage(new { action = "recycleSingleResult", request = req, id = id, success = false, locked = true, error = err });
        else PostMessage(new { action = "recycleSingleResult", request = req, id = id, success = false, error = err });
    }
    private void RecycleSingleFile(Dictionary<string, object> msg) {
        object request = GetRequestToken(msg); int id; long sid;
        if (!TryGetInt32(msg, "id", out id)) id = -1;
        if (!TryGetInt64(msg, "scanSessionId", out sid) || sid != scanSessionId) { PostRecycleFail(request, id, false, "扫描会话已变化，请重新打开文件详情。"); return; }
        if (cleanLockedReason.Length > 0) { PostRecycleFail(request, id, true, cleanLockedReason); return; }
        if (scanOpen || session.IsBusy) { PostRecycleFail(request, id, false, "扫描尚未结束，请等扫描完成后再移入回收站。"); return; }
        if (cleaning || recyclingSingle) { PostRecycleFail(request, id, false, "正在执行其他文件操作，请稍候。"); return; }
        ListRow r;
        if (id < 0 || !idMap.TryGetValue(id, out r) || r == null) { PostRecycleFail(request, id, false, "未找到该文件记录，可能已被处理或扫描已更新。"); return; }
        if (r.IsDirectory) { PostRecycleFail(request, id, false, "目录不允许移入回收站，仅支持单个普通文件。"); return; }
        if (Judgement(r) == "keep" || r.Risk == EvidenceRules.RiskKeep) { PostRecycleFail(request, id, false, "受保护的系统或关键文件（建议保留）不允许移入回收站。"); return; }
        DeleteRequest req = ToDeleteRequest(r, r.IsDirectory);
        string[] rootsSnapshot = GetRootsSnapshot(); long session0 = scanSessionId;
        IRecycleBin customBin = customTestRecycleBin; string logPath = GetDeleteLogPath(); recyclingSingle = true;
        StartFileOpWorker("recycleSingleFile", true, delegate {
            DeleteOutcome outcome = null; Exception fail = null;
            try { outcome = DeleteEngine.ExecuteSingleRecycle(req, rootsSnapshot, customBin, logPath); } catch (Exception ex) { fail = ex; }
            finally { try { activeFileOpDone.Set(); } catch (ObjectDisposedException) { } }
            DispatchToUiThread(delegate { FinishSingleRecycle(request, session0, id, r, outcome, fail); }, "recycleSingleFile");
        }, delegate { PostRecycleFail(request, id, false, "无法启动移入回收站任务，请重试。"); });
    }
    private void ClearBusyOp(string opName) { if (opName == "cleanEligible") cleaning = false; if (opName == "recycleSingleFile") recyclingSingle = false; }
    private void DispatchToUiThread(Action action, string opName) {
        bool uiGone = (webView == null || webView.IsDisposed) && (hostForm == null || hostForm.IsDisposed);
        if (closingOrDisposed || (uiGone && messageCaptureForTest == null)) { ClearBusyOp(opName); return; }
        try {
            if (webView != null && !webView.IsDisposed && webView.IsHandleCreated) { webView.BeginInvoke(action); return; }
            if (hostForm != null && !hostForm.IsDisposed && hostForm.IsHandleCreated) { hostForm.BeginInvoke(action); return; }
            if (messageCaptureForTest != null) { action(); return; }
            ClearBusyOp(opName);
        } catch (Exception ex) { ClearBusyOp(opName); WriteDiagnostic(opName, "finish-queue", ex); }
    }
    private static void RecordVerifiedDelete(
        ListRow pr, string rawPath, HashSet<ListRow> rowRefs,
        Dictionary<string, HashSet<string>> byDirLeaf, ref HashSet<string> fallbackPaths) {
        if (pr != null) {
            rowRefs.Add(pr);
            if (pr.DirectoryPath.Length > 0 && pr.PathLeaf.Length > 0) {
                HashSet<string> leafSet;
                if (!byDirLeaf.TryGetValue(pr.DirectoryPath, out leafSet))
                    byDirLeaf[pr.DirectoryPath] = leafSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                leafSet.Add(pr.PathLeaf); return;
            }
        }
        (fallbackPaths ?? (fallbackPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase))).Add(rawPath);
    }
    private void PurgeDeletedRowsFromSession(
        HashSet<ListRow> rowRefs, Dictionary<string, HashSet<string>> byDirLeaf, HashSet<string> fallbackPaths) {
        var removedRows = new List<ListRow>(rowRefs.Count); int writeIdx = 0;
        for (int i = 0; i < allRows.Count; i++) {
            ListRow r = allRows[i]; HashSet<string> leafSet;
            bool isDel = rowRefs.Contains(r)
                || (byDirLeaf != null && r.DirectoryPath.Length > 0 && r.PathLeaf.Length > 0
                    && byDirLeaf.TryGetValue(r.DirectoryPath, out leafSet) && leafSet.Contains(r.PathLeaf))
                || (fallbackPaths != null && fallbackPaths.Contains(r.Path));
            if (isDel) removedRows.Add(r); else allRows[writeIdx++] = r;
        }
        if (writeIdx < allRows.Count) allRows.RemoveRange(writeIdx, allRows.Count - writeIdx);
        foreach (ListRow rem in removedRows) {
            int rid;
            if (rowIds.TryGetValue(rem, out rid)) { rowIds.Remove(rem); idMap.Remove(rid); projectedJsonById.Remove(rid); }
        }
        if (directorySummary != null && removedRows.Count > 0) directorySummary.RemoveRows(removedRows);
        lastDirectorySummaryUpdateCount = allRows.Count;
        InvalidateDerivedQueryCaches(); RebuildLiveAccumulators(); detailSnapshot = null; snapshotVersion++;
    }
    private void FinishSingleRecycle(object request, long session0, int id, ListRow row, DeleteOutcome outcome, Exception fail) {
        recyclingSingle = false;
        if (fail != null || outcome == null) {
            cleanLockedReason = "上次单文件移入回收站发生异常，文件状态无法确认。请重新扫描核对。";
            WriteDiagnostic("recycleSingleFile", "execute", fail);
            PostRecycleFail(request, id, true, "移入回收站时发生异常，无法确认文件状态。请检查回收站并重新扫描。"); return;
        }
        if (outcome.Status == DeleteStatus.RecycledVerified) {
            if (session0 == scanSessionId) {
                var refs = new HashSet<ListRow>();
                var byDir = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
                HashSet<string> fb = null;
                RecordVerifiedDelete(row, row.Path, refs, byDir, ref fb);
                idMap.Remove(id); projectedJsonById.Remove(id); PurgeDeletedRowsFromSession(refs, byDir, fb);
            }
            PostMessage(new {
                action = "recycleSingleResult", request = request, id = id, success = true, name = row.Name,
                bytes = row.Bytes, lockedCacheBytes = lockedCacheBytes, categories = AggregateCategories(false)
            });
            return;
        }
        bool locked = outcome.NeedsUrgentReview;
        if (locked) cleanLockedReason = "上次单文件移入回收站结果无法确认，请人工核实回收站并重新扫描后再操作。";
        PostMessage(new {
            action = "recycleSingleResult", request = request, id = id, success = false, locked = locked,
            error = string.IsNullOrEmpty(outcome.Detail) ? "未能移入系统回收站。" : outcome.Detail
        });
    }
    private void FinishClean(
        object request, long session0, List<ListRow> picked, List<DeleteOutcome> res, int prunedDirs, Exception fail) {
        cleaning = false;
        if (fail != null || res == null) {
            cleanLockedReason = "上次清理执行异常，部分文件状态未知。请重新扫描核对后再清理。";
            WriteDiagnostic("cleanEligible", "execute", fail);
            PostMessage(new { action = "cleanResult", request = request, error = "清理执行异常，已停止。请重新扫描后核对。", locked = true });
            return;
        }
        int deletedCnt = 0, unknown = 0, untouched = 0, changed = 0, stillPresent = 0, notExecuted = 0; long freed = 0L;
        var deletedRowRefs = new HashSet<ListRow>();
        var deletedByDirAndLeaf = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        HashSet<string> deletedFallbackPaths = null;
        var problemsList = new List<object>(50);
        int itemsTake = Math.Min(100, res.Count); var items = new object[itemsTake];
        for (int i = 0; i < res.Count; i++) {
            DeleteOutcome o = res[i];
            if (i < itemsTake || (!o.IsSuccess && problemsList.Count < 50)) {
                var dto = new { name = Path.GetFileName(o.Path), status = o.Status.ToString(), kind = o.Kind.ToString(), detail = o.Detail };
                if (i < itemsTake) items[i] = dto;
                if (!o.IsSuccess && problemsList.Count < 50) problemsList.Add(dto);
            }
            if (o.NeedsUrgentReview) unknown++;
            switch (o.Status) {
                case DeleteStatus.DeletedVerified:
                    deletedCnt++; ListRow pr = (i < picked.Count) ? picked[i] : null;
                    if (pr != null) freed += pr.Bytes;
                    RecordVerifiedDelete(pr, o.Path, deletedRowRefs, deletedByDirAndLeaf, ref deletedFallbackPaths); break;
                case DeleteStatus.RefusedNotDispatched: if (ChangedKind(o.Kind)) changed++; else untouched++; break;
                case DeleteStatus.FailedStillPresent: stillPresent++; break;
                case DeleteStatus.NotExecutedDueToStop: notExecuted++; break;
            }
        }
        if (session0 == scanSessionId && deletedCnt > 0)
            PurgeDeletedRowsFromSession(deletedRowRefs, deletedByDirAndLeaf, deletedFallbackPaths);
        RefreshCurrentDriveSpace();
        if (unknown > 0) cleanLockedReason = "上次清理有 " + unknown + " 个文件结果无法确认。请重新扫描核对后再清理。";
        PostMessage(new {
            action = "cleanResult", request = request, scanSessionId = session0, deleted = deletedCnt, freedBytes = freed,
            prunedDirs = prunedDirs, attempted = res.Count, untouched = untouched, changed = changed,
            stillPresent = stillPresent, unknown = unknown, notExecuted = notExecuted, stopped = cleanStopRequested,
            locked = cleanLockedReason.Length > 0, lockedCacheBytes = lockedCacheBytes, driveLabel = currentDriveLabel,
            driveFreeBytes = currentDriveFreeBytes, driveTotalBytes = currentDriveTotalBytes,
            problems = problemsList.ToArray(), items = items, categories = AggregateCategories(false)
        });
    }
    private static bool ChangedKind(DeleteRefusalKind k) {
        return k == DeleteRefusalKind.Vanished || k == DeleteRefusalKind.TypeChanged || k == DeleteRefusalKind.IdentityChanged
            || k == DeleteRefusalKind.WeakIdentityChanged || k == DeleteRefusalKind.RiskChanged;
    }
    private void SendPendingCleanRecords() {
        string logPath = GetDeleteLogPath(); List<DeleteOutcome> pending;
        try { pending = DeleteEngine.Reconcile(logPath); } catch (Exception ex) { WriteDiagnostic("reconcile", "read", ex); return; }
        if (pending.Count == 0) { DeleteLog.RotateIfOversizedAndClean(logPath, DeleteLog.DefaultRotateBytes); return; }
        int take = Math.Min(20, pending.Count); var items = new object[take];
        for (int i = 0; i < take; i++) { string p = pending[i].Path; items[i] = new { name = Path.GetFileName(p), path = p, exists = File.Exists(p) }; }
        PostMessage(new { action = "pendingClean", count = pending.Count, items = items, log = logPath });
    }

    private static bool IsImportantAction(string a) {
        return a == "scanComplete" || a == "scanPaused" || a == "snapshotReady" || a == "scanStarted"
            || a == "cleanResult" || a == "recycleSingleResult" || a == "pendingClean" || a == "relaunchAdminResult";
    }
    private void DeliverSerializedJson(string action, string json) {
        bool important = IsImportantAction(action);
        try {
            Action<string> capture = messageCaptureForTest;
            if (capture != null) { try { capture(json); } catch { } }
            if (webView == null || webView.IsDisposed || !webView.IsHandleCreated) {
                if (important && capture == null) WriteDiagnostic(action, "core-unavailable", null); return;
            }
            webView.BeginInvoke(new Action(delegate {
                try {
                    if (webView.IsDisposed || webView.CoreWebView2 == null) { if (important) WriteDiagnostic(action, "core-unavailable", null); return; }
                    webView.CoreWebView2.PostWebMessageAsJson(json);
                } catch (Exception error) { if (important) WriteDiagnostic(action, "post", error); }
            }));
        } catch (Exception error) { if (important) WriteDiagnostic(action, "serialize-or-queue", error); }
    }
    private void PostRawJson(string action, string json) { lastPostedPayload = json; DeliverSerializedJson(action, json); }
    private void PostMessage(object payload) {
        lastPostedPayload = payload; string action = FastJson.ExtractAction(payload);
        try { DeliverSerializedJson(action, FastJson.Serialize(payload)); }
        catch (Exception error) { if (IsImportantAction(action)) WriteDiagnostic(action, "serialize-or-queue", error); }
    }
    public void Dispose() {
        closingOrDisposed = true; isClosingGracefully = true; cleanStopRequested = true;
        progressTimer.Stop(); progressTimer.Dispose(); scanOpen = false; session.Shutdown(TimeSpan.FromMilliseconds(250));
        if (activeFileOpDone.IsSet) { try { activeFileOpDone.Dispose(); } catch { } }
    }

    private class CategoryAccumulator { public string Id, Name; public int OrderIndex, Count; public long OkBytes, ReviewBytes, KeepBytes; }
    private static class FastJson {
        public struct RawJson { public string Json; }
        private sealed class PropAccessor { public string Prefix; public Func<object, object> Getter; }
        private sealed class TypeShape { public Func<object, object> ActionGetter; public PropAccessor[] Props; }
        private static readonly ConcurrentDictionary<Type, TypeShape> Shapes = new ConcurrentDictionary<Type, TypeShape>();
        private static readonly MethodInfo BuildRefGetterMethod = typeof(FastJson).GetMethod("BuildRefGetter", BindingFlags.NonPublic | BindingFlags.Static);
        [ThreadStatic] private static StringBuilder tlsOutSb;
        private static StringBuilder KeyStr(StringBuilder sb, string k, string v) { sb.Append(k); AppendString(sb, v); return sb; }
        private static StringBuilder KeyInt(StringBuilder sb, string k, int v) { return sb.Append(k).Append(FmtI(v)); }
        private static StringBuilder KeyBool(StringBuilder sb, string k, bool v) { return sb.Append(k).Append(v ? "true" : "false"); }
        public static string ExtractAction(object payload) {
            if (payload == null) return "";
            TypeShape shape = GetShape(payload.GetType());
            object v = shape.ActionGetter == null ? null : shape.ActionGetter(payload);
            return v as string ?? (v != null ? Convert.ToString(v) : "");
        }
        public static string Serialize(object payload) {
            StringBuilder sb = tlsOutSb;
            if (sb == null || sb.Capacity > 4194304) tlsOutSb = sb = new StringBuilder(262144);
            sb.Length = 0; AppendValue(sb, payload); return sb.ToString();
        }
        private static Func<object, object> BuildRefGetter<TTarget, TProp>(MethodInfo gm) where TTarget : class {
            var typed = (Func<TTarget, TProp>)Delegate.CreateDelegate(typeof(Func<TTarget, TProp>), gm);
            return delegate(object obj) { return typed((TTarget)obj); };
        }
        private static Func<object, object> CreateFastGetter(Type type, PropertyInfo p) {
            MethodInfo gm = !type.IsValueType ? p.GetGetMethod() : null;
            if (gm != null && !gm.IsStatic)
                try { return (Func<object, object>)BuildRefGetterMethod.MakeGenericMethod(type, p.PropertyType).Invoke(null, new object[] { gm }); } catch { }
            return delegate(object obj) { return p.GetValue(obj, null); };
        }
        private static TypeShape GetShape(Type type) {
            TypeShape existing; if (Shapes.TryGetValue(type, out existing)) return existing;
            PropertyInfo[] props = type.GetProperties(BindingFlags.Public | BindingFlags.Instance);
            var list = new List<PropAccessor>(props.Length); Func<object, object> actionGetter = null;
            for (int i = 0; i < props.Length; i++) {
                PropertyInfo p = props[i]; if (!p.CanRead || p.GetIndexParameters().Length > 0) continue;
                Func<object, object> getter = CreateFastGetter(type, p);
                var psb = new StringBuilder(p.Name.Length + 4); if (list.Count > 0) psb.Append(',');
                AppendString(psb, p.Name); psb.Append(':');
                list.Add(new PropAccessor { Prefix = psb.ToString(), Getter = getter });
                if (p.Name == "action") actionGetter = getter;
            }
            return Shapes[type] = new TypeShape { ActionGetter = actionGetter, Props = list.ToArray() };
        }
        public static void AppendValue(StringBuilder sb, object val) {
            if (val == null) { sb.Append("null"); return; }
            if (val is RawJson) { sb.Append(((RawJson)val).Json ?? "null"); return; }
            if (val is string) { AppendString(sb, (string)val); return; }
            if (val is bool) { sb.Append(((bool)val) ? "true" : "false"); return; }
            if (val is int) { sb.Append(FmtI((int)val)); return; }
            if (val is long) { sb.Append(FmtL((long)val)); return; }
            if (val is double) { AppendDouble(sb, (double)val); return; }
            if (val is DateTime) { AppendDateTime(sb, (DateTime)val); return; }
            if (val is AnPingExplanation.Detail) { AppendDetail(sb, (AnPingExplanation.Detail)val); return; }
            if (val is ScanCoverage) { AppendCoverage(sb, (ScanCoverage)val); return; }
            if (val is string[]) { AppendStringArray(sb, (string[])val); return; }
            var idict = val as IDictionary;
            if (idict != null) {
                sb.Append('{'); bool first = true;
                foreach (DictionaryEntry de in idict) {
                    if (!first) sb.Append(','); first = false;
                    AppendString(sb, Convert.ToString(de.Key) ?? ""); sb.Append(':'); AppendValue(sb, de.Value);
                }
                sb.Append('}'); return;
            }
            var ilist = val as IList;
            if (ilist != null) {
                sb.Append('['); for (int i = 0; i < ilist.Count; i++) { if (i > 0) sb.Append(','); AppendValue(sb, ilist[i]); }
                sb.Append(']'); return;
            }
            Type t = val.GetType();
            if (t.IsEnum) { sb.Append(FmtL(Convert.ToInt64(val, CultureInfo.InvariantCulture))); return; }
            if (t.IsPrimitive || val is decimal) { sb.Append(Convert.ToString(val, CultureInfo.InvariantCulture)); return; }
            PropAccessor[] props = GetShape(t).Props; sb.Append('{');
            for (int i = 0; i < props.Length; i++) { sb.Append(props[i].Prefix); AppendValue(sb, props[i].Getter(val)); }
            sb.Append('}');
        }
        public static void AppendDetail(StringBuilder sb, AnPingExplanation.Detail d) {
            if (d == null) { sb.Append("null"); return; }
            KeyStr(KeyStr(KeyStr(sb, "{\"type\":", d.type), ",\"purpose\":", d.purpose), ",\"basis\":", d.basis);
            KeyStr(KeyStr(KeyStr(sb, ",\"summary\":", d.summary), ",\"risk\":", d.risk), ",\"riskText\":", d.riskText);
            KeyStr(sb, ",\"confidence\":", d.confidence).Append(",\"steps\":"); AppendStringArray(sb, d.steps);
            sb.Append(",\"evidence\":[");
            if (d.evidence != null)
                for (int i = 0; i < d.evidence.Count; i++) {
                    if (i > 0) sb.Append(',');
                    AnPingExplanation.Evidence ev = d.evidence[i];
                    KeyStr(KeyStr(KeyStr(sb, "{\"state\":", ev.state), ",\"text\":", ev.text), ",\"strength\":", ev.strength).Append('}');
                }
            KeyStr(KeyStr(sb, "],\"source\":", d.source), ",\"sourceUrl\":", d.sourceUrl).Append('}');
        }
        private static void AppendCoverage(StringBuilder sb, ScanCoverage c) {
            KeyStr(KeyStr(sb, "{\"Root\":", c.Root), ",\"CurrentDirectory\":", c.CurrentDirectory);
            KeyInt(KeyInt(sb, ",\"DirectoriesStarted\":", c.DirectoriesStarted), ",\"DirectoriesCompleted\":", c.DirectoriesCompleted);
            KeyInt(KeyInt(sb, ",\"UnreadableDirectories\":", c.UnreadableDirectories), ",\"ReparseSkipped\":", c.ReparseSkipped);
            KeyInt(KeyBool(KeyInt(sb, ",\"MetadataFailures\":", c.MetadataFailures), ",\"Closed\":", c.Closed),
                ",\"PendingDirectories\":", c.PendingDirectories).Append(",\"PriorityPaths\":");
            AppendStringArray(sb, c.PriorityPaths);
            sb.Append(",\"PendingPaths\":"); AppendStringArray(sb, c.PendingPaths);
            sb.Append(",\"SkippedPaths\":"); AppendStringArray(sb, c.SkippedPaths); sb.Append('}');
        }
        private static void AppendStringArray(StringBuilder sb, string[] arr) {
            if (arr == null) { sb.Append("null"); return; }
            sb.Append('['); for (int i = 0; i < arr.Length; i++) { if (i > 0) sb.Append(','); AppendString(sb, arr[i]); } sb.Append(']');
        }
        public static void AppendDouble(StringBuilder sb, double d) {
            sb.Append((double.IsNaN(d) || double.IsInfinity(d)) ? "0" : d.ToString("R", CultureInfo.InvariantCulture));
        }
        public static void AppendDateTime(StringBuilder sb, DateTime dt) {
            long utcTicks = dt.Kind == DateTimeKind.Utc ? dt.Ticks : dt.ToUniversalTime().Ticks;
            sb.Append("\"\\/Date(").Append(FmtL((utcTicks - 621355968000000000L) / 10000L)).Append(")\\/\"");
        }
        public static void AppendString(StringBuilder sb, string s) {
            if (s == null) { sb.Append("null"); return; }
            sb.Append('"'); const string hex = "0123456789abcdef"; int len = s.Length, cleanStart = 0;
            for (int i = 0; i < len; i++) {
                char ch = s[i];
                if (ch >= 0x20 && ch < 0xD800 && ch != '"' && ch != '\\'
                    && ch != '<' && ch != '>' && ch != '&' && ch != '\'' && ch != '\u2028' && ch != '\u2029') continue;
                if (ch >= 0xD800 && ch <= 0xDBFF && i + 1 < len && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF) { i++; continue; }
                if (ch > 0xDFFF && ch != '\u2028' && ch != '\u2029') continue;
                if (i > cleanStart) sb.Append(s, cleanStart, i - cleanStart);
                int esc = "\"\\\b\f\n\r\t".IndexOf(ch);
                if (esc >= 0) sb.Append('\\').Append("\"\\bfnrt"[esc]);
                else sb.Append("\\u").Append(hex[(ch >> 12) & 0xF]).Append(hex[(ch >> 8) & 0xF])
                       .Append(hex[(ch >> 4) & 0xF]).Append(hex[ch & 0xF]);
                cleanStart = i + 1;
            }
            if (cleanStart == 0) sb.Append(s); else if (cleanStart < len) sb.Append(s, cleanStart, len - cleanStart);
            sb.Append('"');
        }
    }
}
