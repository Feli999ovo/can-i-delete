using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;

internal struct TtlSlot { public int Tok; public string Key; public long Ts; }
internal sealed class TtlDirCache {
    private readonly long ttl;
    private readonly Dictionary<string, long> map = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
    private int epoch = -1, seq = 1;
    public TtlDirCache(int sec) { ttl = Math.Max(1L, Stopwatch.Frequency * (long)sec); }
    private int Tok() { return (CacheRuleRegistry.CurrentRefreshEpoch << 16) ^ (seq & 0xFFFF); }
    public void Clear() { lock (map) { map.Clear(); seq++; epoch = Tok(); } }
    public bool TryHit(string key, ref TtlSlot s) {
        int tok = Tok();
        long now = Stopwatch.GetTimestamp(), ts;
        if (s.Tok == tok && string.Equals(s.Key, key, StringComparison.OrdinalIgnoreCase)
            && (ulong)(now - s.Ts) < (ulong)ttl) return true;
        lock (map) {
            if (epoch != tok) { map.Clear(); epoch = tok; }
            if (!map.TryGetValue(key, out ts)) return false;
            if ((ulong)(now - ts) >= (ulong)ttl) { map.Remove(key); return false; }
            s.Tok = tok; s.Key = key; s.Ts = ts;
            return true;
        }
    }
    public void Store(string key, ref TtlSlot slot) {
        int tok = Tok();
        long now = Stopwatch.GetTimestamp();
        lock (map) {
            if (epoch != tok || map.Count >= 4096) { map.Clear(); epoch = tok; }
            map[key] = now;
        }
        slot.Tok = tok; slot.Key = key; slot.Ts = now;
    }
}

public static class ChatStorageLocator {
    public sealed class ChatDataFolder { public string AppName = "", Kind = "", Path = ""; }
    private const int MaxConfigIniBytes = 8 * 1024, MaxConfigIniFiles = 16, MaxAccountDirsPerRoot = 32;
    private static readonly object mockGate = new object();
    private static volatile ChatDataFolder[] mockChatRoots;
    private static volatile string[] cachedDiscoveredChatRoots = new string[0];
    private static readonly Environment.SpecialFolder[] DisallowedSysFolders = {
        Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles,
        Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData
    };
    private static readonly Environment.SpecialFolder[] PersonalRootFolders = {
        Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.Desktop,
        Environment.SpecialFolder.MyDocuments, Environment.SpecialFolder.MyPictures, Environment.SpecialFolder.MyVideos
    };
    public static void SetMockChatRootsForTest(ChatDataFolder[] roots) {
        ChatDataFolder[] copy = roots == null ? null : new ChatDataFolder[roots.Length];
        for (int i = 0; copy != null && i < roots.Length; i++) {
            ChatDataFolder s = roots[i];
            if (s != null) copy[i] = new ChatDataFolder { AppName = s.AppName ?? "", Kind = s.Kind ?? "", Path = s.Path ?? "" };
        }
        lock (mockGate) { mockChatRoots = copy; }
        CacheRuleRegistry.RefreshRootsCache();
    }
    public static void ClearMockChatRootsForTest() { SetMockChatRootsForTest(null); }
    internal static bool HasMockChatRootsForTest { get { return mockChatRoots != null; } }
    private static bool DirClean(string p) { return PathGuard.IsCleanExistingDir(p); }
    private static bool IsCleanChatPath(string c) {
        return c.Length > 0 && !IsDisallowedSystemOrSelfDir(c) && !PathGuard.HasAnyReparseComponent(c);
    }
    public static string ParseWeChatConfigIniContent(string content, string myDocumentsPath) {
        if (string.IsNullOrEmpty(content)) return "";
        string cleaned = content.Replace("\uFEFF", "").Replace("\0", "").Trim();
        if (cleaned.Length == 0) return "";
        string[] lines = cleaned.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < lines.Length; i++) {
            string line = lines[i].Trim();
            if (line.Length == 0 || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;
            int eq = line.IndexOf('=');
            if (eq > 0 && line.Substring(eq + 1).Trim().Length > 0) line = line.Substring(eq + 1);
            line = line.Trim().Trim('"', '\'').Trim();
            if (line.Length == 0) continue;
            if (line.StartsWith("MyDocument:", StringComparison.OrdinalIgnoreCase)
                && (line.Length == 11 || (line.Length == 12 && (line[11] == '\\' || line[11] == '/')))) {
                string docBase = NormalizeFixedLocalPath(myDocumentsPath);
                string docWc = IsCleanChatPath(docBase) ? PathGuard.Canonical(Path.Combine(docBase, "WeChat Files")) : "";
                return IsCleanChatPath(docWc) ? docWc : "";
            }
            string baseDir = NormalizeFixedLocalPath(line);
            if (baseDir.Length == 0) continue;
            if (!IsCleanChatPath(baseDir)) return "";
            string leaf = GetLeafName(baseDir);
            if (AsciiFast.Equals(leaf, "wechat files") || AsciiFast.Equals(leaf, "xwechat_files"))
                return IsUserPersonalRootOrAncestor(baseDir) ? "" : baseDir;
            string wcChild = PathGuard.Canonical(Path.Combine(baseDir, "WeChat Files"));
            string xwChild = PathGuard.Canonical(Path.Combine(baseDir, "xwechat_files"));
            if (wcChild.Length == 0 || IsDisallowedSystemOrSelfDir(wcChild)) return "";
            if (Directory.Exists(wcChild)) return PathGuard.HasAnyReparseComponent(wcChild) ? "" : wcChild;
            if (xwChild.Length > 0 && Directory.Exists(xwChild)) return IsCleanChatPath(xwChild) ? xwChild : "";
            if (!IsDriveRootPath(baseDir) && !IsUserPersonalRootOrAncestor(baseDir) && Directory.Exists(baseDir)) {
                string allUsers = Path.Combine(baseDir, "All Users");
                if (DirClean(allUsers) && HasWeChatRootSignature(baseDir, allUsers)) return baseDir;
            }
            return wcChild;
        }
        return "";
    }
    public static ChatDataFolder[] DiscoverChatDataFolders() {
        ChatDataFolder[] mockSnapshot;
        lock (mockGate) { mockSnapshot = mockChatRoots; }
        if (mockSnapshot != null) return NormalizeMockFolders(mockSnapshot);
        if (CacheRoots.HasInjectedForTest) return new ChatDataFolder[0];
        List<ChatDataFolder> list = new List<ChatDataFolder>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string roaming = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.ApplicationData);
        string myDocs = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.MyDocuments);
        string profile = myDocs.Length == 0 ? AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.UserProfile) : "";
        if (profile.Length > 0) myDocs = PathGuard.Canonical(Path.Combine(profile, "Documents"));
        if (DirClean(roaming)) {
            TryProbeWeChatIniFile(list, seen, roaming, Path.Combine(roaming, "Tencent", "WeChat", "All Users", "config", "3ebffe94.ini"), myDocs, "wechat");
            string xwConfigDir = Path.Combine(roaming, "Tencent", "xwechat", "config");
            if (DirClean(xwConfigDir)) {
                try {
                    string[] iniFiles = Directory.GetFiles(xwConfigDir, "*.ini");
                    for (int i = 0, lim = Math.Min(iniFiles.Length, MaxConfigIniFiles); i < lim; i++)
                        TryProbeWeChatIniFile(list, seen, roaming, iniFiles[i], myDocs, "xwechat");
                } catch { }
            }
        }
        if (DirClean(myDocs)) ProbeChatChildren(list, seen, myDocs, true, true);
        try {
            foreach (DriveInfo drv in DriveInfo.GetDrives()) {
                try {
                    string root = (drv.DriveType == DriveType.Fixed && drv.IsReady && drv.RootDirectory != null) ? drv.RootDirectory.FullName : "";
                    if (string.IsNullOrEmpty(root)) continue;
                    ProbeChatChildren(list, seen, root, false, true);
                    ProbeChatChildren(list, seen, Path.Combine(root, "WeChat"), true, false);
                    ProbeChatChildren(list, seen, Path.Combine(root, "Tencent"), true, true);
                    AddChatDir(list, seen, Path.Combine(root, "QQ"), Path.Combine(root, "QQ", "Tencent Files"), "QQ", "qq");
                } catch { }
            }
        } catch { }
        ChatDataFolder[] discovered = list.ToArray();
        string[] paths = new string[discovered.Length];
        for (int i = 0; i < discovered.Length; i++) paths[i] = discovered[i].Path;
        cachedDiscoveredChatRoots = paths;
        return discovered;
    }
    private static void ProbeChatChildren(List<ChatDataFolder> list, HashSet<string> seen, string p, bool useAnc, bool allFour) {
        if (useAnc && !DirClean(p)) return;
        string anc = useAnc ? p : "";
        AddChatDir(list, seen, anc, Path.Combine(p, "WeChat Files"), "微信", "wechat");
        AddChatDir(list, seen, anc, Path.Combine(p, "xwechat_files"), "微信", "xwechat");
        if (!allFour) return;
        AddChatDir(list, seen, anc, Path.Combine(p, "WXWork"), "企业微信", "wxwork");
        AddChatDir(list, seen, anc, Path.Combine(p, "Tencent Files"), "QQ", "qq");
    }
    public static CacheRoots.Root[] DiscoverPureChatCacheRoots() {
        List<CacheRoots.Root> list = new List<CacheRoots.Root>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool isMockOrInjected = HasMockChatRootsForTest || CacheRoots.HasInjectedForTest;
        ChatDataFolder[] dataFolders = DiscoverChatDataFolders();
        for (int i = 0; i < dataFolders.Length; i++) {
            ChatDataFolder f = dataFolders[i];
            string root = (f == null || string.IsNullOrEmpty(f.Path)) ? "" : PathGuard.Canonical(f.Path);
            if (!DirClean(root)) continue;
            string kind = (f.Kind ?? "").ToLowerInvariant();
            if (kind != "wxwork" && kind != "qq") {
                AddCachePairs(list, seen, root, root, "All Users\\Applet", "微信小程序公共运行包缓存目录（不含聊天记录与接收文件）",
                    "WMPFRuntime", "微信小程序运行时缓存目录（不含聊天记录与接收文件）", "All Users\\WMPFRuntime", "微信小程序运行时缓存目录（不含聊天记录与接收文件）");
                ProbeSubDirCachePairs(list, seen, root, root, false, "FileStorage\\Sns\\Cache", "微信朋友圈图片与视频纯缓存目录（不含聊天原件）",
                    "Sns\\Cache", "微信朋友圈纯缓存目录（不含聊天原件）", "Applet", "微信账号小程序包纯缓存目录", "radium\\web\\cache", "微信内置网页纯缓存目录");
            }
            if (kind != "wechat" && kind != "xwechat" && kind != "qq") {
                AddCachePairs(list, seen, root, root, "CefCache", "企业微信内置网页 CefCache 纯缓存目录");
                ProbeSubDirCachePairs(list, seen, root, root, true, "Cache\\Sns", "企业微信朋友圈纯缓存目录（不含办公文件与聊天记录）");
            }
            if (kind != "wechat" && kind != "xwechat" && kind != "wxwork")
                AddCachePairs(list, seen, root, root, "nt_qq\\global\\nt_temp", "QQ NT 全局纯临时缓存目录（不含聊天记录与群文件）", "webkit_cache", "QQ 内置网页 webkit_cache 纯缓存目录");
        }
        if (!isMockOrInjected) {
            string roaming = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.ApplicationData);
            string local = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.LocalApplicationData);
            if (DirClean(roaming)) AddCachePairs(list, seen, roaming, roaming, "Tencent\\WeChat\\XPlugin", "微信 XPlugin 组件缓存目录（排除可执行模块与用户数据）");
            if (DirClean(local)) AddCachePairs(list, seen, local, local, "Tencent\\WeChat\\xweb", "微信内置浏览器 xweb 缓存目录", "Tencent\\QQ\\webkit_cache", "QQ 内置网页 webkit_cache 纯缓存目录");
        }
        return list.ToArray();
    }
    public static bool IsChatDatabasePath(string fullPath) {
        if (string.IsNullOrEmpty(fullPath) || !EndsWithChatDbSuffixTrimmed(fullPath)) return false;
        string norm = PathGuard.NormalizeDevicePath(fullPath, false);
        int len = norm.Length, lastSep = len >= 4 ? AsciiFast.LastSep(norm, len - 1) : -1, stdEnd;
        if (lastSep <= 0 || lastSep >= len - 1 || !IsChatDbFileNameRange(norm, lastSep + 1, len - lastSep - 1)) return false;
        bool hasStd;
        if (!IsUnderKnownChatRoot(norm, lastSep, norm, out hasStd, out stdEnd)) return false;
        if (IsClassicQqMsgDbNameRange(norm, lastSep + 1, len - lastSep - 1)) return true;
        int scanPos = hasStd ? stdEnd : 0, segStart, segLen;
        while (AsciiFast.NextSegment(norm, lastSep, ref scanPos, out segStart, out segLen))
            if (AsciiFast.SegEquals(norm, segStart, segLen, "msg") || IsNonMsgChatDbSeg(norm, segStart, segLen)) return true;
        return false;
    }
    public static bool IsChatProtectedUserContent(string fullPath) {
        if (string.IsNullOrEmpty(fullPath)) return false;
        if (IsChatDatabasePath(fullPath)) return true;
        string norm = PathGuard.NormalizeDevicePath(fullPath, false);
        int len = norm.Length, stdEnd;
        if (len == 0) return false;
        bool hasStd, underKnown = IsUnderKnownChatRoot(norm, len, norm, out hasStd, out stdEnd);
        bool underWxWork = AsciiFast.Contains(norm, "wxwork") && HasSegmentInPath(norm, len, "wxwork");
        int pos = 0, prevStart = -1, prevLen = 0, segStart, segLen;
        while (AsciiFast.NextSegment(norm, len, ref pos, out segStart, out segLen)) {
            if (IsNonMsgChatDbSeg(norm, segStart, segLen) || SegIn4(norm, segStart, segLen, "filerecv", "mobilefile", "customemotion", "fav"))
                return true;
            if (underKnown && (!hasStd || segStart >= stdEnd) && AsciiFast.SegEquals(norm, segStart, segLen, "msg")) return true;
            if (prevStart >= 0 && (IsChatReceivedSegPair(norm, prevStart, prevLen, segStart, segLen, underWxWork)
                || (AsciiFast.SegEquals(norm, prevStart, prevLen, "filestorage") && SegIn3(norm, segStart, segLen, "image", "customemotion", "fav"))
                || (AsciiFast.SegEquals(norm, prevStart, prevLen, "image") && SegIn3(norm, segStart, segLen, "group", "group2", "c2c"))))
                return true;
            prevStart = segStart; prevLen = segLen;
        }
        return false;
    }
    public static bool IsChatReceivedUserFile(string fullPath) {
        if (string.IsNullOrEmpty(fullPath)) return false;
        char last = fullPath[fullPath.Length - 1];
        if (last == '\\' || last == '/' || IsChatDatabasePath(fullPath)) return false;
        string norm = PathGuard.NormalizeDevicePath(fullPath, false);
        int lastSep = AsciiFast.LastSep(norm, norm.Length - 1);
        return lastSep > 0 && lastSep < norm.Length - 1 && IsChatReceivedDirectoryNormalized(norm, lastSep);
    }
    internal static bool IsChatReceivedDirectoryOnly(string canonicalDirPath) {
        string norm = string.IsNullOrEmpty(canonicalDirPath) ? "" : PathGuard.NormalizeDevicePath(canonicalDirPath, false).TrimEnd('\\', '/');
        return norm.Length > 3 && IsChatReceivedDirectoryNormalized(norm, norm.Length);
    }
    internal static bool IsChatDbFileNameFast(string n) { return n != null && IsChatDbFileNameRange(n, 0, n.Length); }
    private static bool IsChatReceivedDirectoryNormalized(string norm, int dirEnd) {
        bool hasStd; int stdEnd;
        string target = dirEnd == norm.Length ? norm : norm.Substring(0, dirEnd);
        if (!IsUnderKnownChatRoot(norm, dirEnd, target, out hasStd, out stdEnd)) return false;
        bool underWxWork = AsciiFast.Contains(norm, "wxwork") && HasSegmentInPath(norm, dirEnd, "wxwork");
        int pos = 0, prevStart = -1, prevLen = 0, segCount = 0, segStart, segLen;
        while (AsciiFast.NextSegment(norm, dirEnd, ref pos, out segStart, out segLen)) {
            segCount++;
            if (AsciiFast.SegEquals(norm, segStart, segLen, "filerecv") || AsciiFast.SegEquals(norm, segStart, segLen, "mobilefile")) {
                int probe = pos;
                while (probe < dirEnd && (norm[probe] == '\\' || norm[probe] == '/')) probe++;
                if (segCount >= 2 || probe < dirEnd) return true;
            }
            if (prevStart >= 0 && IsChatReceivedSegPair(norm, prevStart, prevLen, segStart, segLen, underWxWork)) return true;
            prevStart = segStart; prevLen = segLen;
        }
        return false;
    }
    private static bool SegIn3(string s, int st, int len, string a, string b, string c) {
        return AsciiFast.SegEquals(s, st, len, a) || AsciiFast.SegEquals(s, st, len, b) || AsciiFast.SegEquals(s, st, len, c);
    }
    private static bool SegIn4(string s, int st, int len, string a, string b, string c, string d) {
        return SegIn3(s, st, len, a, b, c) || AsciiFast.SegEquals(s, st, len, d);
    }
    private static bool IsNonMsgChatDbSeg(string s, int st, int len) { return SegIn4(s, st, len, "nt_msg", "nt_db", "db_storage", "nt_data"); }
    private static bool IsChatReceivedSegPair(string s, int pSt, int pLen, int sSt, int sLen, bool underWxWork) {
        return (AsciiFast.SegEquals(s, pSt, pLen, "filestorage") && SegIn3(s, sSt, sLen, "file", "video", "msgattach"))
            || (underWxWork && AsciiFast.SegEquals(s, pSt, pLen, "cache")
                && (AsciiFast.SegEquals(s, sSt, sLen, "file") || AsciiFast.SegEquals(s, sSt, sLen, "video")));
    }
    private static bool HasSegmentInPath(string s, int limit, string targetLower) {
        int pos = 0, segStart, segLen;
        while (AsciiFast.NextSegment(s, limit, ref pos, out segStart, out segLen))
            if (AsciiFast.SegEquals(s, segStart, segLen, targetLower)) return true;
        return false;
    }
    private static bool IsUnderKnownChatRoot(string s, int limit, string rootTarget, out bool hasStd, out int afterRootPos) {
        int pos = 0, segStart, segLen;
        while (AsciiFast.NextSegment(s, limit, ref pos, out segStart, out segLen))
            if (SegIn4(s, segStart, segLen, "wechat files", "xwechat_files", "wxwork", "tencent files")) {
                hasStd = true; afterRootPos = pos; return true;
            }
        hasStd = false; afterRootPos = -1;
        return IsInsideMockOrDiscoveredChatRoots(rootTarget);
    }
    private static bool EndsWithChatDbSuffixTrimmed(string s) {
        int end = s.Length - 1;
        while (end >= 0 && s[end] <= ' ') end--;
        if (end < 3) return false;
        char last = AsciiFast.ToLower(s[end]);
        return (last == 'b' || last == 'l' || last == 'm' || last == 'x') && IsChatDbFileNameRange(s, 0, end + 1);
    }
    private static bool IsChatDbFileNameRange(string s, int start, int len) {
        return len >= 3 && (AsciiFast.EndsWithRange(s, start, len, ".db") || AsciiFast.EndsWithRange(s, start, len, ".db-wal")
            || AsciiFast.EndsWithRange(s, start, len, ".db-shm") || AsciiFast.EndsWithRange(s, start, len, ".db-journal")
            || AsciiFast.EndsWithRange(s, start, len, ".idx"));
    }
    private static bool IsClassicQqMsgDbNameRange(string s, int start, int len) {
        return len >= 9 && AsciiFast.EqualsRange(s, start, "msg") && (s[start + 3] == '2' || s[start + 3] == '3')
            && AsciiFast.EqualsRange(s, start + 4, ".0.db") && (len == 9 || SegIn3(s, start + 9, len - 9, "-wal", "-shm", "-journal"));
    }
    private static bool IsInsideMockOrDiscoveredChatRoots(string fullPath) {
        ChatDataFolder[] snap = mockChatRoots;
        if (snap != null) {
            for (int i = 0; i < snap.Length; i++) if (snap[i] != null && PathGuard.IsInside(snap[i].Path, fullPath)) return true;
            return false;
        }
        string[] realSnap = cachedDiscoveredChatRoots;
        for (int i = 0; realSnap != null && i < realSnap.Length; i++) if (PathGuard.IsInside(realSnap[i], fullPath)) return true;
        return false;
    }
    private static bool MatchesSpecialFolders(string canon, bool checkAncestor, Environment.SpecialFolder[] folders) {
        for (int i = 0; i < folders.Length; i++) {
            string sp = AsciiFast.SafeGetSpecialFolder(folders[i]);
            if (sp.Length > 0 && (checkAncestor ? PathGuard.IsInside(canon, sp) : PathGuard.IsInside(sp, canon))) return true;
        }
        return false;
    }
    private static bool IsDisallowedSystemOrSelfDir(string canon) {
        if (string.IsNullOrEmpty(canon) || MatchesSpecialFolders(canon, false, DisallowedSysFolders)) return true;
        try { if (PathGuard.Overlaps(canon, AppDomain.CurrentDomain.BaseDirectory)) return true; } catch { }
        try { if (PathGuard.Overlaps(canon, Environment.GetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER"))) return true; } catch { }
        return false;
    }
    private static bool IsUserPersonalRootOrAncestor(string path) {
        string canon = PathGuard.Canonical(path);
        return canon.Length == 0 || MatchesSpecialFolders(canon, true, PersonalRootFolders);
    }
    private static bool HasWeChatRootSignature(string baseDir, string allUsersDir) {
        try {
            string configData = Path.Combine(allUsersDir, "config", "config.data");
            if (File.Exists(configData) && !PathGuard.HasAnyReparseComponent(configData)) return true;
            DirectoryInfo[] children = SafeSubDirs(baseDir);
            for (int i = 0, lim = Math.Min(children.Length, MaxAccountDirsPerRoot); i < lim; i++) {
                DirectoryInfo ch = children[i];
                if ((ch.Attributes & FileAttributes.ReparsePoint) == 0 && AsciiFast.StartsWith(ch.Name, "wxid_")
                    && (DirClean(Path.Combine(ch.FullName, "Msg")) || DirClean(Path.Combine(ch.FullName, "FileStorage")))) return true;
            }
        } catch { }
        return false;
    }
    private static ChatDataFolder[] NormalizeMockFolders(ChatDataFolder[] raw) {
        List<ChatDataFolder> list = new List<ChatDataFolder>(raw.Length);
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < raw.Length; i++) {
            ChatDataFolder item = raw[i];
            string canon = (item == null || string.IsNullOrEmpty(item.Path)) ? "" : PathGuard.Canonical(item.Path);
            try { if (!DirClean(canon) || !seen.Add(canon)) continue; } catch { continue; }
            string kind = string.IsNullOrEmpty(item.Kind) ? InferKindFromPath(canon) : item.Kind, kLow = kind.ToLowerInvariant();
            string app = !string.IsNullOrEmpty(item.AppName) ? item.AppName : (kLow == "wxwork" ? "企业微信" : (kLow == "qq" ? "QQ" : "微信"));
            list.Add(new ChatDataFolder { AppName = app, Kind = kind, Path = canon });
        }
        return list.ToArray();
    }
    private static string InferKindFromPath(string path) {
        string leaf = GetLeafName(path);
        if (AsciiFast.Equals(leaf, "xwechat_files")) return "xwechat";
        if (AsciiFast.Equals(leaf, "wxwork")) return "wxwork";
        if (AsciiFast.Equals(leaf, "tencent files")) return "qq";
        return AsciiFast.Contains(path, "xwechat") ? "xwechat" : (AsciiFast.Contains(path, "wxwork") ? "wxwork"
            : ((AsciiFast.Contains(path, "tencent files") || AsciiFast.Contains(path, "\\qq")) ? "qq" : "wechat"));
    }
    private static void TryProbeWeChatIniFile(List<ChatDataFolder> list, HashSet<string> seen,
        string anchor, string iniPath, string myDocs, string defKind) {
        try {
            if (string.IsNullOrEmpty(iniPath) || PathGuard.HasAnyReparseComponent(iniPath)
                || (!string.IsNullOrEmpty(anchor) && PathGuard.HasReparseAncestor(anchor, iniPath))) return;
            FileInfo fi = new FileInfo(iniPath);
            if (!fi.Exists || (fi.Attributes & FileAttributes.ReparsePoint) != 0
                || fi.Length <= 0 || fi.Length > MaxConfigIniBytes) return;
            string parsed = ParseWeChatConfigIniContent(File.ReadAllText(iniPath, Encoding.UTF8), myDocs);
            if (parsed.Length == 0) return;
            AddChatDir(list, seen, "", parsed, "微信", AsciiFast.Equals(GetLeafName(parsed), "xwechat_files") ? "xwechat" : defKind);
            string parent = Path.GetDirectoryName(parsed) ?? "";
            if (parent.Length > 0 && !PathGuard.HasAnyReparseComponent(parent))
                ProbeChatChildren(list, seen, parent, false, false);
        } catch { }
    }
    private static bool TryResolveValidDir(string dir, string anc, bool reqFixed, HashSet<string> seen, out string canon) {
        canon = "";
        try {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return false;
            canon = PathGuard.Canonical(dir);
            if (canon.Length == 0 || IsDriveRootPath(canon) || (reqFixed && !PathGuard.IsFixedLocalDrive(canon))
                || IsDisallowedSystemOrSelfDir(canon) || seen.Contains(canon) || !DirClean(canon)) return false;
            return string.IsNullOrEmpty(anc) || !PathGuard.IsInside(anc, canon) || !PathGuard.HasReparseAncestor(anc, canon);
        } catch { return false; }
    }
    private static void AddChatDir(List<ChatDataFolder> l, HashSet<string> s, string anc, string d, string app, string k) {
        string canon;
        if (TryResolveValidDir(d, anc, true, s, out canon)) {
            s.Add(canon); l.Add(new ChatDataFolder { AppName = app, Kind = k, Path = canon });
        }
    }
    private static void AddCachePairs(List<CacheRoots.Root> l, HashSet<string> s, string anc, string dir, params string[] p) {
        for (int i = 0; i + 1 < p.Length; i += 2) {
            string canon;
            if (TryResolveValidDir(Path.Combine(dir, p[i]), anc, false, s, out canon) && !IsChatProtectedUserContent(canon)) {
                s.Add(canon); l.Add(new CacheRoots.Root { RuleId = "TMP-CHATCACHE", Directory = canon, Why = p[i + 1] });
            }
        }
    }
    private static DirectoryInfo[] SafeSubDirs(string dir) {
        try { return new DirectoryInfo(dir).GetDirectories(); } catch { return new DirectoryInfo[0]; }
    }
    private static void ProbeSubDirCachePairs(List<CacheRoots.Root> list, HashSet<string> seen,
        string root, string parentDir, bool wxWork, params string[] pairs) {
        DirectoryInfo[] subs = SafeSubDirs(parentDir);
        for (int i = 0, lim = Math.Min(subs.Length, MaxAccountDirsPerRoot); i < lim; i++) {
            DirectoryInfo sub = subs[i];
            if ((sub.Attributes & FileAttributes.ReparsePoint) != 0) continue;
            string n = sub.Name;
            if ((!wxWork && SegIn3(n, 0, n.Length, "all users", "wmpfruntime", "applet")) || (wxWork && AsciiFast.Equals(n, "cefcache")))
                continue;
            AddCachePairs(list, seen, root, sub.FullName, pairs);
            if (wxWork && object.ReferenceEquals(parentDir, root) && AsciiFast.Equals(n, "data"))
                ProbeSubDirCachePairs(list, seen, root, sub.FullName, true, pairs);
        }
    }
    private static string NormalizeFixedLocalPath(string raw) {
        string s = (raw ?? "").Trim();
        if (s.Length < 2 || s[1] != ':' || !((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z'))) return "";
        if (s.Length == 2) s += "\\";
        else if (s[2] != '\\' && s[2] != '/') return "";
        string canon = PathGuard.Canonical(s);
        return (canon.Length > 0 && PathGuard.IsFixedLocalDrive(canon)) ? canon : "";
    }
    private static bool IsDriveRootPath(string p) {
        return !string.IsNullOrEmpty(p) && p.TrimEnd('\\', '/').Length == 2 && p[1] == ':';
    }
    private static string GetLeafName(string path) {
        string trimmed = string.IsNullOrEmpty(path) ? "" : path.TrimEnd('\\', '/');
        if (trimmed.Length <= 2 && trimmed.EndsWith(":", StringComparison.Ordinal)) return "";
        try { return Path.GetFileName(trimmed) ?? ""; } catch { return ""; }
    }
}
