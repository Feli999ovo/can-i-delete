using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;

internal static class AsciiFast {
    public static readonly byte[] EmptyBytes = new byte[0];
    public static char ToLower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }
    public static bool IsHexRange(string s, int start, int len) {
        for (int i = start, end = start + len; i < end; i++) {
            char c = s[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }
    public static bool EqualsRange(string s, int start, string lowerLiteral) {
        for (int i = 0; i < lowerLiteral.Length; i++) if (ToLower(s[start + i]) != lowerLiteral[i]) return false;
        return true;
    }
    public static bool SegEquals(string s, int st, int len, string low) { return len == low.Length && EqualsRange(s, st, low); }
    public static bool Equals(string s, string low) { return s != null && s.Length == low.Length && EqualsRange(s, 0, low); }
    public static bool StartsWith(string s, string low) { return s != null && s.Length >= low.Length && EqualsRange(s, 0, low); }
    public static bool EndsWithRange(string s, int st, int len, string low) {
        return len >= low.Length && EqualsRange(s, st + len - low.Length, low);
    }
    public static bool ContainsRange(string s, int st, int len, string low) {
        int pLen = low.Length;
        if (s == null || pLen == 0 || len < pLen) return false;
        char f0 = ToLower(low[0]);
        for (int i = st, last = st + len - pLen; i <= last; i++) {
            if (ToLower(s[i]) != f0) continue;
            bool ok = true;
            for (int k = 1; k < pLen; k++) if (ToLower(s[i + k]) != ToLower(low[k])) { ok = false; break; }
            if (ok) return true;
        }
        return false;
    }
    public static bool Contains(string s, string low) {
        return !string.IsNullOrEmpty(s) && !string.IsNullOrEmpty(low)
            && (low[0] >= 128 ? s.IndexOf(low, StringComparison.Ordinal) >= 0 : ContainsRange(s, 0, s.Length, low));
    }
    public static bool SamePrefixIgnoreCase(string a, string b, int len) {
        return string.CompareOrdinal(a, 0, b, 0, len) == 0
            || string.Compare(a, 0, b, 0, len, StringComparison.OrdinalIgnoreCase) == 0;
    }
    public static int HashRangeLower(string s, int start, int len) {
        uint h = 2166136261u;
        for (int i = start, end = start + len; i < end; i++) h = (h ^ ToLower(s[i])) * 16777619u;
        return (int)(h ^ (h >> 12));
    }
    public static int HashPrefix(string s, int len, int stepThreshold, int shift) {
        uint h = 2166136261u;
        for (int i = 0, step = len > stepThreshold ? 2 : 1; i < len; i += step) h = (h ^ ToLower(s[i])) * 16777619u;
        h ^= (uint)len;
        return (int)(h ^ (h >> shift));
    }
    public static int LastSep(string s, int fromIdx) {
        for (int i = fromIdx; i >= 0; i--) if (s[i] == '\\' || s[i] == '/') return i;
        return -1;
    }
    public static bool NextSegment(string s, int limit, ref int pos, out int segStart, out int segLen) {
        while (pos < limit && (s[pos] == '\\' || s[pos] == '/')) pos++;
        if (pos >= limit) { segStart = 0; segLen = 0; return false; }
        segStart = pos;
        while (pos < limit && s[pos] != '\\' && s[pos] != '/') pos++;
        segLen = pos - segStart;
        return true;
    }
    public static bool IsOfficeDraftPrefix(string name) {
        int len = name == null ? 0 : name.Length;
        if (len < 2 || name[0] != '~') return false;
        char c1 = ToLower(name[1]), c2 = len >= 3 ? ToLower(name[2]) : '\0';
        return name[1] == '$' || (len >= 3 && ((c1 == 'd' && c2 == 'f') || (c1 == 'w' && c2 == 'r')));
    }
    public static string SafeGetSpecialFolder(Environment.SpecialFolder folder) {
        try { return PathGuard.Canonical(Environment.GetFolderPath(folder)); } catch { return ""; }
    }
    public static HashSet<string> CsvSet(string csv) {
        return new HashSet<string>(csv.Split(','), StringComparer.OrdinalIgnoreCase);
    }
}
public class Evidence {
    public string Risk = "需复核", App = "未知软件或系统服务", Reason = "", Consequence = "";
    public string DenyReason = "规则层不授予删除授权", RuleId = "", Scope = "", Excludes = "", EvidenceDetail = "";
    public bool Locked = false, LockedCleanableCache = false, PolicyEligible = false, RootBound = false, ContentVerified = false;
    public int MinAgeHours = 0;
    public EvidenceKind EvidenceKind = EvidenceKind.None;
    internal Evidence Clone() {
        return new Evidence {
            Risk = Risk, App = App, Reason = Reason, Consequence = Consequence, Locked = Locked,
            LockedCleanableCache = LockedCleanableCache, PolicyEligible = PolicyEligible, DenyReason = DenyReason,
            RuleId = RuleId, Scope = Scope, Excludes = Excludes, RootBound = RootBound, MinAgeHours = MinAgeHours,
            EvidenceKind = EvidenceKind, EvidenceDetail = EvidenceDetail, ContentVerified = ContentVerified
        };
    }
}
public static class EvidenceRules {
    public const string RiskSafe = "安全", RiskReview = "需复核", RiskKeep = "保留";
    private enum RuleFastKind : byte {
        RegexFallback = 0, KeepSystem = 1, KeepMsiCache = 2, KeepLock = 3, KeepChatDb = 4,
        UserDoc = 5, UserConfig = 6, UserScript = 7, PkgNameOnly = 8, ShaderNameOnly = 9,
        CrashDumpNameOnly = 10, ReviewInstallerLog = 11, ReviewOfficeDraft = 12,
        ReviewChatTemp = 13, ReviewPartialDl = 14, ReviewVscodeUpd = 15, SysTempNameOnly = 16
    }
    private const byte GuardNone = 0, GuardBrowser = 1, GuardChat = 2, GuardApp = 3, GuardWinUpdate = 4;
    private const RegexOptions RxOpts = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private sealed class Rule {
        public int Index, MinAgeHours;
        public ulong Bit;
        public string Id, Pattern, DirHint1, DirHint2, Risk, App, Reason, Consequence, Scope = "", Excludes = "";
        public volatile Regex Compiled;
        public bool NameOnly, CanConfirmByDir, RootBound;
        public RuleFastKind FastKind;
        public byte GuardKind;
        public EvidenceKind Evidence = EvidenceKind.None;
    }
    private struct ExtBucket { public string Ext; public RuleFastKind Kind; }
    private struct DirEvalSlot {
        public string SamplePath;
        public int DirLen, Epoch;
        public ulong CandidatePathMask, ConfirmedPathMask;
        public bool WinUpdateDataStoreInDir;
    }
    private struct EvalMemoSlot { public string Name, FullPath; public int DaysUnused, Epoch; public Evidence Cached; }
    private static readonly string[] SimpleDirHints = {
        "go-build", "go-build", null, "cachedextensionvsixs", "cachedextensionvsixs", null,
        "explorer", "explorer", "\\thumbcache_1.db", "softwaredistribution", "softwaredistribution", "\\a.cab",
        "reportarchive", "wer", "\\a.wer", "nuget", "nuget", "\\a.nupkg",
        @"uv[\\/]", "uv", "\\a.whl", @"sns[\\/]", "sns", "\\a.jpg", @"pip[\\/]", "pip", null,
        "cache2", "cache2", "\\0123456789abcdef0123456789abcdef01234567",
        "startupcache", "startupcache", "\\a.bin", "cacheddata", "cacheddata", null,
        "squirreltemp", "temp", "\\a.tmp", @"temp[\\/]", "temp", "\\a.log",
        "yarn", "cache", "\\a.tgz", "pnpm", "cache", "\\a.tgz",
        "d3dscache", "cache", "\\abcdef01.val", "dxcache", "cache", "\\abcdef01.val", "cache_data", "cache", null
    };
    private static readonly string[] ChatSubKeywords = { "applet", "wmpfruntime", "xplugin", "xweb", "nt_temp" };
    private static readonly string[] OtherDirKeywords = { "temp", "explorer", "go-build", "nuget", "wer", "softwaredistribution" };
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private static readonly Regex[] flatRx = new Regex[11];
    private static readonly string DynamicWinDir = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.Windows);
    private static readonly string DynamicWinInstallerDir = DynamicWinDir.Length > 0 ? Path.Combine(DynamicWinDir, "Installer") : "";
    private static readonly string DynamicWinSoftDistDir = DynamicWinDir.Length > 0 ? Path.Combine(DynamicWinDir, "SoftwareDistribution") : "";
    private static readonly string[] DynamicWinSystemDirs = InitDynamicWinSystemDirs(DynamicWinDir);
    private static readonly ExtBucket[] ExtTable = BuildExtTable();
    private static readonly ulong[] FastBits = new ulong[17], SpecFlatBits = new ulong[16];
    private static ulong AllPathRulesMask, CachePathRulesMask, SysTempLogPathBit;
    private static readonly Rule[] All = BuildRules();
    private static readonly int[] Debruijn64 = BuildDebruijn64();
    [ThreadStatic] private static EvalMemoSlot[] tlsEvalMemo;
    [ThreadStatic] private static DirEvalSlot[] tlsDirSlots;
    [ThreadStatic] private static string tlsLastDirSample;
    [ThreadStatic] private static int tlsLastDirLen, tlsLastDirEpoch;
    [ThreadStatic] private static DirEvalSlot tlsLastDirSlot;
    private static int[] BuildDebruijn64() {
        int[] table = new int[64];
        ulong debruijn = 0x03F79D71B4CB0A89UL;
        for (int i = 0; i < 64; i++) table[((debruijn << i) >> 58) & 63] = i;
        return table;
    }
    private static int TrailingZeroCount64(ulong v) {
        return Debruijn64[(int)((((v & (0UL - v)) * 0x03F79D71B4CB0A89UL) >> 58) & 63UL)];
    }
    private static ExtBucket[] BuildExtTable() {
        ExtBucket[] table = new ExtBucket[256];
        AddExts(table, RuleFastKind.KeepLock, "lock,lck,lockfile");
        AddExts(table, RuleFastKind.UserDoc, "docx,doc,xlsx,xls,pptx,ppt,pdf,zip,rar,7z,psd,ai,txt,md,csv,rtf,odt,ods,odp,vsdx,vsd,dwg,sketch,fig,key,numbers,pages");
        AddExts(table, RuleFastKind.UserConfig, "xml,json,ini,cfg,config,db,sqlite,dat,pem,pfx,crt,cer,p12,env,toml,yaml,yml");
        AddExts(table, RuleFastKind.UserScript, "ps1,bat,cmd,sh,py,js,rb,pl,vbs,reg,lnk,url,exe,msi,dll");
        AddExts(table, RuleFastKind.PkgNameOnly, "whl,nupkg,tgz");
        AddExts(table, RuleFastKind.ShaderNameOnly, "val,idx,dxbc,nvph,parc");
        AddExts(table, RuleFastKind.CrashDumpNameOnly, "dmp");
        AddExts(table, RuleFastKind.ReviewInstallerLog, "log");
        AddExts(table, RuleFastKind.ReviewPartialDl, "crdownload,part,download");
        AddExts(table, RuleFastKind.SysTempNameOnly, "tmp,temp");
        return table;
    }
    private static void AddExts(ExtBucket[] table, RuleFastKind kind, string csv) {
        string[] exts = csv.Split(',');
        for (int i = 0; i < exts.Length; i++) {
            string e = exts[i];
            int slot = AsciiFast.HashRangeLower(e, 0, e.Length) & 255;
            while (table[slot].Ext != null && !string.Equals(table[slot].Ext, e, StringComparison.OrdinalIgnoreCase))
                slot = (slot + 1) & 255;
            if (table[slot].Ext == null) table[slot] = new ExtBucket { Ext = e, Kind = kind };
        }
    }
    private static RuleFastKind LookupExtKind(string name, int start, int len) {
        if (len <= 0 || len > 12) return RuleFastKind.RegexFallback;
        ExtBucket[] table = ExtTable;
        int slot = AsciiFast.HashRangeLower(name, start, len) & 255;
        while (table[slot].Ext != null) {
            if (table[slot].Ext.Length == len && AsciiFast.EqualsRange(name, start, table[slot].Ext)) return table[slot].Kind;
            slot = (slot + 1) & 255;
        }
        return RuleFastKind.RegexFallback;
    }
    private static string[] InitDynamicWinSystemDirs(string winDir) {
        if (string.IsNullOrEmpty(winDir)) return new string[0];
        string[] subs = { "System32", "SysWOW64", "SysArm32", "SysNative", "WinSxS", "System", "Boot",
            "servicing", "SystemApps", "SystemResources", "SoftwareDistribution\\DataStore" };
        string[] res = new string[subs.Length];
        for (int i = 0; i < subs.Length; i++) res[i] = Path.Combine(winDir, subs[i]);
        return res;
    }
    private static void AddBuiltin(List<Rule> list, string id, bool nameOnly, RuleFastKind fast, string risk,
        string app, string reason, string consequence, string scope, string excludes, string pattern) {
        list.Add(new Rule {
            Id = id, NameOnly = nameOnly, FastKind = fast, Risk = risk, App = app,
            Reason = reason, Consequence = consequence, Scope = scope, Excludes = excludes, Pattern = pattern
        });
    }
    private static void AddReviewRule(List<Rule> list, string id, RuleFastKind fast,
        string app, string reason, string conseq, string pat) {
        AddBuiltin(list, id, true, fast, RiskReview, app, reason, conseq, "无（仅命名）", "命名类规则不参与授权", pat);
    }
    private static Rule[] BuildRules() {
        List<Rule> list = new List<Rule>();
        AddBuiltin(list, "KEEP-SYSTEM", false, RuleFastKind.KeepSystem, RiskKeep, "Windows 操作系统", "系统核心组件目录",
            "严禁删除。删除可能导致系统服务损坏、无法开机。", "完整路径命中系统核心目录或系统根文件", "无（无条件保留）",
            @"system32|syswow64|sysarm32|sysnative|winsxs|(^|[\\/])windows[\\/](system|boot|servicing|systemapps|systemresources)([\\/]|$)|(^|[\\/])softwaredistribution[\\/]datastore([\\/]|$)|^[a-z]:[\\/](boot|recovery|system volume information)([\\/]|$)|^[a-z]:[\\/](hiberfil\.sys|pagefile\.sys|swapfile\.sys|bootmgr|bootnxt)$");
        AddBuiltin(list, "KEEP-MSICACHE", false, RuleFastKind.KeepMsiCache, RiskKeep, "Windows Installer",
            "Windows Installer 维护缓存（微软 KB2667628）", "不建议手动删除。缺失后对应软件可能无法修复、更新或卸载。",
            "%WINDIR%\\Installer 下的 .msi / .msp / .mst 及 $PatchCache$", "无（无条件保留）", @"(^|[\\/])windows[\\/]installer[\\/](?:.+\.(msi|msp|mst)|\$patchcache\$(?:[\\/].*)?)$");
        AddBuiltin(list, "KEEP-LOCK", true, RuleFastKind.KeepLock, RiskKeep, "系统或软件互斥锁", "进程运行锁文件",
            "严禁删除。它代表某个程序正在运行，删除会引发冲突。", "文件名为 *.lock / *.lck / *.lockfile / SingletonLock / LOCK", "无（无条件保留）", @"\.(lock|lck|lockfile)$|^singletonlock$|^lock$");
        AddBuiltin(list, "KEEP-CHATDB", false, RuleFastKind.KeepChatDb, RiskKeep, "微信 / QQ 聊天数据库", "聊天记录核心数据库",
            "严禁删除。删除会导致本地聊天记录永久丢失。", "微信、企业微信或 QQ 账号 Msg / db_storage / nt_msg / nt_db / nt_data 聊天记录核心数据库", "无（无条件保留）", "");
        AppendRegistryStage(list, RuleMatchStage.BeforeUserDoc);
        AddBuiltin(list, "USER-DOC", true, RuleFastKind.UserDoc, RiskReview, "用户个人文档或压缩包", "文档或压缩包类型，可能是尚未归档的原件",
            "请先确认。它可能是你从聊天或邮件里直接打开、尚未另存的原件。", "扩展名命中文档类", "任何位置都不授权自动清理",
            @"\.(docx|doc|xlsx|xls|pptx|ppt|pdf|zip|rar|7z|psd|ai|txt|md|csv|rtf|odt|ods|odp|vsdx|vsd|dwg|sketch|fig|key|numbers|pages)$");
        AppendRegistryStage(list, RuleMatchStage.BeforeUserConfig);
        AddBuiltin(list, "USER-CONFIG", true, RuleFastKind.UserConfig, RiskReview, "软件配置或数据文件", "配置或凭据类文件，无法确认是否仍在使用",
            "请先确认。删除可能导致某个软件丢失设置或凭据。", "扩展名命中配置/凭据类", "任何位置都不授权自动清理", @"\.(xml|json|ini|cfg|config|db|sqlite|dat|key|pem|pfx|crt|cer|p12|env|toml|yaml|yml)$");
        AddBuiltin(list, "USER-SCRIPT", true, RuleFastKind.UserScript, RiskReview, "可执行文件或脚本", "可执行内容，来源与用途无法从名字确定",
            "请先确认。随意运行过的脚本/程序删前需确认其来源。", "扩展名命中可执行/脚本", "任何位置都不授权自动清理", @"\.(ps1|bat|cmd|sh|py|js|rb|pl|vbs|reg|lnk|url|exe|msi|dll)$");
        AppendRegistryStage(list, RuleMatchStage.StandardCache);
        const string revApp = "可能有（基于文件名推测）";
        AddReviewRule(list, "REVIEW-INSTALLERLOG", RuleFastKind.ReviewInstallerLog, revApp, "名字像安装日志，但日志内容无法证明它由安装程序生成", "无法证明可删。仅凭名字不足以授权自动清理。", @"installer.*\.log$|^setup.*\.log$");
        AddReviewRule(list, "REVIEW-OFFICEDRAFT", RuleFastKind.ReviewOfficeDraft, revApp, "名字像 Office 临时副本，但这类文件内容是程序私有的，无法校验", "无法证明可删。请先确认对应文档已保存。", @"^~\$|^~df|^~wr");
        AddReviewRule(list, "REVIEW-CHATTEMP", RuleFastKind.ReviewChatTemp, revApp, "名字像聊天软件临时文件，但内容无固定格式可核对", "无法证明可删。仅凭名字不足以授权自动清理。", @"wechat.*temp|wxwork.*temp|filestorage.*temp|dingtalk");
        AddReviewRule(list, "REVIEW-PARTIALDL", RuleFastKind.ReviewPartialDl, revApp, "名字像未完成的下载，但残片内容无固定格式可核对", "无法证明可删。请先确认下载确实已中断。", @"\.crdownload$|\.part$|\.download$");
        AddReviewRule(list, "REVIEW-VSCODEUPD", RuleFastKind.ReviewVscodeUpd, "可能是 Visual Studio Code（基于文件名推测）", "名字像编辑器更新包，但无法确认更新是否已完成", "若已完成更新可手工清理；自动清理不处理它。", @"vscode-update|code.*update");
        AppendRegistryStage(list, RuleMatchStage.AfterNamedReviews);
        for (int i = 0; i < list.Count; i++) { list[i].Index = i; list[i].Bit = 1UL << i; ConfigureRuleMetadata(list[i]); }
        return list.ToArray();
    }

    private static void ConfigureRuleMetadata(Rule r) {
        ulong bit = r.Bit;
        r.GuardKind = r.Id == "TMP-BROWSERCACHE" ? GuardBrowser : (r.Id == "TMP-APPCACHE" ? GuardApp
            : (r.Id == "TMP-CHATCACHE" ? GuardChat : (r.Id == "TMP-WINUPDATE" ? GuardWinUpdate : GuardNone)));
        if (r.GuardKind != GuardNone || r.Id == "TMP-THUMBCACHE" || r.Id == "TMP-SHADERCACHE" || r.Id == "TMP-WER") {
            CacheRuleSpec sp = CacheRuleRegistry.Find(r.Id);
            if (sp != null && sp.Order >= 0 && sp.Order < SpecFlatBits.Length) SpecFlatBits[sp.Order] |= bit;
        }
        if (r.NameOnly) {
            if (r.FastKind == RuleFastKind.RegexFallback) {
                if (r.Id == "TMP-PKGCACHE" && r.Pattern == @"_cacache|npm-cache|yarn-|pnpm-|^[0-9a-fA-F]{124}$|\.(whl|nupkg|tgz)$") r.FastKind = RuleFastKind.PkgNameOnly;
                else if (r.Id == "TMP-SHADERCACHE" && r.Pattern == @"\.(val|idx|dxbc|nvph|parc)$") r.FastKind = RuleFastKind.ShaderNameOnly;
                else if (r.Id == "TMP-CRASHDUMP" && r.Pattern == @"^crashdumps$|\.dmp$") r.FastKind = RuleFastKind.CrashDumpNameOnly;
                else if (r.Id == "TMP-SYSTEMP" && r.Pattern == @"^(?!~\$|~df|~wr).+\.(tmp|temp)$") r.FastKind = RuleFastKind.SysTempNameOnly;
            }
            if (r.FastKind != RuleFastKind.RegexFallback) FastBits[(int)r.FastKind] |= bit;
            return;
        }
        AllPathRulesMask |= bit;
        if (r.FastKind != RuleFastKind.RegexFallback) { FastBits[(int)r.FastKind] |= bit; return; }
        CachePathRulesMask |= bit;
        string pat = r.Pattern ?? "";
        if (!pat.Contains("(?!") && (pat.EndsWith(@"[\\/].+$", StringComparison.Ordinal) || pat.EndsWith(@"[\\/][^\\/]+$", StringComparison.Ordinal)))
            r.CanConfirmByDir = true;
        for (int i = 0; i < SimpleDirHints.Length; i += 3)
            if (AsciiFast.Contains(pat, SimpleDirHints[i])) {
                r.DirHint1 = SimpleDirHints[i + 1]; r.DirHint2 = SimpleDirHints[i + 2];
                if (r.DirHint2 == "\\a.log") SysTempLogPathBit = bit;
                return;
            }
    }

    private static void AppendRegistryStage(List<Rule> list, RuleMatchStage stage) {
        CacheRuleSpec[] specs = CacheRuleRegistry.All;
        for (int i = 0; i < specs.Length; i++) {
            CacheRuleSpec s = specs[i];
            for (int k = 0; s.MatchPatterns != null && k < s.MatchPatterns.Length; k++) {
                RuleMatchPattern mp = s.MatchPatterns[k];
                if (mp.Stage != stage) continue;
                list.Add(new Rule {
                    Id = s.Id, Pattern = mp.Pattern, NameOnly = mp.NameOnly, Risk = RiskSafe, App = mp.App,
                    Reason = mp.Reason, Consequence = mp.Consequence, Evidence = mp.Evidence, RootBound = s.RootBound,
                    MinAgeHours = mp.MinAgeHours >= 0 ? mp.MinAgeHours : s.MinAgeHours, Scope = mp.Scope, Excludes = mp.Excludes
                });
            }
        }
    }

    private static Regex GetCompiled(Rule r) {
        Regex c = r.Compiled;
        if (c != null || string.IsNullOrEmpty(r.Pattern)) return c;
        try { return r.Compiled = new Regex(r.Pattern, RxOpts, RegexTimeout); } catch { return null; }
    }
    private static bool MatchFlatRx(int slot, string pattern, string input, bool failClosed = false) {
        Regex r = flatRx[slot];
        if (r == null) {
            Interlocked.CompareExchange(ref flatRx[slot], new Regex(pattern, RxOpts, RegexTimeout), null);
            r = flatRx[slot];
        }
        return SafeIsMatch(r, input, failClosed);
    }

    private static int HashEvalMemoFast(string name, string fullPath, int daysUnused) {
        int pLen = fullPath.Length, nLen = name.Length;
        int h = (pLen * 397) ^ (nLen * 31) ^ daysUnused ^ (fullPath[pLen - 1] << 7) ^ (fullPath[pLen >> 1] << 2);
        if (nLen > 0) h ^= (name[0] << 4) ^ name[nLen - 1];
        return h ^ (h >> 6);
    }
    private static Evidence SaveMemo(EvalMemoSlot[] slots, int idx, string name, string path, int days, int epoch, Evidence ev) {
        if (slots != null)
            slots[idx] = new EvalMemoSlot { Name = name, FullPath = path, DaysUnused = days, Epoch = epoch, Cached = ev.Clone() };
        return ev;
    }
    private static Evidence MakeFailClosedEvidence(Rule r, string risk, string suffix) {
        return new Evidence {
            RuleId = r.Id, Risk = risk, App = r.App, Reason = r.Reason + suffix, Consequence = r.Consequence,
            Scope = r.Scope, Excludes = r.Excludes, PolicyEligible = false, DenyReason = "规则层不授予删除授权"
        };
    }

    private static bool IsGuardBlocked(byte guard, string name, string evalPath,
        ref byte br, ref byte chat, ref byte app, ref byte wu) {
        if (guard == GuardChat) {
            if (chat == 0) chat = ChatStorageLocator.IsChatProtectedUserContent(evalPath) ? (byte)2 : (byte)1;
            if (chat == 2) return true;
            guard = GuardBrowser;
        }
        if (guard == GuardBrowser) {
            if (br == 0) br = CacheRoots.IsBrowserProtectedPath(name, evalPath) ? (byte)2 : (byte)1;
            return br == 2;
        }
        if (guard == GuardApp) {
            if (app == 0) app = CacheRoots.IsAppProtectedPath(name, evalPath) ? (byte)2 : (byte)1;
            return app == 2;
        }
        if (guard == GuardWinUpdate) {
            if (wu == 0) wu = MatchFlatRx(10, @"[\\/]datastore([\\/]|$)", evalPath, true) ? (byte)2 : (byte)1;
            return wu == 2;
        }
        return false;
    }
    public static Evidence Evaluate(string name, string fullPath, int daysUnused) {
        if (name == null) name = "";
        if (fullPath == null) fullPath = "";
        bool cleanNl = fullPath.IndexOf('\n') < 0 && name.IndexOf('\n') < 0;
        bool memoEligible = fullPath.Length > 3 && fullPath.IndexOf('~') < 0 && cleanNl;
        int memoEpoch = 0, memoIdx = 0;
        EvalMemoSlot[] memoSlots = null;
        if (memoEligible) {
            memoEpoch = (CacheRuleRegistry.CurrentRefreshEpoch << 16)
                ^ (CacheRoots.CurrentInjectedGeneration << 4) ^ (CacheRuleRegistry.PeekExistingGeneration & 15);
            memoSlots = tlsEvalMemo ?? (tlsEvalMemo = new EvalMemoSlot[64]);
            memoIdx = HashEvalMemoFast(name, fullPath, daysUnused) & 63;
            EvalMemoSlot ms = memoSlots[memoIdx];
            if (ms.Cached != null && ms.Epoch == memoEpoch && ms.DaysUnused == daysUnused
                && (object.ReferenceEquals(ms.FullPath, fullPath) || string.Equals(ms.FullPath, fullPath, StringComparison.Ordinal))
                && (object.ReferenceEquals(ms.Name, name) || string.Equals(ms.Name, name, StringComparison.Ordinal)))
                return ms.Cached.Clone();
        }

        Evidence ev = new Evidence();
        string evalPath = PathGuard.NormalizeDevicePath(fullPath, true);
        int evalLen = evalPath.Length, lastSep = AsciiFast.LastSep(evalPath, evalLen - 1);
        int nameLen = name.Length, dot = nameLen > 0 ? name.LastIndexOf('.') : -1;
        RuleFastKind extKind = (dot >= 0 && dot + 1 < nameLen)
            ? LookupExtKind(name, dot + 1, nameLen - dot - 1) : RuleFastKind.RegexFallback;

        ulong candidateNameMask = 0UL;
        if (extKind == RuleFastKind.ReviewInstallerLog) {
            if (AsciiFast.StartsWith(name, "setup") || AsciiFast.Contains(name, "installer"))
                candidateNameMask |= FastBits[(int)extKind];
        } else if (extKind == RuleFastKind.SysTempNameOnly) {
            if (dot >= 1 && !AsciiFast.IsOfficeDraftPrefix(name)) candidateNameMask |= FastBits[(int)extKind];
        } else if (extKind != RuleFastKind.RegexFallback) {
            candidateNameMask |= FastBits[(int)extKind];
        }
        if (nameLen >= 2) {
            if (AsciiFast.IsOfficeDraftPrefix(name)) candidateNameMask |= FastBits[(int)RuleFastKind.ReviewOfficeDraft];
            else if (AsciiFast.Equals(name, "lock") || AsciiFast.Equals(name, "singletonlock")) candidateNameMask |= FastBits[(int)RuleFastKind.KeepLock];
            else if (AsciiFast.Equals(name, "crashdumps")) candidateNameMask |= FastBits[(int)RuleFastKind.CrashDumpNameOnly];
            if (nameLen >= 5) {
                if ((nameLen == 124 && AsciiFast.IsHexRange(name, 0, 124)) || MayMatchPkgNameSubstring(name))
                    candidateNameMask |= FastBits[(int)RuleFastKind.PkgNameOnly];
                if (AsciiFast.Contains(name, "temp") || AsciiFast.Contains(name, "dingtalk"))
                    candidateNameMask |= FastBits[(int)RuleFastKind.ReviewChatTemp];
                if (AsciiFast.Contains(name, "update")) candidateNameMask |= FastBits[(int)RuleFastKind.ReviewVscodeUpd];
            }
        }

        ulong candidatePathMask, confirmedPathMask;
        bool hasDirWinUpdateDataStore = false, dirWinUpdateChecked = false;
        if (lastSep > 2 && evalLen > lastSep + 1) {
            DirEvalSlot slot = GetOrPopulateDirSlot(evalPath, lastSep);
            candidatePathMask = slot.CandidatePathMask;
            confirmedPathMask = slot.ConfirmedPathMask;
            hasDirWinUpdateDataStore = slot.WinUpdateDataStoreInDir;
            dirWinUpdateChecked = true;
            int leafStart = lastSep + 1, leafLen = evalLen - leafStart;
            if ((candidatePathMask & SysTempLogPathBit) != 0UL && extKind != RuleFastKind.ReviewInstallerLog
                && !(leafLen >= 5 && AsciiFast.EqualsRange(evalPath, evalLen - 4, ".etl")))
                candidatePathMask &= ~SysTempLogPathBit;
            if ((confirmedPathMask & FastBits[(int)RuleFastKind.KeepSystem]) == 0 && leafLen >= 6
                && (AsciiFast.ContainsRange(evalPath, leafStart, leafLen, "sys") || AsciiFast.ContainsRange(evalPath, leafStart, leafLen, "winsxs")))
                candidatePathMask |= FastBits[(int)RuleFastKind.KeepSystem];
            if (MayEndWithChatDbChar(evalPath, evalLen)
                || (!object.ReferenceEquals(evalPath, fullPath) && MayEndWithChatDbChar(fullPath, fullPath.Length)))
                candidatePathMask |= FastBits[(int)RuleFastKind.KeepChatDb];
        } else {
            candidatePathMask = AllPathRulesMask;
            confirmedPathMask = 0UL;
        }

        bool rootChecked = false, inRootCached = false;
        string rootRuleCached = "", rootWhyCached = "";
        ulong flatCandidateMask = 0UL;
        if (CacheRoots.HasInjectedForTest && evalLen > 0) {
            inRootCached = CacheRoots.Match(evalPath, out rootRuleCached, out rootWhyCached);
            rootChecked = true;
            CacheRuleSpec rs = inRootCached ? CacheRuleRegistry.Find(rootRuleCached) : null;
            if (rs != null && rs.Order >= 0 && rs.Order < SpecFlatBits.Length) flatCandidateMask = SpecFlatBits[rs.Order];
        }

        ulong activeMask = candidatePathMask | candidateNameMask | flatCandidateMask;
        byte br = 0, chat = 0, app = 0, wu = dirWinUpdateChecked && hasDirWinUpdateDataStore ? (byte)2 : (byte)0;
        while (activeMask != 0UL) {
            int idx = TrailingZeroCount64(activeMask);
            ulong bit = 1UL << idx;
            activeMask &= ~bit;
            Rule r = All[idx];
            if (r.GuardKind != GuardNone
                && IsGuardBlocked(r.GuardKind, name, evalPath, ref br, ref chat, ref app, ref wu)) continue;
            bool hit = false;
            if ((confirmedPathMask & bit) != 0UL) {
                hit = true;
            } else {
                switch (r.FastKind) {
                    case RuleFastKind.KeepLock: case RuleFastKind.UserDoc: case RuleFastKind.UserConfig:
                    case RuleFastKind.UserScript: case RuleFastKind.ShaderNameOnly: case RuleFastKind.CrashDumpNameOnly:
                    case RuleFastKind.ReviewInstallerLog: case RuleFastKind.ReviewOfficeDraft:
                    case RuleFastKind.ReviewPartialDl: case RuleFastKind.SysTempNameOnly:
                        hit = (candidateNameMask & bit) != 0UL && cleanNl && evalPath.IndexOf('\n') < 0;
                        break;
                    case RuleFastKind.PkgNameOnly:
                        hit = (candidateNameMask & bit) != 0UL && MatchPkgNameOnlyExact(name, extKind);
                        break;
                    case RuleFastKind.KeepChatDb:
                        hit = ChatStorageLocator.IsChatDatabasePath(evalPath)
                            || (!object.ReferenceEquals(evalPath, fullPath)
                                && !string.Equals(evalPath, fullPath, StringComparison.OrdinalIgnoreCase)
                                && ChatStorageLocator.IsChatDatabasePath(fullPath));
                        break;
                    default:
                        if (((candidatePathMask | candidateNameMask) & bit) != 0UL) {
                            string target = r.NameOnly ? name : evalPath;
                            if (!string.IsNullOrEmpty(r.Pattern)) {
                                try {
                                    Regex comp = GetCompiled(r);
                                    hit = comp != null
                                        ? comp.IsMatch(target) : Regex.IsMatch(target, r.Pattern, RxOpts, RegexTimeout);
                                } catch {
                                    if (r.Risk == RiskKeep) return MakeFailClosedEvidence(r, RiskKeep, "（规则匹配异常，保守保留）");
                                    if (r.Id.StartsWith("USER-", StringComparison.Ordinal))
                                        return MakeFailClosedEvidence(r, RiskReview, "（规则匹配异常，保守复核）");
                                    hit = false;
                                }
                            }
                            if (!hit && r.FastKind == RuleFastKind.KeepSystem) hit = IsDynamicKeepSystemPath(evalPath);
                            else if (!hit && r.FastKind == RuleFastKind.KeepMsiCache) hit = IsDynamicKeepMsiCachePath(evalPath);
                        }
                        break;
                }
            }
            if (!hit && (flatCandidateMask & bit) != 0UL) hit = MatchesFlatInjectedRootKnown(r.Id, name, evalPath);
            if (!hit) continue;

            bool isGuardedPool = r.GuardKind == GuardBrowser || r.GuardKind == GuardChat || r.GuardKind == GuardApp;
            if (isGuardedPool || r.Risk == RiskSafe) {
                if (!rootChecked) {
                    inRootCached = CacheRoots.Match(evalPath, out rootRuleCached, out rootWhyCached);
                    rootChecked = true;
                }
                if (isGuardedPool && inRootCached && rootRuleCached != r.Id
                    && (rootRuleCached == "TMP-BROWSERCACHE" || rootRuleCached == "TMP-CHATCACHE" || rootRuleCached == "TMP-APPCACHE"))
                    continue;
            }
            ev.RuleId = r.Id; ev.Risk = r.Risk; ev.App = r.App; ev.Reason = r.Reason; ev.Consequence = r.Consequence;
            ev.Scope = r.Scope; ev.Excludes = r.Excludes; ev.EvidenceKind = r.Evidence;
            ev.RootBound = r.RootBound; ev.MinAgeHours = r.MinAgeHours;
            if (r.Risk == RiskKeep) return SaveMemo(memoSlots, memoIdx, name, fullPath, daysUnused, memoEpoch, ev);
            if (r.Risk == RiskSafe) {
                int minDays = r.MinAgeHours > 0 ? Math.Max(1, r.MinAgeHours / 24) : 0;
                if (!inRootCached)
                    Downgrade(ev, r.RootBound ? "该规则要求位于指定的已知缓存根内，本文件不在其中（临时目录位置不算证据）" : "位置不在受控临时目录，也不在任何已知缓存根内");
                else if (r.RootBound && rootRuleCached != r.Id) Downgrade(ev, "所在缓存根只对规则 " + rootRuleCached + " 生效，本文件命中 " + r.Id);
                else if (minDays > 0 && daysUnused < minDays) Downgrade(ev, "临时文件修改时间未满 " + r.MinAgeHours + " 小时，可能仍在使用中");
            }
            break;
        }

        if (ev.Reason.Length == 0) {
            ev.Risk = RiskReview; ev.RuleId = "FALLBACK-UNKNOWN"; ev.App = "未能识别的软件";
            ev.Scope = "无（未命中任何规则）"; ev.Excludes = "未识别文件永不授权自动清理";
            if (daysUnused >= 3) {
                ev.Reason = "已 " + daysUnused + " 天无人写入，但无法识别其归属";
                ev.Consequence = "无法确认用途。仅凭「长期未修改」不能证明可删；请先确认它属于哪个软件、删后能否重建，再决定。";
            } else {
                string ageDesc = daysUnused <= 0 ? "今天刚被写入" : (daysUnused == 1 ? "昨天被写入" : ("最近 " + daysUnused + " 天内有写入"));
                ev.Reason = ageDesc + "，可能正被某个程序使用";
                ev.Consequence = "建议先关闭相关软件，或保留观察几天再处理。";
            }
        }
        ev.PolicyEligible = false;
        ev.DenyReason = "规则层不授予删除授权";
        return SaveMemo(memoSlots, memoIdx, name, fullPath, daysUnused, memoEpoch, ev);
    }
    private static bool ContainsAnyDirKeyword(string s, int len, string[] words) {
        for (int i = 0; i < words.Length; i++) if (AsciiFast.ContainsRange(s, 0, len, words[i])) return true;
        return false;
    }
    private static DirEvalSlot GetOrPopulateDirSlot(string evalPath, int lastSep) {
        int epoch = (CacheRuleRegistry.CurrentRefreshEpoch << 16) ^ CacheRoots.CurrentInjectedGeneration;
        if (tlsLastDirEpoch == epoch && tlsLastDirLen == lastSep && tlsLastDirSample != null
            && AsciiFast.SamePrefixIgnoreCase(evalPath, tlsLastDirSample, lastSep))
            return tlsLastDirSlot;
        DirEvalSlot[] slots = tlsDirSlots ?? (tlsDirSlots = new DirEvalSlot[4096]);
        int baseIdx = (AsciiFast.HashPrefix(evalPath, lastSep, 48, 15) & 2047) << 1;
        for (int w = 0; w < 2; w++) {
            DirEvalSlot s = slots[baseIdx + w];
            if (s.Epoch == epoch && s.DirLen == lastSep && s.SamplePath != null
                && AsciiFast.SamePrefixIgnoreCase(evalPath, s.SamplePath, lastSep)) {
                tlsLastDirSample = evalPath; tlsLastDirLen = lastSep; tlsLastDirEpoch = epoch; return tlsLastDirSlot = s;
            }
        }
        ulong cand = 0UL, conf = 0UL, keepSysBit = FastBits[(int)RuleFastKind.KeepSystem];
        bool winUpdDs = false;
        string dirStr = null, probePath = null;
        bool hasSysWord = lastSep <= 28 || AsciiFast.ContainsRange(evalPath, 0, lastSep, "sys")
            || AsciiFast.ContainsRange(evalPath, 0, lastSep, "win") || AsciiFast.ContainsRange(evalPath, 0, lastSep, "softwaredistribution")
            || (DynamicWinDir.Length > 0 && lastSep >= DynamicWinDir.Length
                && AsciiFast.SamePrefixIgnoreCase(evalPath, DynamicWinDir, DynamicWinDir.Length));
        if (hasSysWord) {
            dirStr = evalPath.Substring(0, lastSep);
            probePath = dirStr + "\\__cid_probe__";
            if (SafeIsMatch(GetCompiled(All[0]), probePath, true) || IsDynamicKeepSystemPath(probePath)) {
                cand |= keepSysBit; conf |= keepSysBit;
            } else if (lastSep <= 3 || EndsWithSegmentAsciiIgnoreCase(dirStr, "windows")
                || EndsWithSegmentAsciiIgnoreCase(dirStr, "softwaredistribution")
                || (DynamicWinDir.Length > 0 && string.Equals(dirStr, DynamicWinDir, StringComparison.OrdinalIgnoreCase))
                || (DynamicWinSoftDistDir.Length > 0
                    && string.Equals(dirStr, DynamicWinSoftDistDir, StringComparison.OrdinalIgnoreCase))) {
                cand |= keepSysBit;
            }
            if (AsciiFast.ContainsRange(evalPath, 0, lastSep, "datastore"))
                winUpdDs = MatchFlatRx(10, @"[\\/]datastore([\\/]|$)", probePath, true);
        }
        if (AsciiFast.ContainsRange(evalPath, 0, lastSep, "installer")) cand |= FastBits[(int)RuleFastKind.KeepMsiCache];
        bool hasCacheWord = AsciiFast.ContainsRange(evalPath, 0, lastSep, "cache");
        bool hasChatSubWord = ContainsAnyDirKeyword(evalPath, lastSep, ChatSubKeywords);
        if (hasCacheWord || hasChatSubWord || ContainsAnyDirKeyword(evalPath, lastSep, OtherDirKeywords)) {
            if (dirStr == null) dirStr = evalPath.Substring(0, lastSep);
            if (probePath == null) probePath = dirStr + "\\__cid_probe__";
            for (ulong rem = CachePathRulesMask; rem != 0UL; ) {
                int rIdx = TrailingZeroCount64(rem);
                ulong rBit = 1UL << rIdx;
                rem &= ~rBit;
                Rule r = All[rIdx];
                if (r.Id == "TMP-CHATCACHE" && r.DirHint1 == null) {
                    if ((hasCacheWord || hasChatSubWord) && SafeIsMatch(GetCompiled(r), dirStr + "\\__cid_probe__.jpg", false)) cand |= rBit;
                    continue;
                }
                if (r.DirHint1 != null) {
                    bool h1 = r.DirHint1 == "cache" ? hasCacheWord : (r.DirHint1 == "nuget"
                        ? (AsciiFast.ContainsRange(evalPath, 0, lastSep, "nuget") || AsciiFast.ContainsRange(evalPath, 0, lastSep, "v3-cache"))
                        : AsciiFast.ContainsRange(evalPath, 0, lastSep, r.DirHint1));
                    if (!h1) continue;
                }
                if (r.CanConfirmByDir) { if (SafeIsMatch(GetCompiled(r), probePath, false)) { cand |= rBit; conf |= rBit; } }
                else if (r.DirHint2 != null) { if (SafeIsMatch(GetCompiled(r), dirStr + r.DirHint2, false)) cand |= rBit; }
                else cand |= rBit;
            }
        }
        DirEvalSlot built = new DirEvalSlot {
            SamplePath = evalPath, DirLen = lastSep, Epoch = epoch,
            CandidatePathMask = cand, ConfirmedPathMask = conf, WinUpdateDataStoreInDir = winUpdDs
        };
        slots[baseIdx + 1] = slots[baseIdx];
        tlsLastDirSample = evalPath; tlsLastDirLen = lastSep; tlsLastDirEpoch = epoch;
        return tlsLastDirSlot = slots[baseIdx] = built;
    }
    private static bool MayEndWithChatDbChar(string s, int len) {
        if (len < 4) return false;
        char c = AsciiFast.ToLower(s[len - 1]);
        return c == 'b' || c == 'l' || c == 'm' || c == 'x' || c == ' ';
    }
    private static bool MayMatchPkgNameSubstring(string name) {
        for (int i = 0, len = name.Length; i < len; i++) {
            char c = name[i];
            if (c == '-') return AsciiFast.Contains(name, "npm-cache") || AsciiFast.Contains(name, "yarn-") || AsciiFast.Contains(name, "pnpm-");
            if (c == '_' && i + 8 <= len && AsciiFast.EqualsRange(name, i, "_cacache")) return true;
        }
        return false;
    }
    private static bool MatchPkgNameOnlyExact(string name, RuleFastKind extKind) {
        return name.IndexOf('\n') < 0 && (extKind == RuleFastKind.PkgNameOnly
            || (name.Length == 124 && AsciiFast.IsHexRange(name, 0, 124))
            || AsciiFast.Contains(name, "_cacache") || AsciiFast.Contains(name, "npm-cache")
            || AsciiFast.Contains(name, "yarn-") || AsciiFast.Contains(name, "pnpm-"));
    }
    private static bool EndsWithSegmentAsciiIgnoreCase(string dir, string lowerSeg) {
        int pos = dir.Length - lowerSeg.Length;
        return pos >= 0 && (pos == 0 || dir[pos - 1] == '\\' || dir[pos - 1] == '/') && AsciiFast.EqualsRange(dir, pos, lowerSeg);
    }
    private static bool SafeIsMatch(Regex re, string input, bool failClosedValue) {
        if (re == null || input == null) return failClosedValue;
        try { return re.IsMatch(input); } catch { return failClosedValue; }
    }
    private static bool IsDynamicKeepSystemPath(string evalPath) {
        if (string.IsNullOrEmpty(evalPath)) return false;
        for (int i = 0; i < DynamicWinSystemDirs.Length; i++)
            if (PathGuard.IsInside(DynamicWinSystemDirs[i], evalPath)) return true;
        return false;
    }
    private static bool IsDynamicKeepMsiCachePath(string evalPath) {
        int n = evalPath == null ? 0 : evalPath.Length;
        return n > 4 && DynamicWinInstallerDir.Length > 0 && PathGuard.IsInside(DynamicWinInstallerDir, evalPath)
            && (AsciiFast.Contains(evalPath, "\\$patchcache$") || AsciiFast.Contains(evalPath, "/$patchcache$")
                || AsciiFast.EndsWithRange(evalPath, 0, n, ".msi") || AsciiFast.EndsWithRange(evalPath, 0, n, ".msp")
                || AsciiFast.EndsWithRange(evalPath, 0, n, ".mst"));
    }
    private static bool MatchesFlatInjectedRootKnown(string ruleId, string name, string fullPath) {
        const string fnPat = @"^([0-9a-f]{16}_([0-9a-f]+|s)|data_[0-9]+|f_[0-9a-f]{6,8}|index|the-real-index)$";
        const string sbPat = @"[\\/](cache[\\/]cache_data|code cache|gpucache|dawncache)[\\/]";
        switch (ruleId) {
            case "TMP-BROWSERCACHE":
                return (!MatchFlatRx(0, @"[\\/]user data[\\/]", fullPath, true)
                    && (MatchFlatRx(1, fnPat, name) || MatchFlatRx(2, @"^([0-9a-f]{40}|.+\.(little|bin))$", name)))
                    || MatchFlatRx(3, sbPat, fullPath);
            case "TMP-APPCACHE": return MatchFlatRx(1, fnPat, name) || MatchFlatRx(4, @"\.vsix$", name) || MatchFlatRx(3, sbPat, fullPath);
            case "TMP-THUMBCACHE": return MatchFlatRx(5, @"^(thumbcache|iconcache)_[^\\/]*\.db$", name);
            case "TMP-SHADERCACHE": return MatchFlatRx(6, @"^(?!.*\.(?:lock|lck|lockfile)$).+\.(val|idx|bin|toc|parc|dxbc|nvph)$", name);
            case "TMP-WER": return MatchFlatRx(7, @"\.(wer|cab|dmp|mdmp|hdmp)$", name);
            case "TMP-CHATCACHE":
                return MatchFlatRx(8, @"^(?!.*\.(?:lock|lck|lockfile|db|db-wal|db-shm|db-journal|sqlite|sqlite-wal|sqlite-shm|exe|dll|sys|ini|cfg|config|key|pem|pfx|p12|cer|crt|env|kdbx|pdf|docx|doc|xlsx|xls|pptx|ppt|zip|rar|7z|psd|rtf)$)([0-9a-f]{16}_([0-9a-f]+|s)|data_[0-9]+|f_[0-9a-f]{6,8}|index|the-real-index|.+\.(wxapkg|jpg|jpeg|png|gif|webp|mp4|tmp|bin|pak|cache)|[0-9a-fA-F_-]{6,64})$", name)
                    || MatchFlatRx(3, sbPat, fullPath);
            case "TMP-WINUPDATE":
                return MatchFlatRx(9, @"^(?!.*\.(?:lock|lck|lockfile|pdf|docx|doc|xlsx|xls|pptx|ppt|psd|rtf|pfx|p12|cer|crt|key|pem|kdbx|jpg|jpeg|png|gif|bmp|webp|heic|mp4|mov|avi|mkv|sqlite|sqlite3|sqlite-wal|sqlite-shm|db|db-wal|db-shm|db-journal|edb)$).+\.(cab|esd|wim|psf|msu|cbs|exe|dll|xml|json|bin|dat)$", name);
            default: return false;
        }
    }
    public static void Downgrade(Evidence ev, string why) {
        ev.Risk = RiskReview;
        ev.Reason = why + "（原始判断：" + ev.Reason + "）";
        ev.Consequence = "证据不足，不作为自动清理建议。仅凭位置、名称、扩展名或时间不足以授权删除。";
    }
}
