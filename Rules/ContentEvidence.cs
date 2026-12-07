using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public enum EvidenceKind { None, MagicHeader, ContentAddressedHash }
public sealed class HashBudget {
    public static readonly HashBudget Unlimited = new HashBudget(-1);
    private readonly long total;
    private long remaining;
    private volatile bool denied;
    public HashBudget(long bytes) { total = bytes < 0 ? -1 : bytes; remaining = total; }
    public long Total { get { return total; } }
    public long Remaining { get { return Interlocked.Read(ref remaining); } }
    public bool IsUnlimited { get { return total < 0; } }
    public bool Exhausted { get { return !IsUnlimited && (denied || Interlocked.Read(ref remaining) < 8); } }
    public bool Denied { get { return denied; } }
    public bool TryConsume(long bytes) {
        if (IsUnlimited || bytes < 0) return IsUnlimited;
        for (long cur; ; ) {
            if ((cur = Interlocked.Read(ref remaining)) < bytes) { denied = true; return false; }
            if (Interlocked.CompareExchange(ref remaining, cur - bytes, cur) == cur) return true;
        }
    }
}
public sealed class ContentEvidence {
    public bool Verified;
    public EvidenceKind Kind = EvidenceKind.None;
    public string Detail = "未做内容校验";
    public override string ToString() { return (Verified ? "verified:" : "unverified:") + Kind + " " + Detail; }
}
public static class ContentVerifier {
    public const long MaxHashBytes = 64L * 1024 * 1024;
    public const int StructuredHeadBytes = 64, HashChunkBytes = 1024 * 1024;
    private const int DenyZipAllDoc = 1, DenyZipAllArchive = 2, DenyZipValidateOffice = 4, DenyPeMz = 8;
    private const int Deny7z = 16, DenyBasicImages = 32, DenyRichMediaAndEse = 64;
    private const int ProfileNonZipForbidden = DenyPeMz | Deny7z | DenyBasicImages;
    private const int ProfileImportantForbidden = DenyZipAllDoc | ProfileNonZipForbidden;
    private const int ProfileInstallerSandbox = DenyZipValidateOffice, ProfileSnsCache = DenyZipAllArchive | DenyPeMz | Deny7z;
    private const int ProfileChatAppletWeb = DenyZipValidateOffice | DenyPeMz | Deny7z;
    private const int ProfileWinUpdate = DenyZipValidateOffice | Deny7z | DenyBasicImages | DenyRichMediaAndEse;
    private const ulong SimpleCacheEntryMagic = 0xfcfb6d1ba7725c30UL, SimpleCacheIndexMagic = 0x656e74657220796fUL;
    private const string MsgFakeFill = "文件头全为同一填充字节，疑似伪造空壳";
    private const RegexOptions RxOpts = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private delegate ContentEvidence BytesFn(string path, byte[] head, long len);
    private delegate ContentEvidence StreamFn(string path, byte[] head, long len, Stream s);
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private static Regex Rx(string p) { return new Regex(p, RxOpts, RegexTimeout); }
    private static ushort U16(byte[] b, int o) { return BitConverter.ToUInt16(b, o); }
    private static uint U32(byte[] b, int o) { return BitConverter.ToUInt32(b, o); }
    private static ulong U64(byte[] b, int o) { return BitConverter.ToUInt64(b, o); }
    private static readonly Regex BrowserCodeCacheEntryNameRegex = Rx(@"^[0-9a-f]{16}_([0-9a-f]+|s)$");
    private static readonly Regex AppCachedDataSubdirRegex = Rx(@"[\\/](code|cursor)[\\/]cacheddata[\\/][0-9a-f]{8,64}[\\/]");
    private static readonly Regex VendorShaderSubdirRegex = Rx(@"[\\/](dxcache|dxccache|glcache|nv_cache|vkcache|shadercache)[\\/]");
    private static readonly Regex VendorShaderHexFileRegex = Rx(@"^[0-9a-fA-F_]{6,64}(\.(?!lock$)[a-z0-9]{1,6})?$");
    private static readonly Regex PipHttpSubdirRegex = Rx(@"[\\/]pip[\\/]cache[\\/](http|http-v2)[\\/]");
    private static readonly Regex NuGetCacheSubdirRegex = Rx(@"[\\/](nuget[\\/]v3-cache|v3-cache|nuget[-_a-z0-9]*)[\\/]");
    private static readonly Regex YarnPnpmCacheSubdirRegex = Rx(@"[\\/](yarn[\\/]cache|yarn-cache|pnpm-cache|pnpm[\\/]cache)[\\/]");
    private static readonly Regex GoBuildEntryRegex = Rx(@"[\\/]go-build[\\/]([0-9a-f]{2}[\\/][0-9a-f]{64}-[ad]|trim\.txt|README)$");
    private static readonly Regex ArchivePreviewTempDirRegex = Rx(@"[\\/]temp[\\/](7z[oO][^\\/]*|rar\$[^\\/]*|wz[0-9a-f]{4})[\\/]");
    private static readonly Regex TempInstallerSandboxSubdirRegex = Rx(@"[\\/]temp[\\/](is-[a-z0-9]+\.tmp|ns[a-z0-9]+\.tmp|squirreltemp|scoped_dir[0-9]+_[0-9]+|msi[0-9a-f]+\.tmp|\{[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}\}|(edge|chrome)_bits_[0-9]+_[0-9]+|(msedge|chrome)_installer[^\\/]*|pip-(unpack|ephem|req-build)-[^\\/]+|npm-[0-9]+-[0-9a-f]+|pyinstaller-[^\\/]+)[\\/]");
    private static readonly Regex ChatSnsCacheSubdirRegex = Rx(@"[\\/](sns[\\/]cache|cache[\\/]sns)([\\/]|$)");
    private static readonly Regex ChatWebOrAppletSubdirRegex = Rx(@"[\\/](applet|wmpfruntime|xplugin|xweb|radium[\\/]web[\\/]cache|cefcache|webkit_cache|nt_qq[\\/]global[\\/]nt_temp|nt_temp)([\\/]|$)");
    private static readonly Regex WinUpdateDownloadSubdirRegex = Rx(@"[\\/]softwaredistribution[\\/]download([\\/]|$)");
    private static readonly string[] GpuMagics = { "DXBC", "DXIL", "D3DC", "SHDR", "NVDA", "NVPK", "AMDX", "VKSC" };
    private static readonly string[] WinUpdateXmlTags = { "<update", "<package", "<assembly", "<unattend", "<deployment", "<windowsupdate", "<manifest", "<metadata", "schemas.microsoft.com" };
    private static readonly string[] ForbiddenAsciiPairs = {
        "%PDF", "PDF 文档头", "Rar!", "RAR 压缩包头", "{\\rtf", "RTF 文档头",
        "8BPS", "Photoshop PSD 文档头", "-----BEGIN ", "PEM 证书或私钥头", "regf", "注册表配置单元头"
    };
    private static readonly HashSet<string> AllowedInstallerSandboxExts = AsciiFast.CsvSet(".exe,.dll,.cab,.nupkg,.zip,.7z,.tgz,.pak,.dat,.bin,.json,.xml,.js,.css,.tmp,.temp,.log,.etl");
    private static readonly HashSet<string> ForbiddenChatCacheExts = AsciiFast.CsvSet(".lock,.lck,.lockfile,.db,.db-wal,.db-shm,.db-journal,.sqlite,.sqlite3,.sqlite-wal,.sqlite-shm,.exe,.dll,.sys,.ini,.cfg,.config,.key,.pem,.pfx,.p12,.cer,.crt,.env,.kdbx");
    private static readonly HashSet<string> ForbiddenWinUpdateExts = AsciiFast.CsvSet(".lock,.lck,.lockfile,.edb,.docx,.doc,.xlsx,.xls,.pptx,.ppt,.pdf,.psd,.rtf,.pfx,.p12,.cer,.crt,.key,.pem,.kdbx,.jpg,.jpeg,.png,.gif,.bmp,.webp,.heic,.mp4,.mov,.avi,.mkv,.sqlite,.sqlite3,.sqlite-wal,.sqlite-shm,.db,.db-wal,.db-shm,.db-journal");
    private static readonly TtlDirCache blockfilePoolCache = new TtlDirCache(5), codeCachePoolCache = new TtlDirCache(5);
    [ThreadStatic] private static TtlSlot tlsBf, tlsCc;
    [ThreadStatic] private static long prefetchedWriteUtcTicks;
    [ThreadStatic] private static HashBudget activeVerifyBudget;
    [ThreadStatic] private static bool inPrefetchedScanVerify;
    private static ContentEvidence Ok(string d, EvidenceKind k = EvidenceKind.MagicHeader) {
        return new ContentEvidence { Verified = true, Kind = k, Detail = d };
    }
    private static ContentEvidence Fail(string d, EvidenceKind k = EvidenceKind.MagicHeader) {
        return new ContentEvidence { Verified = false, Kind = k, Detail = d };
    }
    private static ContentEvidence FailHash(string d) { return Fail(d, EvidenceKind.ContentAddressedHash); }
    private static string CeErr(ContentEvidence ce) { return ce.Verified ? null : ce.Detail; }
    private static bool ConsumeOpcBudget(long bytes) {
        HashBudget b = activeVerifyBudget;
        return bytes <= 0 || b == null || b.IsUnlimited || b.TryConsume(bytes);
    }
    internal static void ClearDirectoryVerifyCache() {
        blockfilePoolCache.Clear(); codeCachePoolCache.Clear(); tlsBf.Key = null; tlsCc.Key = null;
    }
    internal static ContentEvidence VerifyPrefetched(string ruleId, string path, byte[] head,
        long len, HashBudget budget, Func<bool> cancelled) {
        return VerifyPrefetched(ruleId, path, head, len, DateTime.MinValue, budget, cancelled);
    }
    private static ContentEvidence RunPrefetched(byte[] head, int min, HashBudget b,
        Func<bool> c, string p, long len, BytesFn fn) {
        string fail;
        if (!TryConsumeHeadBudget(b, c, out fail)) return Fail(fail);
        return (head == null || head.Length < min) ? Fail("文件不足 " + min + " 字节，结构不完整") : fn(p, head, len);
    }
    private static BytesFn ResolvePrefetchFn(string ruleId, string path, out int min) {
        min = 1; string exp;
        switch (ruleId ?? "") {
            case "TMP-BROWSERCACHE": return VerifyBrowserCacheBytes;
            case "TMP-APPCACHE": return VerifyAppCacheBytes;
            case "TMP-SYSTEMP": return VerifySystemTempBytes;
            case "TMP-THUMBCACHE": min = 4; return VerifyThumbcacheBytes;
            case "TMP-SHADERCACHE": min = 16; return VerifyShaderCacheBytes;
            case "TMP-CHATCACHE": min = 16; return VerifyChatCacheBytes;
            case "TMP-WINUPDATE": min = 16; return VerifyWinUpdateBytes;
            case "TMP-WER": min = 8; return IsWerDumpExt(GetLowerExt(path)) ? (BytesFn)null : VerifyWerBytes;
            case "TMP-PKGCACHE": return IsCacacheCandidate(path, out exp) ? (BytesFn)null : VerifyNonCacachePkgBytes;
            default: return null;
        }
    }
    internal static ContentEvidence VerifyPrefetched(string ruleId, string path, byte[] head, long len,
        DateTime prefetchedWriteUtc, HashBudget budget, Func<bool> cancelled) {
        HashBudget prevB = activeVerifyBudget;
        bool prevP = inPrefetchedScanVerify;
        long prevW = prefetchedWriteUtcTicks;
        activeVerifyBudget = budget; inPrefetchedScanVerify = true; prefetchedWriteUtcTicks = prefetchedWriteUtc.Ticks;
        try {
            int min;
            BytesFn fn = ResolvePrefetchFn(ruleId, path, out min);
            return fn != null
                ? RunPrefetched(head, min, budget, cancelled, path, len, fn) : Verify(ruleId, path, budget, cancelled);
        } catch (Exception ex) { return Fail("内容校验异常：" + ex.GetType().Name, EvidenceKind.None); }
        finally { activeVerifyBudget = prevB; inPrefetchedScanVerify = prevP; prefetchedWriteUtcTicks = prevW; }
    }
    public static ContentEvidence Verify(string ruleId, string path) { return Verify(ruleId, path, null, null); }
    public static ContentEvidence Verify(string ruleId, string path, HashBudget budget, Func<bool> cancelled) {
        HashBudget prevBudget = activeVerifyBudget;
        activeVerifyBudget = budget;
        try {
            CacheRuleSpec spec = CacheRuleRegistry.Find(ruleId);
            return (spec == null || spec.VerifyFile == null)
                ? Fail("该规则没有内容级证据", EvidenceKind.None) : spec.VerifyFile(path, budget, cancelled);
        } catch (Exception ex) { return Fail("内容校验异常：" + ex.GetType().Name, EvidenceKind.None); }
        finally { activeVerifyBudget = prevBudget; }
    }
    internal static void PrewarmPoolForBatchDir(string dir) {
        if (!string.IsNullOrEmpty(dir)) try {
            if (File.Exists(Path.Combine(dir, "index")) || File.Exists(Path.Combine(dir, "data_0"))) HasValidBlockfilePool(dir);
            if (File.Exists(Path.Combine(dir, "index-dir", "the-real-index"))) HasValidCodeCachePool(dir);
            else if (File.Exists(Path.Combine(dir, "the-real-index"))) HasValidCodeCachePool(Path.GetDirectoryName(dir));
        } catch { }
    }
    internal static string VerifyOpenStreamWithKnownWriteTime(string ruleId, string path, Stream s, DateTime writeUtc) {
        bool prevP = inPrefetchedScanVerify;
        long prevW = prefetchedWriteUtcTicks;
        if (writeUtc != DateTime.MinValue) { inPrefetchedScanVerify = true; prefetchedWriteUtcTicks = writeUtc.Ticks; }
        try { return VerifyOpenStream(ruleId, path, s); }
        finally { inPrefetchedScanVerify = prevP; prefetchedWriteUtcTicks = prevW; }
    }
    public static string VerifyOpenStream(string ruleId, string path, Stream s) {
        try {
            if (s == null) return "文件流为空";
            if (s.CanSeek) s.Position = 0;
            CacheRuleSpec spec = CacheRuleRegistry.Find(ruleId);
            return (spec == null || spec.VerifyStream == null) ? "该规则没有内容级证据" : spec.VerifyStream(path, s);
        } catch (Exception ex) { return "复核读取失败：" + ex.GetType().Name; }
    }
    private static ContentEvidence RunFile(string p, int min, HashBudget b, Func<bool> c, BytesFn fn) {
        byte[] head; long len; string fail;
        return ReadStructuredHead(p, min, b, c, out head, out len, out fail) ? fn(p, head, len) : Fail(fail);
    }
    private static string RunStreamCore(string path, Stream s, StreamFn fn) {
        return s == null ? "文件流为空" : CeErr(fn(path, ReadStreamHead(s, StructuredHeadBytes), s.Length, s));
    }
    private static string RunStream(string path, Stream s, BytesFn fn) {
        return s == null ? "文件流为空" : CeErr(fn(path, ReadStreamHead(s, StructuredHeadBytes), s.Length));
    }
    public static ContentEvidence VerifyMagic(string path, string[] magics, string what) {
        return VerifyMagic(path, magics, what, null, null);
    }
    public static ContentEvidence VerifyMagic(string path, string[] magics, string what,
        HashBudget budget, Func<bool> cancelled) {
        if (cancelled != null && cancelled()) return Fail("内容校验已取消，未校验");
        if (!(budget ?? HashBudget.Unlimited).TryConsume(8)) return Fail("内容校验字节预算不足（需 8 字节），未校验");
        byte[] head;
        try { head = ReadHead(path, 8); } catch { return Fail("无法读取文件头"); }
        if (head.Length == 0) return Fail("文件为空，无法校验");
        foreach (string m in magics) if (StartsWithAscii(head, m)) return Ok("文件头匹配 " + m + "（" + what + "）");
        return Fail("文件头不匹配 " + String.Join("/", magics) + "（" + what + "）");
    }
    private static ContentEvidence VerifyDumpFile(string path, byte[] head, string openErr) {
        try { using (FileStream fs = OpenNoReparseRead(path)) return VerifyCrashDumpBytes(head, fs.Length, fs); }
        catch { return Fail(openErr); }
    }
    public static ContentEvidence VerifyCrashDump(string path, HashBudget budget, Func<bool> cancelled) {
        byte[] head; long len; string fail;
        if (!ReadStructuredHead(path, 8, budget, cancelled, out head, out len, out fail)) return Fail(fail);
        uint streams, rva;
        string hdrErr = CheckMdmpHeader(head, len, out streams, out rva);
        if (hdrErr != null) return Fail(hdrErr);
        return !(budget ?? HashBudget.Unlimited).TryConsume((long)streams * 12L)
            ? Fail("内容校验字节预算不足，未校验") : VerifyDumpFile(path, head, "无法读取结构数据");
    }
    public static string VerifyCrashDumpStream(string path, Stream s) {
        if (s == null || !s.CanSeek) return "文件流不可定位";
        try { return CeErr(VerifyCrashDumpBytes(ReadStreamHead(s, StructuredHeadBytes), s.Length, s)); }
        catch (Exception ex) { return "读取转储流失败：" + ex.GetType().Name; }
    }
    private static string CheckMdmpHeader(byte[] head, long len, out uint streams, out uint rva) {
        streams = 0; rva = 0;
        string sig8 = Encoding.ASCII.GetString(head, 0, 8);
        if (sig8 == "PAGEDU64" || sig8 == "PAGEDUMP") return "内核转储头（" + sig8 + "）：未做结构校验，不授权清理";
        if (len < 32 || head.Length < 32 || !StartsWithAscii(head, "MDMP")) return "文件头不匹配 MDMP（或不足 32 字节）";
        streams = U32(head, 8); rva = U32(head, 12);
        if ((U32(head, 4) & 0xFFFFu) != 0xA793u) return "MDMP 版本标记不是 0xA793，结构不符";
        if (streams == 0 || streams > 512) return "MDMP 流数量异常（" + streams + "），结构不符";
        return (rva < 32 || (long)rva + (long)streams * 12L > len) ? "MDMP 流目录越出文件范围，结构不符" : null;
    }
    public static ContentEvidence VerifyCrashDumpBytes(byte[] head, long len, Stream s) {
        if (head == null || head.Length < 8) return Fail("文件不足 8 字节，结构不完整");
        if (s == null || !s.CanSeek) return Fail("转储数据流为空或不可定位");
        uint streams, rva;
        string hdrErr = CheckMdmpHeader(head, len, out streams, out rva);
        if (hdrErr != null) return Fail(hdrErr);
        int dirBytes = (int)streams * 12, nonEmpty = 0;
        byte[] dir;
        try { s.Position = rva; dir = ReadTrimmed(s, dirBytes); }
        catch (Exception ex) { return Fail("读取 MDMP 流目录失败：" + ex.GetType().Name); }
        if (dir.Length != dirBytes) return Fail("读取 MDMP 流目录不完整");
        for (int i = 0; i < (int)streams; i++) {
            int off = i * 12;
            uint size = U32(dir, off + 4), at = U32(dir, off + 8);
            if (U32(dir, off) == 0 || size == 0) continue;
            if (at < 32 || (long)at + (long)size > len) return Fail("MDMP 第 " + (i + 1) + " 个流的数据越出文件范围，结构不符");
            if ((long)at < (long)rva + (long)dirBytes && (long)at + (long)size > (long)rva)
                return Fail("MDMP 第 " + (i + 1) + " 个流的数据与流目录重叠，结构不符");
            nonEmpty++;
        }
        return nonEmpty == 0 ? Fail("MDMP 没有非空数据流，结构不符") : Ok("MDMP 结构校验通过：版本 0xA793，" + streams + " 个流在文件内");
    }
    public static ContentEvidence VerifyThumbcache(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 4, budget, cancelled, VerifyThumbcacheBytes);
    }
    public static string VerifyThumbcacheStream(string p, Stream s) { return RunStream(p, s, VerifyThumbcacheBytes); }
    public static ContentEvidence VerifyThumbcacheBytes(string path, byte[] head, long len) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        string fn = Path.GetFileName(path) ?? "";
        if (!AsciiFast.StartsWith(fn, "thumbcache_") && !AsciiFast.StartsWith(fn, "iconcache_"))
            return Fail("文件名不符合 thumbcache_ / iconcache_ 规范");
        if (AsciiFast.EndsWithRange(fn, 0, fn.Length, "_idx.db")) return Fail("索引文件（*_idx.db），不授权清理");
        if (head == null || head.Length < 4 || !StartsWithAscii(head, "CMMM")) return Fail("文件头不匹配 CMMM（索引文件或其他格式）");
        if (head.Length < 24 || len < 24) return Fail("CMMM 文件头不完整（不足 24 字节）");
        uint ver = U32(head, 4), kind = U32(head, 8), first = U32(head, 16), avail = U32(head, 20);
        if (ver < 20 || ver > 40) return Fail("CMMM 格式版本未知（" + ver + "）");
        if (kind > 16) return Fail("CMMM 缓存类型异常（" + kind + "）");
        return (first < 24 || first > len || avail < first || avail > len)
            ? Fail("CMMM 条目偏移越出文件范围，结构不符") : Ok("CMMM 结构校验通过：版本 " + ver + "，偏移在文件内");
    }
    public static ContentEvidence VerifyBrowserCache(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 1, budget, cancelled, VerifyBrowserCacheBytes);
    }
    public static string VerifyBrowserCacheStream(string p, Stream s) { return RunStream(p, s, VerifyBrowserCacheBytes); }
    public static ContentEvidence VerifyBrowserCacheBytes(string p, byte[] h, long n) {
        return VerifyChromiumOrFirefoxCacheBytes(p, h, n, "TMP-BROWSERCACHE", true);
    }
    public static ContentEvidence VerifyAppCache(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 1, budget, cancelled, VerifyAppCacheBytes);
    }
    public static string VerifyAppCacheStream(string p, Stream s) { return RunStreamCore(p, s, VerifyAppCacheCore); }
    public static ContentEvidence VerifyAppCacheBytes(string p, byte[] h, long n) { return VerifyAppCacheCore(p, h, n, null); }
    private static ContentEvidence VerifyZipPkg(byte[] head, long len, Stream s, string path, string failPfx, string okMsg) {
        string zipErr = CheckValidZipPackageHeader(head, len, true, s, path);
        return zipErr != null ? Fail(failPfx + zipErr) : Ok(okMsg);
    }
    private static bool TryFailForbid(byte[] head, long len, int flags, string pfx,
        out ContentEvidence err, Stream s = null, string p = null) {
        string sig = CheckForbiddenHeaders(head, len, flags, s, p);
        err = sig != null ? Fail(pfx + sig) : null;
        return sig != null;
    }
    private static bool TryFailMin16(byte[] head, long len, string shortMsg, out ContentEvidence err) {
        string m = (head == null || len < 16 || head.Length < 16) ? shortMsg : (IsAllSameByte(head) ? MsgFakeFill : null);
        err = m != null ? Fail(m) : null;
        return m != null;
    }
    private static bool IsLockExt(string ext) { return ext == ".lock" || ext == ".lck" || ext == ".lockfile"; }
    private static ContentEvidence VerifyAppCacheCore(string path, byte[] head, long len, Stream streamOrNull) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        if (head == null) head = AsciiFast.EmptyBytes;
        string name = Path.GetFileName(path) ?? "", ext = GetLowerExt(name);
        if (CacheRoots.IsAppProtectedPath(name, path)) return Fail("命中桌面软件受保护数据项（配置/登录态/数据库/工作区存储）");
        if (IsLockExt(ext)) return Fail("软件运行锁文件不予清理");
        ContentEvidence err;
        if (HasSubdir(path, "code", "cachedextensionvsixs") || HasSubdir(path, "cursor", "cachedextensionvsixs")
            || (IsInInjectedRuleRoot(path, "TMP-APPCACHE") && ext == ".vsix")) {
            if (TryFailForbid(head, len, ProfileNonZipForbidden, "检测到用户文档或非插件包头：", out err)) return err;
            return VerifyZipPkg(head, len, streamOrNull, path, "插件包缓存校验未通过：", "桌面编辑器插件包缓存（ZIP/VSIX 包头）校验通过");
        }
        if (AppCachedDataSubdirRegex.IsMatch(path)) {
            if (TryFailForbid(head, len, ProfileImportantForbidden, "拒绝非缓存结构：", out err)
                || TryFailMin16(head, len, "CachedData 文件不足 16 字节，结构不完整", out err)) return err;
            if (StartsWithTextBom(head)) return Fail("检测到文本 BOM 头，非二进制 V8 缓存");
            bool okV8 = (U32(head, 0) & 0xFFFF0000u) == 0xC0DE0000u || HasBinaryFraming(head, Math.Min(head.Length, 24));
            return !okV8 ? Fail("内容为纯可见文本，不具备 V8 编译缓存二进制特征") : Ok("V8 编译缓存（CachedData）二进制结构校验通过");
        }
        return VerifyChromiumOrFirefoxCacheBytes(path, head, len, "TMP-APPCACHE", false);
    }
    private static bool TryMatchChromiumCoreMagic(string path, string name, byte[] head,
        long len, bool isChat, out ContentEvidence ce) {
        ce = null;
        uint m32 = U32(head, 0);
        if (len >= 24 && head.Length >= 24 && U64(head, 0) == SimpleCacheEntryMagic)
            ce = Ok(isChat ? "聊天软件内置网页缓存（Simple Cache）校验通过" : "Chromium Simple Cache 头校验通过");
        else if (!isChat && len >= 24 && head.Length >= 16 && AsciiFast.Equals(name, "the-real-index")
            && (U64(head, 8) == SimpleCacheEntryMagic || ContainsUInt64Magic(head, SimpleCacheIndexMagic)))
            ce = Ok("Chromium Simple Cache 真实索引头校验通过");
        else if (!isChat && len >= 16 && head.Length >= 8 && AsciiFast.Equals(name, "index") && IsSimpleCacheIndexMagic0(head))
            ce = Ok("Chromium Simple Cache 索引标记校验通过");
        else if (len >= 32 && head.Length >= 32 && (m32 == 0xc103cac3u || m32 == 0xc104cac3u)) {
            string pDir = TryGetParentDir(path);
            if (pDir.Length > 0) blockfilePoolCache.Store(pDir, ref tlsBf);
            string hex = m32.ToString("x8");
            ce = Ok(isChat ? ("聊天软件内置网页缓存池（0x" + hex + "）校验通过") : ("Chromium Blockfile 魔数校验通过（0x" + hex + "）"));
        } else if (isChat && (AsciiFast.Equals(name, "index") || AsciiFast.Equals(name, "the-real-index"))
            && (IsSimpleCacheIndexMagic0(head) || ContainsUInt64Magic(head, SimpleCacheIndexMagic)))
            ce = Ok("聊天软件内置网页缓存索引结构校验通过");
        return ce != null;
    }
    private static bool IsBrowserBlockfileSubdir(string path) {
        return HasSubdir(path, "cache", "cache_data") || HasSubdir(path, "gpucache") || HasSubdir(path, "dawncache");
    }
    private static ContentEvidence VerifyChromiumOrFirefoxCacheBytes(string path, byte[] head,
        long len, string expectedRuleId, bool allowFirefox) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        if (head == null) head = AsciiFast.EmptyBytes;
        string name = Path.GetFileName(path) ?? "";
        if (CacheRoots.IsBrowserProtectedPath(name, path)) return Fail("命中浏览器受保护数据项（Cookie/密码/历史/书签等）");
        bool inBlock = IsBrowserBlockfileSubdir(path), inCode = !inBlock && HasSubdir(path, "code cache");
        bool inFf2 = allowFirefox && !inBlock && !inCode && HasSubdir(path, "cache2", "entries");
        bool inFfStart = allowFirefox && !inBlock && !inCode && !inFf2 && HasSubdir(path, "startupcache");
        bool inInjected = false;
        if (!inBlock && !inCode && !inFf2 && !inFfStart) {
            if (HasSubdir(path, "user data")) return Fail("不在浏览器纯缓存子目录内");
            if (!(inInjected = IsInInjectedRuleRoot(path, expectedRuleId))) return Fail("不在受控纯缓存子目录内");
        }
        if (allowFirefox && (inFf2 || inInjected) && name.Length == 40 && AsciiFast.IsHexRange(name, 0, 40)) {
            if (len <= 0 || head.Length == 0) return Fail("Firefox cache2 缓存条目为空");
            if (StartsWithAscii(head, "SQLite")) return Fail("拒绝 SQLite 数据库头");
            if (StartsWithAscii(head, "MZ")) return Fail("拒绝 PE 可执行程序或动态库头（MZ）");
            return (StartsWithAscii(head, "-----BEGIN ") || StartsWithAscii(head, "regf"))
                ? Fail("拒绝证书私钥或注册表配置单元头") : Ok("Firefox cache2 网页缓存条目校验通过");
        }
        ContentEvidence err;
        string ext = allowFirefox ? GetLowerExt(name) : "";
        if (allowFirefox && (inFfStart || inInjected) && (ext == ".little" || ext == ".bin")
            && name.Length > ext.Length && name.IndexOf('\n') < 0) {
            if (TryFailForbid(head, len, ProfileImportantForbidden, "拒绝非缓存结构：", out err)) return err;
            if (len < 16 || head.Length < 16 || IsAllSameByte(head)) return Fail("Firefox startupCache 文件不足 16 字节或为空壳");
            if (StartsWithTextBom(head)) return Fail("检测到文本 BOM 头，非二进制 startupCache");
            return (!StartsWithAscii(head, "mozXulCache") && !StartsWithAscii(head, "scache") && !HasBinaryFraming(head, Math.Min(head.Length, 24)))
                ? Fail("内容为纯文本，不具备 Firefox startupCache 二进制帧特征") : Ok("Firefox startupCache 启动缓存结构校验通过");
        }
        if ((inBlock || inInjected) && FastIsBlockfileShardName(name)) {
            if (len <= 0 || head.Length == 0) return Fail("Blockfile 独立缓存块为空");
            if (StartsWithAscii(head, "SQLite") || IsSqliteWal(head)) return Fail("拒绝 SQLite 数据库或 WAL 日志头");
            if (StartsWithAscii(head, "-----BEGIN ") || StartsWithAscii(head, "regf") || IsEseDb(head) || IsKdbx(head))
                return Fail("拒绝凭据密钥、密码库、ESE 数据库或注册表头");
            return HasValidBlockfilePool(TryGetParentDir(path))
                ? Ok("Chromium Blockfile 独立缓存块校验通过") : Fail("同目录未发现有效的 Chromium Blockfile 索引或数据池（index / data_0）");
        }
        if (TryFailForbid(head, len, ProfileImportantForbidden, "拒绝非缓存结构：", out err)
            || TryFailMin16(head, len, "文件不足 16 字节，疑似空壳或残缺头", out err)) return err;
        ContentEvidence coreCe;
        if (TryMatchChromiumCoreMagic(path, name, head, len, false, out coreCe)) return coreCe;
        uint m32 = U32(head, 0);
        if ((inCode || inBlock || inInjected) && len >= 24 && head.Length >= 16 && (m32 & 0xFFFF0000u) == 0xC0DE0000u)
            return Ok("Chromium Code Cache 头校验通过（0x" + m32.ToString("x8") + "）");
        if ((inCode || inInjected) && BrowserCodeCacheEntryNameRegex.IsMatch(name) && len >= 24 && head.Length >= 16) {
            if (StartsWithTextBom(head)) return Fail("检测到文本 BOM 头，非二进制 Code Cache 条目");
            if (HasBinaryFraming(head, Math.Min(head.Length, 24)))
                return HasValidCodeCachePool(TryGetParentDir(path))
                    ? Ok("Chromium Code Cache 条目校验通过") : Fail("同级或上级 Code Cache 目录未发现 index / the-real-index");
        }
        return Fail("文件头不匹配 Chromium 缓存魔数");
    }
    private static bool IsSimpleCacheIndexMagic0(byte[] head) {
        ulong m0 = U64(head, 0);
        return m0 == SimpleCacheIndexMagic || m0 == SimpleCacheEntryMagic;
    }
    private static bool FastIsBlockfileShardName(string name) {
        return name != null && name.Length >= 8 && name.Length <= 10
            && (name[0] == 'f' || name[0] == 'F') && name[1] == '_' && AsciiFast.IsHexRange(name, 2, name.Length - 2);
    }
    private static bool IsSep(char c) { return c == '\\' || c == '/'; }
    private static bool HasSubdir(string path, string s1, string s2 = null) {
        if (string.IsNullOrEmpty(path)) return false;
        int pLen = path.Length, n1 = s1.Length, n2 = s2 == null ? 0 : s2.Length, minLen = s2 == null ? (n1 + 2) : (n1 + n2 + 3);
        for (int idx = pLen >= minLen ? path.IndexOf(s1, StringComparison.OrdinalIgnoreCase) : -1;
            idx >= 0; idx = path.IndexOf(s1, idx + 1, StringComparison.OrdinalIgnoreCase)) {
            int sep1 = idx + n1, end2 = sep1 + 1 + n2;
            if (idx <= 0 || sep1 >= pLen || !IsSep(path[idx - 1]) || !IsSep(path[sep1])) continue;
            if (s2 == null || (end2 < pLen && IsSep(path[end2]) && AsciiFast.EqualsRange(path, sep1 + 1, s2))) return true;
        }
        return false;
    }
    private static string TryGetParentDir(string path) {
        if (string.IsNullOrEmpty(path)) return "";
        int sep = path.LastIndexOf('\\');
        if (sep > 2 && path.IndexOf('/') < 0) return PathGuard.CanonicalFast(path.Substring(0, sep));
        try { return PathGuard.CanonicalFast(Path.GetDirectoryName(path) ?? ""); } catch { return ""; }
    }
    private static bool HasValidBlockfilePool(string dir) {
        if (string.IsNullOrEmpty(dir)) return false;
        if (blockfilePoolCache.TryHit(dir, ref tlsBf)) return true;
        bool valid = IsValidBlockfileAnchor(Path.Combine(dir, "index"), true)
            || IsValidBlockfileAnchor(Path.Combine(dir, "data_0"), false) || IsValidBlockfileAnchor(Path.Combine(dir, "data_1"), false);
        if (valid) blockfilePoolCache.Store(dir, ref tlsBf);
        return valid;
    }
    private static bool TryGetCleanFileInfo(string path, bool checkReparse, out FileInfo fi) {
        fi = null;
        try {
            if (string.IsNullOrEmpty(path) || (checkReparse && PathGuard.HasAnyReparseComponent(path))) return false;
            fi = new FileInfo(path);
            return fi.Exists && (fi.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;
        } catch { fi = null; return false; }
    }
    private static bool IsValidBlockfileAnchor(string filePath, bool isIndex) {
        FileInfo fi;
        if (!TryGetCleanFileInfo(filePath, true, out fi)) return false;
        long flen;
        try { flen = fi.Length; } catch { return false; }
        if (flen < (isIndex ? 16L : 32L)) return false;
        try {
            byte[] head = ReadHead(filePath, 16);
            if (head.Length < 8) return false;
            uint m = U32(head, 0), ver = U32(head, 4);
            if (flen >= 32 && m == (isIndex ? 0xc103cac3u : 0xc104cac3u)) return ver == 0x00020000u || ver == 0x00020001u;
            return isIndex && flen >= 16 && IsSimpleCacheIndexMagic0(head);
        } catch (IOException ioEx) {
            return (ioEx.HResult & 0xFFFF) == RulesWin32.ERROR_SHARING_VIOLATION
                && IsBrowserBlockfileSubdir(filePath) && flen >= (isIndex ? 24L : 32L);
        } catch { return false; }
    }
    private static bool HasValidCodeCachePool(string dir) {
        if (string.IsNullOrEmpty(dir)) return false;
        if (codeCachePoolCache.TryHit(dir, ref tlsCc)) return true;
        bool valid = IsValidCodeCacheIndexInDir(dir);
        if (!valid) {
            string p = TryGetParentDir(dir);
            if (p.Length > 0 && (AsciiFast.Equals(Path.GetFileName(p) ?? "", "code cache") || HasSubdir(p + "\\", "code cache")))
                valid = IsValidCodeCacheIndexInDir(p);
        }
        if (valid) codeCachePoolCache.Store(dir, ref tlsCc);
        return valid;
    }
    private static bool IsValidCodeCacheIndexInDir(string dir) {
        foreach (string rel in new string[] { "index", "the-real-index", "index-dir\\the-real-index" }) {
            FileInfo fi; string fp = Path.Combine(dir, rel);
            if (!TryGetCleanFileInfo(fp, true, out fi)) continue;
            try {
                if (fi.Length < 16L) continue;
                byte[] head = ReadHead(fp, 32);
                if (head.Length >= 8 && !IsAllSameByte(head)
                    && CheckForbiddenHeaders(head, fi.Length, ProfileImportantForbidden, null, null) == null
                    && (IsSimpleCacheIndexMagic0(head) || (head.Length >= 16 && U64(head, 8) == SimpleCacheEntryMagic)
                        || ContainsUInt64Magic(head, SimpleCacheIndexMagic))) return true;
            } catch { }
        }
        return false;
    }
    private static bool ContainsUInt64Magic(byte[] head, ulong magic) {
        for (int i = 0; head != null && i <= head.Length - 8; i += 4) if (U64(head, i) == magic) return true;
        return false;
    }
    public static ContentEvidence VerifyShaderCache(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 16, budget, cancelled, VerifyShaderCacheBytes);
    }
    public static string VerifyShaderCacheStream(string p, Stream s) { return RunStream(p, s, VerifyShaderCacheBytes); }
    public static ContentEvidence VerifyShaderCacheBytes(string path, byte[] head, long len) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        string name = Path.GetFileName(path) ?? "", ext = GetLowerExt(name);
        if (ext == ".lock") return Fail("着色器锁文件（.lock）不予清理");
        bool coreExt = ext == ".val" || ext == ".idx" || ext == ".dxbc" || ext == ".nvph" || ext == ".parc";
        if (HasSubdir(path, "d3dscache")) {
            if (ext != ".val" && ext != ".idx") return Fail("D3DSCache 下仅允许 .val / .idx 着色器缓存");
        } else {
            bool inVendor = VendorShaderSubdirRegex.IsMatch(path);
            if (!coreExt && ext != ".bin" && ext != ".toc" && !(inVendor && VendorShaderHexFileRegex.IsMatch(name)))
                return Fail("文件名或扩展名不符合图形着色器缓存规范");
            if (!coreExt && !inVendor && !IsInInjectedRuleRoot(path, "TMP-SHADERCACHE"))
                return Fail("不在受控显卡着色器缓存子目录内");
        }
        ContentEvidence err;
        if (TryFailMin16(head, len, "文件不足 16 字节，着色器缓存结构不完整", out err)
            || TryFailForbid(head, len, ProfileImportantForbidden, "拒绝非着色器结构：", out err)) return err;
        if (StartsWithTextBom(head)) return Fail("检测到文本 BOM 头，非二进制着色器缓存");
        return (!StartsWithAnyAscii(head, GpuMagics) && !HasBinaryFraming(head, 16))
            ? Fail("内容为纯可见文本，不具备着色器二进制头特征") : Ok("图形着色器缓存（" + (ext.Length > 0 ? ext : "hex") + "）二进制结构校验通过");
    }
    private static bool IsCacacheCandidate(string path, out string expected) {
        return TryParseCacachePath(path, out expected) || AsciiFast.Contains(path, "_cacache");
    }
    public static ContentEvidence VerifyPkgCache(string path, HashBudget budget, Func<bool> cancelled) {
        string exp;
        return IsCacacheCandidate(path, out exp)
            ? VerifyCacache(path, budget, cancelled) : RunFile(path, 1, budget, cancelled, VerifyNonCacachePkgBytes);
    }
    public static string VerifyPkgCacheStream(string path, Stream s) {
        if (s == null) return "文件流为空";
        string expected, hex, fail;
        if (!IsCacacheCandidate(path, out expected)) return RunStreamCore(path, s, VerifyPkgCore);
        if (!TryParseCacachePath(path, out expected)) return "路径结构不符";
        if (s.CanSeek) {
            if (s.Length > MaxHashBytes) return "文件超过哈希校验上限";
            s.Position = 0;
        }
        if (!TryComputeSha512Stream(s, MaxHashBytes, null, out hex, out fail)) return "文件超过哈希校验上限";
        return string.Equals(hex, expected, StringComparison.OrdinalIgnoreCase) ? null : "内容哈希与文件名不符";
    }
    public static ContentEvidence VerifyNonCacachePkgBytes(string p, byte[] h, long n) { return VerifyPkgCore(p, h, n, null); }
    private static bool IsPk34(byte[] h) {
        return h != null && h.Length >= 4 && h[0] == 0x50 && h[1] == 0x4B && h[2] == 0x03 && h[3] == 0x04;
    }
    private static bool IsGzipHeader(byte[] head, long len) { return len >= 18 && StartsWithBytes(head, 0x1F, 0x8B, 0x08); }
    private static bool IsValidCleanZip(byte[] h, long len, Stream s, string p) {
        return IsPk34(h) && CheckValidZipPackageHeader(h, len, true, s, p) == null;
    }
    private static bool HasCleanBinaryFrame24(byte[] head) {
        return !StartsWithTextBom(head) && HasBinaryFraming(head, Math.Min(head.Length, 24));
    }
    private static bool IsStructuredDat(byte[] head, long len) {
        return IsGzipHeader(head, len) || StartsWithJsonPayload(head) || (!StartsWithAscii(head, "PK") && HasBinaryFraming(head, 16));
    }
    private static bool TryFailPkgPre(byte[] head, long len, int minLen, string shortMsg, string pfx, out ContentEvidence err) {
        if (len < minLen || head.Length < minLen || IsAllSameByte(head)) { err = Fail(shortMsg); return true; }
        return TryFailForbid(head, len, ProfileNonZipForbidden, pfx, out err);
    }
    private static ContentEvidence VerifyPkgCore(string path, byte[] head, long len, Stream streamOrNull) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        if (head == null) head = AsciiFast.EmptyBytes;
        string ext = GetLowerExt(path);
        if (IsLockExt(ext)) return Fail("包管理器锁文件不予清理");
        if (ext == ".whl" || ext == ".nupkg")
            return VerifyZipPkg(head, len, streamOrNull, path, ext == ".whl" ? "wheel " : "NuGet .nupkg ",
                (ext == ".whl" ? "Python wheel" : "NuGet nupkg") + " ZIP 包头校验通过");
        ContentEvidence err;
        if (ext == ".tgz" || AsciiFast.EndsWithRange(path, 0, path.Length, ".tar.gz")) {
            if (TryFailForbid(head, len, ProfileNonZipForbidden, "检测到用户文档或程序头：", out err)) return err;
            return (!IsGzipHeader(head, len) || head.Length < 10 || IsAllSameByte(head))
                ? Fail("压缩归档头不匹配 GZIP 压缩流魔数 1F 8B 08") : Ok("包缓存压缩归档（GZIP 头）校验通过");
        }
        if (GoBuildEntryRegex.IsMatch(path)) {
            if (len <= 0 || head.Length == 0) return Fail("Go 编译缓存项为空");
            if (TryFailForbid(head, len, ProfileImportantForbidden, "检测到非缓存文档/程序/数据库头：", out err)) return err;
            string fileName = Path.GetFileName(path) ?? "";
            if (AsciiFast.Equals(fileName, "trim.txt"))
                return (len > 128 || !IsValidGoTrimTimestamp(head)) ? Fail("go-build trim.txt 内容不符合短时间戳格式") : Ok("Go 编译缓存时间戳（trim.txt）校验通过");
            if (AsciiFast.Equals(fileName, "readme"))
                return len > 4096 ? Fail("go-build README 体积超出预期上限") : Ok("Go 编译缓存说明文件校验通过");
            return Ok("Go 编译缓存项（哈希分片与结构）校验通过");
        }
        if (HasSubdir(path, "uv", "cache") && (ext == ".msgpack" || ext == ".http")) {
            if (len <= 0 || head.Length == 0) return Fail("uv 缓存元数据文件为空");
            return TryFailForbid(head, len, ProfileImportantForbidden, "检测到重要文档/SQLite/PE 头：", out err)
                ? err : Ok("Python uv 缓存项（" + ext + "）结构校验通过");
        }
        if (PipHttpSubdirRegex.IsMatch(path)) {
            if (TryFailPkgPre(head, len, 12, "pip HTTP 缓存文件过短或为空壳", "检测到非缓存文档/程序头：", out err)) return err;
            if (IsPk34(head)) return VerifyZipPkg(head, len, streamOrNull, path, "pip HTTP 缓存 ZIP 校验未通过：", "pip HTTP 缓存条目（ZIP 包头）校验通过");
            bool bxz = StartsWithAscii(head, "BZh") || StartsWithBytes(head, 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00) || StartsWithBytes(head, 0x28, 0xB5, 0x2F, 0xFD);
            bool okPip = StartsWithAscii(head, "cc=4") || (len >= 16 && ((head[0] >= 0x81 && head[0] <= 0x8F) || head[0] == 0xDE))
                || IsGzipHeader(head, len) || (len >= 16 && (bxz || StartsWithJsonPayload(head) || StartsWithMarkupTag(head, "<!DOCTYPE", "<html")));
            return okPip ? Ok("pip HTTP 缓存条目头与响应格式校验通过") : Fail("pip HTTP 缓存体不匹配序列化或压缩包格式");
        }
        if (ext == ".dat" && NuGetCacheSubdirRegex.IsMatch(path)) {
            if (TryFailPkgPre(head, len, 16, "NuGet HTTP 缓存文件不足 16 字节或为空壳", "检测到文档/程序/数据库头：", out err)) return err;
            if (IsPk34(head)) return VerifyZipPkg(head, len, streamOrNull, path, "NuGet .dat ZIP 校验未通过：", "NuGet v3 HTTP 缓存（.dat ZIP）结构校验通过");
            return (IsStructuredDat(head, len) || StartsWithMarkupTag(head, "<?xml", "<feed"))
                ? Ok("NuGet v3 HTTP 缓存（.dat）结构校验通过") : Fail("NuGet .dat 内容不匹配 JSON/XML/压缩或二进制缓存结构");
        }
        if (YarnPnpmCacheSubdirRegex.IsMatch(path)) {
            if (TryFailPkgPre(head, len, 12, "Yarn/pnpm 缓存文件过短或为空壳", "检测到用户文档/程序/数据库头：", out err)) return err;
            if (ext == ".zip") return VerifyZipPkg(head, len, streamOrNull, path, "Yarn/pnpm .zip ", "Yarn/pnpm 压缩包缓存（ZIP PK 头）校验通过");
            if (ext == ".json") return StartsWithJsonPayload(head) ? Ok("Yarn/pnpm 包元数据缓存（JSON）校验通过") : Fail("Yarn/pnpm .json 不符合 JSON 元数据结构");
            if (ext == ".dat") {
                if (len < 16 || head.Length < 16) return Fail("Yarn/pnpm .dat 缓存文件不足 16 字节");
                return (IsStructuredDat(head, len) || IsValidCleanZip(head, len, streamOrNull, path))
                    ? Ok("Yarn/pnpm 缓存数据（.dat）结构校验通过") : Fail("Yarn/pnpm .dat 不匹配 GZIP/ZIP/JSON 或二进制缓存结构");
            }
            if (ext.Length == 0)
                return (IsGzipHeader(head, len) || IsValidCleanZip(head, len, streamOrNull, path) || StartsWithJsonPayload(head))
                    ? Ok("pnpm 缓存数据块格式校验通过") : Fail("pnpm 缓存块不匹配 GZIP/ZIP 或 JSON 元数据头");
        }
        return Fail("路径或内容不符合 npm/pip/NuGet/Yarn/pnpm/go-build/uv 缓存结构");
    }
    private static bool IsValidGoTrimTimestamp(byte[] head) {
        if (head == null || head.Length == 0) return false;
        int digits = 0;
        for (int i = 0; i < head.Length; i++) {
            byte b = head[i];
            if (b >= (byte)'0' && b <= (byte)'9') digits++;
            else if (b != (byte)' ' && b != (byte)'\r' && b != (byte)'\n' && b != (byte)'\t'
                && b != (byte)'.' && b != (byte)'-' && b != (byte)':' && b != (byte)'T' && b != (byte)'Z') return false;
        }
        return digits >= 6;
    }

    private static string CheckValidZipPackageHeader(byte[] head, long len,
        bool rejectOfficeInnerDirs, Stream streamOrNull, string pathOrNull) {
        if (!IsPk34(head)) return "文件头不匹配 ZIP 魔数 PK\\x03\\x04";
        if (len < 30 || head.Length < 30) return "ZIP 包头不足 30 字节，结构不完整";
        ushort fileNameLen = U16(head, 26), extraFieldLen = U16(head, 28);
        if (fileNameLen == 0) return "ZIP 本地文件头条目名为空，结构不完整";
        if (30L + (long)fileNameLen + (long)extraFieldLen > len) return "ZIP 本地文件头记录长度越出文件边界";
        if (rejectOfficeInnerDirs) {
            int avail = Math.Min((int)fileNameLen, head.Length - 30);
            string first = avail > 0 ? Encoding.ASCII.GetString(head, 30, avail) : "";
            if (avail > 0 && IsOfficeZipEntryName(first)) return "命中 Office 文档内部目录特征，拒绝作为缓存清理";
            bool isOpcFirst = avail > 0 && (AsciiFast.StartsWith(first, "[content_types].xml")
                || AsciiFast.StartsWith(first, "_rels/") || AsciiFast.StartsWith(first, "_rels\\")
                || AsciiFast.StartsWith(first, "docprops/") || AsciiFast.StartsWith(first, "docprops\\"));
            if (streamOrNull == null && string.IsNullOrEmpty(pathOrNull))
                return isOpcFirst ? "命中 OPC 压缩包头且无法检查 Central Directory，保守拒绝清理" : null;
            if (IsOfficeOpcZip(streamOrNull, pathOrNull, isOpcFirst))
                return "命中 Office OpenXML 文档包结构（Central Directory 含 word/xl/ppt/visio），拒绝作为缓存清理";
        }
        return null;
    }
    private static bool IsOfficeZipEntryName(string e) {
        return !string.IsNullOrEmpty(e) && (AsciiFast.StartsWith(e, "word/") || AsciiFast.StartsWith(e, "word\\")
            || AsciiFast.StartsWith(e, "xl/") || AsciiFast.StartsWith(e, "xl\\") || AsciiFast.StartsWith(e, "ppt/")
            || AsciiFast.StartsWith(e, "ppt\\") || AsciiFast.StartsWith(e, "visio/") || AsciiFast.StartsWith(e, "visio\\")
            || AsciiFast.StartsWith(e, "mimetype"));
    }
    private static bool IsOfficeOpcZip(Stream s, string path, bool failClosed) {
        if (s != null) return IsOfficeOpcZipStream(s, failClosed, path);
        try {
            if (string.IsNullOrEmpty(path)) return failClosed;
            using (FileStream fs = OpenNoReparseRead(path)) return IsOfficeOpcZipStream(fs, failClosed, path);
        } catch { return failClosed; }
    }
    private static byte[] ReadZipSlice(Stream s, long pos, int want, int minGot, bool chargeShort, out bool budgetDenied) {
        s.Position = pos;
        byte[] buf = ReadTrimmed(s, want);
        budgetDenied = (chargeShort || buf.Length >= minGot) && !ConsumeOpcBudget(buf.Length);
        return (buf.Length < minGot || budgetDenied) ? null : buf;
    }
    private static bool IsEocdAt(byte[] b, int pos, int limit) {
        return b[pos] == 0x50 && b[pos + 1] == 0x4B && b[pos + 2] == 0x05 && b[pos + 3] == 0x06
            && pos + 22 + U16(b, pos + 20) <= limit;
    }
    private static bool IsOfficeOpcZipStream(Stream s, bool failClosed, string pathOrNull) {
        if (s == null || !s.CanSeek) return failClosed;
        long savedPos = s.Position;
        try {
            long fileLen = s.Length, tailStart = fileLen - 22;
            if (fileLen < 22) return failClosed;
            const int MaxTailRead = 65536, MaxCdRead = 512 * 1024, MaxCdEntries = 4096;
            bool denied;
            byte[] tail = ReadZipSlice(s, tailStart, 22, 22, false, out denied);
            if (tail == null) return denied || failClosed;
            int eocd = IsEocdAt(tail, 0, 22) ? 0 : -1;
            if (eocd < 0 && fileLen > 22) {
                int maxTail = (int)Math.Min(fileLen, (long)MaxTailRead);
                tail = ReadZipSlice(s, tailStart = fileLen - maxTail, maxTail, 22, false, out denied);
                if (tail == null) return denied || failClosed;
                for (int pos = tail.Length - 22; pos >= 0; pos--) if (IsEocdAt(tail, pos, tail.Length)) { eocd = pos; break; }
            }
            if (eocd < 0) return failClosed;
            ushort totalEntries = U16(tail, eocd + 10);
            uint cdSize = U32(tail, eocd + 12), cdOffset = U32(tail, eocd + 16);
            if (totalEntries == 0xFFFF || cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu) {
                string zExt = GetLowerExt(pathOrNull);
                return failClosed || (zExt != ".nupkg" && zExt != ".vsix" && zExt != ".whl");
            }
            if (totalEntries == 0 || cdSize == 0 || (long)cdOffset + (long)cdSize > fileLen)
                return (totalEntries == 0 && cdSize > 0) || failClosed;
            int readCdLen = (int)Math.Min((long)cdSize, (long)MaxCdRead);
            byte[] cdBuf = ((long)cdOffset >= tailStart && (long)cdOffset + readCdLen <= tailStart + tail.Length)
                ? tail : ReadZipSlice(s, cdOffset, readCdLen, 46, true, out denied);
            if (cdBuf == null) return denied || failClosed;
            int p = cdBuf == tail ? (int)((long)cdOffset - tailStart) : 0, end = p + (cdBuf == tail ? readCdLen : cdBuf.Length);
            int scanned = 0, maxEntries = Math.Min((int)totalEntries, MaxCdEntries);
            bool sawKnownPkg = false;
            while (p + 46 <= end && scanned < maxEntries) {
                if (cdBuf[p] != 0x50 || cdBuf[p + 1] != 0x4B || cdBuf[p + 2] != 0x01 || cdBuf[p + 3] != 0x02) return failClosed;
                ushort nLen = U16(cdBuf, p + 28), xLen = U16(cdBuf, p + 30), cLen = U16(cdBuf, p + 32);
                if (p + 46 + nLen > end) return failClosed;
                if (nLen > 0) {
                    string entryName = Encoding.UTF8.GetString(cdBuf, p + 46, nLen);
                    if (IsOfficeZipEntryName(entryName)) return true;
                    if (AsciiFast.EndsWithRange(entryName, 0, entryName.Length, ".nuspec")
                        || AsciiFast.Equals(entryName, "extension.vsixmanifest")
                        || AsciiFast.Equals(entryName, "extension/package.json")) sawKnownPkg = true;
                }
                scanned++; p += 46 + nLen + xLen + cLen;
            }
            return failClosed && !sawKnownPkg
                && (cdSize > (uint)MaxCdRead || totalEntries > MaxCdEntries || scanned < (int)totalEntries);
        } catch { return failClosed; }
        finally { try { if (s.CanSeek) s.Position = savedPos; } catch { } }
    }
    public static ContentEvidence VerifySystemTemp(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 1, budget, cancelled, VerifySystemTempBytes);
    }
    public static string VerifySystemTempStream(string p, Stream s) { return RunStreamCore(p, s, VerifySysTempCore); }
    public static ContentEvidence VerifySystemTempBytes(string p, byte[] h, long n) { return VerifySysTempCore(p, h, n, null); }
    private static ContentEvidence VerifyTempAgeAndHeader(byte[] head, long len, double ageHours,
        int minHours, int profile, Stream s, string path, string okMsg) {
        if (ageHours < (double)minHours) return Fail("修改时间未满 " + minHours + " 小时");
        string f = CheckForbiddenHeaders(head, len, profile, s, path);
        return f != null ? Fail("含受保护文档或程序头（" + f + "）") : Ok(okMsg);
    }
    private static ContentEvidence VerifySysTempCore(string path, byte[] head, long len, Stream streamOrNull) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        bool hasTempSeg = HasSubdir(path, "temp");
        if (!hasTempSeg && !PathGuard.IsInControlledRoot(path) && !IsInInjectedRuleRoot(path, "TMP-SYSTEMP"))
            return Fail("不在受控系统或用户临时目录内");
        string name = Path.GetFileName(path) ?? "", ext = GetLowerExt(name);
        if (AsciiFast.IsOfficeDraftPrefix(name)) return Fail("命中 Office 临时草稿前缀（~$ / ~df / ~wr），拒绝授权");
        if (ArchivePreviewTempDirRegex.IsMatch(path)) return Fail("位于压缩包预览临时目录（7zO* / Rar$*），拒绝自动清理");
        double ageHours;
        if (!TryGetFileAgeHours(streamOrNull, path, out ageHours)) return Fail("无法从句柄安全读取文件修改时间");
        if (len <= 0 || head == null || head.Length == 0) return Fail("文件为空，无法确认内容");
        if (TempInstallerSandboxSubdirRegex.IsMatch(path))
            return !AllowedInstallerSandboxExts.Contains(ext) ? Fail("扩展名不在专用安装临时沙盒白名单内")
                : VerifyTempAgeAndHeader(head, len, ageHours, 48, ProfileInstallerSandbox, streamOrNull, path,
                    "专用安装或解包临时残留已满 48 小时，且排除个人文档与敏感数据头");
        bool isTmp = ext == ".tmp" || ext == ".temp", isTempLog = (ext == ".log" || ext == ".etl") && hasTempSeg;
        return (!isTmp && !isTempLog) ? Fail("扩展名或路径不符合系统临时文件规范")
            : VerifyTempAgeAndHeader(head, len, ageHours, 24, ProfileImportantForbidden, null, null,
                isTempLog ? "临时诊断日志已满 24 小时，且无受保护文档或程序头" : "修改已满 24 小时，且无受保护文档或程序头");
    }
    private static string DecodeSampleText(byte[] buf, out bool isUtf16) {
        isUtf16 = buf.Length >= 2 && buf[0] == 0xFF && buf[1] == 0xFE;
        if (isUtf16) {
            int even = (buf.Length - 2) & ~1;
            return even > 0 ? Encoding.Unicode.GetString(buf, 2, even) : "";
        }
        int off = SkipUtf8BomAndWhitespace(buf);
        return off < buf.Length ? Encoding.UTF8.GetString(buf, off, buf.Length - off) : "";
    }
    private static bool IsWerDumpExt(string ext) { return ext == ".dmp" || ext == ".mdmp" || ext == ".hdmp"; }
    public static ContentEvidence VerifyWer(string path, HashBudget budget, Func<bool> cancelled) {
        return IsWerDumpExt(GetLowerExt(path))
            ? VerifyCrashDump(path, budget, cancelled) : RunFile(path, 8, budget, cancelled, VerifyWerBytes);
    }
    public static string VerifyWerStream(string p, Stream s) { return RunStreamCore(p, s, VerifyWerCore); }
    public static ContentEvidence VerifyWerBytes(string p, byte[] h, long n) { return VerifyWerCore(p, h, n, null); }
    private static ContentEvidence VerifyWerCore(string path, byte[] head, long len, Stream streamOrNull) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        if (head == null || head.Length < 8) return Fail("文件不足 8 字节，结构不完整");
        string ext = GetLowerExt(path);
        if (ext == ".wer") {
            if (len < 12 || head.Length < 10) return Fail("WER 报告文件过短，结构不完整");
            bool isU16; ContentEvidence err;
            string txt = DecodeSampleText(head, out isU16);
            if (!isU16 && TryFailForbid(head, len, ProfileImportantForbidden, "检测到非 WER 报告头：", out err)) return err;
            if (txt.Length == 0) return Fail(isU16 ? "UTF-16LE WER 头内容为空" : "WER 报告内容为空白");
            if (AsciiFast.Contains(txt, "version=") || AsciiFast.Contains(txt, "eventtype=") || AsciiFast.Contains(txt, "sig["))
                return Ok(isU16 ? "Windows 错误报告（UTF-16LE .wer）结构校验通过" : "Windows 错误报告（.wer）结构校验通过");
            return Fail(isU16 ? "UTF-16LE 文本未匹配 Version= / EventType= / Sig[ 标识" : "文本头未匹配 Version= / EventType= / Sig[ 标识");
        }
        if (ext == ".cab")
            return (len < 36 || head.Length < 4 || !StartsWithAscii(head, "MSCF"))
                ? Fail("文件头不匹配 Microsoft Cabinet 魔数 MSCF（或不足 36 字节）") : Ok("WER 诊断归档（MSCF .cab）魔数与长度校验通过");
        if (IsWerDumpExt(ext)) {
            if (streamOrNull == null) return VerifyDumpFile(path, head, "无法打开 WER 转储文件进行完整 MDMP 流目录校验");
            try { return VerifyCrashDumpBytes(head, len, streamOrNull); }
            catch (Exception ex) { return Fail("读取 WER 转储流失败：" + ex.GetType().Name); }
        }
        return Fail("扩展名不在 WER 报告白名单（.wer / .cab / .dmp / .mdmp / .hdmp）内");
    }
    public static ContentEvidence VerifyChatCache(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 16, budget, cancelled, VerifyChatCacheBytes);
    }
    public static string VerifyChatCacheStream(string p, Stream s) { return RunStreamCore(p, s, VerifyChatCore); }
    public static ContentEvidence VerifyChatCacheBytes(string p, byte[] h, long n) { return VerifyChatCore(p, h, n, null); }
    private static ContentEvidence VerifyChatCore(string path, byte[] head, long len, Stream streamOrNull) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        if (ChatStorageLocator.IsChatProtectedUserContent(path)) return Fail("命中聊天核心数据库或聊天接收原件保护目录，严禁清理");
        string name = Path.GetFileName(path) ?? "", ext = GetLowerExt(name);
        if (CacheRoots.IsBrowserProtectedPath(name, path)) return Fail("命中受保护凭据或会话存储名称，严禁清理");
        if (AsciiFast.IsOfficeDraftPrefix(name)) return Fail("命中临时文档草稿前缀，拒绝清理");
        if (ForbiddenChatCacheExts.Contains(ext)) return Fail("锁文件、数据库、凭据私钥、程序模块或配置文件不作为聊天缓存清理");
        bool inSnsCache = ChatSnsCacheSubdirRegex.IsMatch(path);
        if (!inSnsCache && !ChatWebOrAppletSubdirRegex.IsMatch(path) && !IsInInjectedRuleRoot(path, "TMP-CHATCACHE"))
            return Fail("不在受控聊天软件纯缓存子目录内");
        ContentEvidence err;
        if (TryFailMin16(head, len, "聊天缓存文件不足 16 字节，结构不完整", out err)) return err;
        if (inSnsCache) {
            if (TryFailForbid(head, len, ProfileSnsCache, "检测到非朋友圈缓存的受保护文档或程序头：", out err)) return err;
            string mediaDesc = MatchChatMediaMagic(head);
            if (mediaDesc != null) return Ok("朋友圈媒体缓存（" + mediaDesc + "）结构校验通过");
            return HasCleanBinaryFrame24(head)
                ? Ok("朋友圈加密媒体缓存块（二进制帧头）校验通过") : Fail("内容为纯文本或未知结构，不符合朋友圈媒体缓存特征");
        }
        if (TryFailForbid(head, len, ProfileChatAppletWeb, "检测到受保护文档、数据库或程序头：", out err, streamOrNull, path)) return err;
        if (ext == ".wxapkg")
            return (StartsWithAscii(head, "V1MMWX") || (head[0] == 0xBE && head.Length >= 14 && head[13] == 0xED) || HasCleanBinaryFrame24(head))
                ? Ok("微信小程序运行包（.wxapkg）结构校验通过") : Fail(".wxapkg 文件内容为纯文本，不具备小程序二进制包特征");
        if (FastIsBlockfileShardName(name) && (HasValidBlockfilePool(TryGetParentDir(path)) || HasCleanBinaryFrame24(head)
            || MatchChatMediaMagic(head) != null || StartsWithBytes(head, 0x1F, 0x8B, 0x08)))
            return Ok("聊天软件内置网页缓存块（Blockfile）校验通过");
        ContentEvidence coreCe;
        if (TryMatchChromiumCoreMagic(path, name, head, len, true, out coreCe)) return coreCe;
        string chatMedia = MatchChatMediaMagic(head);
        if (chatMedia != null) return Ok("聊天软件纯缓存媒体项（" + chatMedia + "）校验通过");
        return (IsGzipHeader(head, len) || IsValidCleanZip(head, len, streamOrNull, path) || HasCleanBinaryFrame24(head))
            ? Ok("聊天软件纯缓存二进制数据块校验通过") : Fail("内容为纯文本或未知结构，不符合聊天软件纯缓存特征");
    }
    private static string MatchBasicImageMagic(byte[] head) {
        if (StartsWithBytes(head, 0x89, 0x50, 0x4E, 0x47)) return "PNG 图像头";
        if (StartsWithBytes(head, 0xFF, 0xD8, 0xFF)) return "JPEG 图像头";
        return (StartsWithAscii(head, "GIF87a") || StartsWithAscii(head, "GIF89a")) ? "GIF 图像头" : null;
    }
    private static string MatchChatMediaMagic(byte[] head) {
        if (head == null || head.Length < 12) return null;
        string basic = MatchBasicImageMagic(head);
        if (basic != null) return basic;
        if (StartsWithAscii(head, "RIFF") && head[8] == (byte)'W' && head[9] == (byte)'E'
            && head[10] == (byte)'B' && head[11] == (byte)'P') return "WebP 图像头";
        return (head[4] == (byte)'f' && head[5] == (byte)'t' && head[6] == (byte)'y' && head[7] == (byte)'p') ? "MP4 媒体容器头" : null;
    }
    public static ContentEvidence VerifyWinUpdate(string path, HashBudget budget, Func<bool> cancelled) {
        return RunFile(path, 16, budget, cancelled, VerifyWinUpdateBytes);
    }
    public static string VerifyWinUpdateStream(string p, Stream s) { return RunStreamCore(p, s, VerifyWinUpdCore); }
    public static ContentEvidence VerifyWinUpdateBytes(string p, byte[] h, long n) { return VerifyWinUpdCore(p, h, n, null); }
    private static ContentEvidence VerifyWinUpdCore(string path, byte[] head, long len, Stream streamOrNull) {
        if (string.IsNullOrEmpty(path)) return Fail("路径为空");
        if (SafetyPolicy.IsWinUpdateDataStorePath(path)) return Fail("命中 Windows Update DataStore 数据库目录，严禁清理");
        if (!WinUpdateDownloadSubdirRegex.IsMatch(path) && !IsInInjectedRuleRoot(path, "TMP-WINUPDATE"))
            return Fail("不在 SoftwareDistribution\\Download 受控目录内");
        string name = Path.GetFileName(path) ?? "";
        if (AsciiFast.IsOfficeDraftPrefix(name)) return Fail("命中临时文档草稿前缀，拒绝清理");
        if (ForbiddenWinUpdateExts.Contains(GetLowerExt(name))) return Fail("文档、证书、媒体、锁文件或数据库文件不作为系统更新缓存清理");
        double ageHours; ContentEvidence err;
        if (!TryGetFileAgeHours(streamOrNull, path, out ageHours)) return Fail("无法从句柄安全读取文件修改时间");
        if (ageHours < 48.0) return Fail("修改时间未满 48 小时");
        if (TryFailMin16(head, len, "文件不足 16 字节，结构不完整", out err)
            || TryFailForbid(head, len, ProfileWinUpdate, "检测到个人创作文档或受保护数据库头：", out err, streamOrNull, path)) return err;
        if (StartsWithAscii(head, "MSCF")) return Ok("Windows Update Cabinet 安装包（MSCF 头，已满 48 小时）校验通过");
        if (StartsWithAscii(head, "MSWIM")) return Ok("Windows Update 映像包（MSWIM/ESD 头，已满 48 小时）校验通过");
        if (StartsWithAscii(head, "MZ")) return Ok("Windows Update 安装组件（PE MZ 头，已满 48 小时）校验通过");
        if (StartsWithJsonPayload(head) || StartsWithWinUpdateXmlManifest(head, streamOrNull, path))
            return Ok("Windows Update 更新清单（XML/JSON 结构，已满 48 小时）校验通过");
        return (StartsWithAscii(head, "PSTREAM") || StartsWithAscii(head, "PA30") || StartsWithAscii(head, "PA19")
            || IsGzipHeader(head, len) || IsValidCleanZip(head, len, streamOrNull, path) || HasCleanBinaryFrame24(head))
            ? Ok("Windows Update 补丁数据块（二进制结构，已满 48 小时）校验通过") : Fail("内容不匹配 Windows Update 安装包、补丁块或更新清单格式");
    }
    private static bool StartsWithWinUpdateXmlManifest(byte[] head, Stream s, string path) {
        if (head == null || head.Length < 6) return false;
        byte[] sample = head;
        if (head.Length < 256) {
            if (s != null && s.CanSeek) {
                long pos = s.Position;
                try { sample = ReadStreamHead(s, 256); } catch { } finally { try { s.Position = pos; } catch { } }
            } else if (!string.IsNullOrEmpty(path)) { try { sample = ReadHead(path, 256); } catch { } }
        }
        bool isU16;
        string txt = DecodeSampleText(sample, out isU16).TrimStart();
        if (txt.Length < 5 || txt[0] != '<') return false;
        foreach (string tag in WinUpdateXmlTags) if (AsciiFast.Contains(txt, tag)) return true;
        return false;
    }
    public static ContentEvidence VerifyCacache(string path) { return VerifyCacache(path, null, null); }
    public static ContentEvidence VerifyCacache(string path, HashBudget budget, Func<bool> cancelled) {
        if (cancelled != null && cancelled()) return FailHash("内容校验已取消，未校验");
        string expected;
        if (!TryParseCacachePath(path, out expected)) return FailHash("路径不符合 cacache content-v2/sha512/xx/yy/<hash> 结构");
        if (PathGuard.HasAnyReparseComponent(path)) return FailHash("路径包含重解析点，未校验");
        FileInfo before, after;
        if (!TryGetCleanFileInfo(path, false, out before)) return FailHash("目标不存在或为重解析点");
        long len; DateTime mtimeBefore;
        try { len = before.Length; mtimeBefore = before.LastWriteTimeUtc; } catch { return FailHash("无法读取文件信息"); }
        if (len > MaxHashBytes) return FailHash("文件超过哈希校验上限（" + MaxHashBytes + " 字节）");
        HashBudget b = budget ?? HashBudget.Unlimited;
        long charge = Math.Max(len, (long)StructuredHeadBytes);
        if (!b.TryConsume(charge)) return FailHash("内容校验字节预算不足（本次需 " + charge + " 字节，剩余 " + b.Remaining + "），未校验");
        string actual, fail;
        if (!TryHashFileChunked(path, Math.Min(len, MaxHashBytes), cancelled, out actual, out fail)) return FailHash(fail);
        try {
            if (!TryGetCleanFileInfo(path, false, out after) || after.Length != len
                || Math.Abs((after.LastWriteTimeUtc - mtimeBefore).TotalSeconds) > 2)
                return FailHash("校验期间文件发生变化，未校验");
        } catch { return FailHash("校验后无法复核文件状态，未校验"); }
        return !string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase)
            ? FailHash("内容哈希与文件名不符（文件名 " + expected.Substring(0, 16) + "… vs 实际 " + actual.Substring(0, 16) + "…）")
            : Ok("SHA-512 内容哈希与文件名一致（" + expected.Substring(0, 16) + "…）", EvidenceKind.ContentAddressedHash);
    }
    public static bool TryHashFileChunked(string path, Func<bool> cancelled, out string hex, out string fail) {
        return TryHashFileChunked(path, MaxHashBytes, cancelled, out hex, out fail);
    }
    public static bool TryHashFileChunked(string path, long maxBytes, Func<bool> cancelled, out string hex, out string fail) {
        hex = ""; fail = "";
        try {
            using (FileStream fs = OpenNoReparseRead(path))
                return TryComputeSha512Stream(fs, Math.Max(0L, maxBytes), cancelled, out hex, out fail);
        } catch (Exception ex) { fail = "哈希计算失败：" + ex.GetType().Name; return false; }
    }
    private static bool TryComputeSha512Stream(Stream s, long maxBytes, Func<bool> cancelled, out string hex, out string fail) {
        hex = ""; fail = "";
        byte[] buf = new byte[HashChunkBytes];
        using (SHA512 sha = SHA512.Create()) {
            for (long totalRead = 0; ; ) {
                if (cancelled != null && cancelled()) { fail = "内容校验已取消，未校验"; return false; }
                int n = s.Read(buf, 0, buf.Length);
                if (n <= 0) break;
                if ((totalRead += n) > maxBytes) { fail = "文件超过哈希校验上限（读取中体积增长），未校验"; return false; }
                sha.TransformBlock(buf, 0, n, null, 0);
            }
            sha.TransformFinalBlock(AsciiFast.EmptyBytes, 0, 0);
            hex = BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            return true;
        }
    }
    public static bool TryParseCacachePath(string path, out string expectedHash) {
        expectedHash = "";
        string[] p = PathGuard.Canonical(path).Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        int n = p.Length;
        if (n < 6 || !AsciiFast.Equals(p[n - 4], "sha512") || !AsciiFast.Equals(p[n - 5], "content-v2")
            || !AsciiFast.Equals(p[n - 6], "_cacache") || p[n - 3].Length != 2 || p[n - 2].Length != 2 || p[n - 1].Length != 124)
            return false;
        string cand = p[n - 3] + p[n - 2] + p[n - 1];
        if (!AsciiFast.IsHexRange(cand, 0, 128)) return false;
        expectedHash = cand;
        return true;
    }
    private static string GetLowerExt(string pathOrName) {
        if (string.IsNullOrEmpty(pathOrName)) return "";
        try { return (Path.GetExtension(pathOrName) ?? "").ToLowerInvariant(); } catch { return ""; }
    }
    private static bool IsInInjectedRuleRoot(string path, string expectedRuleId) {
        if (!CacheRoots.HasInjectedForTest) return false;
        string matchedRule, matchedWhy;
        return CacheRoots.Match(path, out matchedRule, out matchedWhy)
            && string.Equals(matchedRule, expectedRuleId, StringComparison.Ordinal);
    }
    private static FileStream OpenNoReparseRead(string path) {
        if (string.IsNullOrEmpty(path)) throw new IOException("路径为空");
        IntPtr h = RulesWin32.CreateFileW(path, RulesWin32.GENERIC_READ | RulesWin32.FILE_READ_ATTRIBUTES, RulesWin32.SHARE_ALL,
            IntPtr.Zero, RulesWin32.OPEN_EXISTING, RulesWin32.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (RulesWin32.IsInvalidHandle(h)) {
            int err = Marshal.GetLastWin32Error();
            throw new IOException("无法打开文件（Win32=" + err + "）", unchecked((int)(0x80070000u | (uint)(err & 0xFFFF))));
        }
        RulesWin32.BY_HANDLE_FILE_INFORMATION info;
        if (!RulesWin32.TryGetCleanHandleFileInfo(h, out info)) {
            RulesWin32.CloseHandle(h);
            throw new IOException("目标为目录或重解析点，拒绝打开");
        }
        SafeFileHandle sfh = new SafeFileHandle(h, true);
        try { return new FileStream(sfh, FileAccess.Read); } catch { sfh.Dispose(); throw; }
    }
    private static bool TryGetFileAgeHours(Stream s, string path, out double ageHours) {
        ageHours = 0; DateTime utc; FileInfo fi;
        FileStream fs = s as FileStream;
        if (fs != null) {
            bool added = false; SafeFileHandle sfh = null;
            try {
                sfh = fs.SafeFileHandle;
                RulesWin32.BY_HANDLE_FILE_INFORMATION info;
                if (sfh == null || sfh.IsInvalid || sfh.IsClosed) return false;
                sfh.DangerousAddRef(ref added);
                if (!RulesWin32.TryGetCleanHandleFileInfo(sfh.DangerousGetHandle(), out info)) return false;
                utc = DateTime.FromFileTimeUtc(((long)info.WriteHigh << 32) | info.WriteLow);
            } catch { return false; }
            finally { if (added && sfh != null) sfh.DangerousRelease(); }
        } else if (inPrefetchedScanVerify && prefetchedWriteUtcTicks > 0L) {
            utc = new DateTime(prefetchedWriteUtcTicks, DateTimeKind.Utc);
        } else {
            if (!TryGetCleanFileInfo(path, !inPrefetchedScanVerify, out fi)) return false;
            try { utc = fi.LastWriteTimeUtc; } catch { return false; }
        }
        ageHours = (DateTime.UtcNow - utc).TotalHours;
        return true;
    }
    private static bool TryConsumeHeadBudget(HashBudget budget, Func<bool> cancelled, out string fail) {
        fail = "";
        if (cancelled != null && cancelled()) { fail = "内容校验已取消，未校验"; return false; }
        if ((budget ?? HashBudget.Unlimited).TryConsume(StructuredHeadBytes)) return true;
        fail = "内容校验字节预算不足（需 " + StructuredHeadBytes + " 字节），未校验";
        return false;
    }
    private static byte[] ReadTrimmed(Stream s, int want) {
        if (want <= 0) return AsciiFast.EmptyBytes;
        byte[] buf = new byte[want];
        int read = 0, n;
        while (read < want && (n = s.Read(buf, read, want - read)) > 0) read += n;
        if (read != want) Array.Resize(ref buf, read);
        return buf;
    }
    private static byte[] ReadHead(string path, int count) { long dummy; return ReadHead(path, count, out dummy); }
    private static byte[] ReadHead(string path, int maxBytes, out long len) {
        using (FileStream fs = OpenNoReparseRead(path)) {
            return ReadTrimmed(fs, (int)Math.Min(len = fs.Length, (long)maxBytes));
        }
    }
    private static bool ReadStructuredHead(string path, int minBytes, HashBudget budget, Func<bool> cancelled,
        out byte[] head, out long len, out string fail) {
        head = AsciiFast.EmptyBytes; len = 0;
        if (!TryConsumeHeadBudget(budget, cancelled, out fail)) return false;
        try { head = ReadHead(path, StructuredHeadBytes, out len); } catch { fail = "无法读取文件头"; return false; }
        if (head.Length < minBytes) { fail = "文件不足 " + minBytes + " 字节，结构不完整"; return false; }
        return true;
    }
    private static byte[] ReadStreamHead(Stream s, int maxBytes) {
        if (s == null || maxBytes <= 0) return AsciiFast.EmptyBytes;
        if (s.CanSeek) s.Position = 0;
        long slen = s.CanSeek ? s.Length : (long)maxBytes;
        return slen <= 0 ? AsciiFast.EmptyBytes : ReadTrimmed(s, (int)Math.Min(slen, (long)maxBytes));
    }
    private static bool IsSqliteWal(byte[] h) {
        return h != null && h.Length >= 4 && h[0] == 0x37 && h[1] == 0x7F && h[2] == 0x06 && (h[3] == 0x82 || h[3] == 0x83);
    }
    private static bool IsEseDb(byte[] h) {
        return h != null && h.Length >= 8 && h[4] == 0xEF && h[5] == 0xCD && h[6] == 0xAB && h[7] == 0x89;
    }
    private static bool IsKdbx(byte[] head) { return StartsWithBytes(head, 0x03, 0xD9, 0xA2, 0x9A); }
    private static bool StartsWithTextBom(byte[] head) {
        return StartsWithBytes(head, 0xEF, 0xBB, 0xBF) || StartsWithBytes(head, 0xFF, 0xFE) || StartsWithBytes(head, 0xFE, 0xFF);
    }
    private static string CheckForbiddenHeaders(byte[] head, long len, int flags, Stream streamOrNull, string pathOrNull) {
        if (head == null || head.Length == 0) return null;
        bool isPk34 = IsPk34(head), isPkEmpty = !isPk34
            && (StartsWithBytes(head, 0x50, 0x4B, 0x05, 0x06) || StartsWithBytes(head, 0x50, 0x4B, 0x07, 0x08));
        if ((flags & (DenyZipAllDoc | DenyZipAllArchive)) != 0 && (isPk34 || isPkEmpty))
            return (flags & DenyZipAllDoc) != 0 ? "ZIP 或 Office OpenXML 文档头（PK）" : "ZIP 或 Office OpenXML 压缩包头（PK）";
        if ((flags & DenyZipValidateOffice) != 0 && (isPk34 || isPkEmpty)) {
            string zipErr = isPk34 ? CheckValidZipPackageHeader(head, len, true, streamOrNull, pathOrNull) : "空或分卷 ZIP 头（PK）";
            if (zipErr != null) return zipErr;
        }
        if (StartsWithBytes(head, 0xD0, 0xCF, 0x11, 0xE0)) return "Office OLE2 复合文档头";
        if ((flags & DenyPeMz) != 0 && StartsWithAscii(head, "MZ")) return "PE 可执行程序或动态库头（MZ）";
        if (StartsWithAscii(head, "SQLite") || IsSqliteWal(head)) return "SQLite 数据库或 WAL 头";
        if ((flags & DenyRichMediaAndEse) != 0 && IsEseDb(head)) return "Windows ESE (DataStore.edb) 数据库头";
        if ((flags & Deny7z) != 0 && StartsWithBytes(head, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) return "7z 压缩包头";
        string media = ((flags & DenyBasicImages) != 0 ? MatchBasicImageMagic(head) : null)
            ?? ((flags & DenyRichMediaAndEse) != 0 ? MatchChatMediaMagic(head) : null);
        if (media != null) return media;
        for (int i = 0; i < ForbiddenAsciiPairs.Length; i += 2)
            if (StartsWithAscii(head, ForbiddenAsciiPairs[i])) return ForbiddenAsciiPairs[i + 1];
        if (IsKdbx(head)) return "KeePass 密码库头（KDBX）";
        return (head.Length >= 7 && head[0] == 0x30 && head[1] == 0x82 && head[4] == 0x02 && head[5] == 0x01 && head[6] == 0x03)
            ? "PKCS#12 证书私钥头" : null;
    }
    private static bool StartsWithBytes(byte[] head, params byte[] prefix) {
        if (head == null || prefix == null || head.Length < prefix.Length) return false;
        for (int i = 0; i < prefix.Length; i++) if (head[i] != prefix[i]) return false;
        return true;
    }
    private static bool StartsWithAscii(byte[] head, string ascii) {
        if (head == null || ascii == null || head.Length < ascii.Length) return false;
        for (int i = 0; i < ascii.Length; i++) if (head[i] != (byte)ascii[i]) return false;
        return true;
    }
    private static bool StartsWithAnyAscii(byte[] head, string[] magics) {
        for (int i = 0; i < magics.Length; i++) if (StartsWithAscii(head, magics[i])) return true;
        return false;
    }
    private static bool IsAllSameByte(byte[] head) {
        if (head == null || head.Length == 0) return true;
        for (int i = 1; i < head.Length; i++) if (head[i] != head[0]) return false;
        return true;
    }
    private static bool HasBinaryFraming(byte[] head, int count) {
        if (head == null || head.Length == 0) return false;
        for (int i = 0, n = Math.Min(head.Length, count); i < n; i++) {
            byte b = head[i];
            if (b < 0x20 && b != (byte)'\t' && b != (byte)'\r' && b != (byte)'\n') return true;
        }
        return false;
    }
    private static int SkipUtf8BomAndWhitespace(byte[] h) {
        int i = (h.Length >= 3 && h[0] == 0xEF && h[1] == 0xBB && h[2] == 0xBF) ? 3 : 0;
        while (i < h.Length && (h[i] == (byte)' ' || h[i] == (byte)'\t' || h[i] == (byte)'\r' || h[i] == (byte)'\n')) i++;
        return i;
    }
    private static bool StartsWithJsonPayload(byte[] head) {
        int i = SkipUtf8BomAndWhitespace(head);
        if (i >= head.Length || (head[i] != (byte)'{' && head[i] != (byte)'[')) return false;
        for (int k = i + 1; k < head.Length; k++)
            if (head[k] == (byte)'"' || head[k] == (byte)':' || head[k] == (byte)'}' || head[k] == (byte)']') return true;
        return false;
    }
    private static bool StartsWithMarkupTag(byte[] head, string tag1, string tag2) {
        int i = SkipUtf8BomAndWhitespace(head);
        if (i + 5 > head.Length || head[i] != (byte)'<') return false;
        string s = Encoding.ASCII.GetString(head, i, Math.Min(16, head.Length - i));
        return AsciiFast.StartsWith(s, tag1.ToLowerInvariant()) || AsciiFast.StartsWith(s, tag2.ToLowerInvariant());
    }
}
