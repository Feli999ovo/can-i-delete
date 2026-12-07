using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

internal struct CanonPrefix {
    public string CanonDir, PrefixWithSep;
    public int CanonLen;
    public char LastCharLower;
    public bool EndsWithSlash;
    public static CanonPrefix Create(string canon) {
        bool endsSlash = canon.Length > 0 && canon[canon.Length - 1] == '\\';
        return new CanonPrefix {
            CanonDir = canon, CanonLen = canon.Length, EndsWithSlash = endsSlash,
            LastCharLower = canon.Length > 0 ? AsciiFast.ToLower(canon[canon.Length - 1]) : '\0',
            PrefixWithSep = endsSlash ? canon : (canon + Path.DirectorySeparatorChar)
        };
    }
    public bool Matches(string p, int pLen) {
        if (pLen > CanonLen)
            return !EndsWithSlash
                ? (p[CanonLen] == '\\' && AsciiFast.ToLower(p[CanonLen - 1]) == LastCharLower
                    && string.Compare(p, 0, CanonDir, 0, CanonLen, StringComparison.OrdinalIgnoreCase) == 0)
                : p.StartsWith(PrefixWithSep, StringComparison.OrdinalIgnoreCase);
        return pLen == CanonLen && AsciiFast.ToLower(p[CanonLen - 1]) == LastCharLower
            && string.Equals(p, CanonDir, StringComparison.OrdinalIgnoreCase);
    }
}

public enum LockState { Free, Occupied, Unknown }
public sealed class ScanItem {
    public string Path = "", Name = "";
    public bool IsDirectory, IsReparse, SizeComplete = true, HasChildren;
    public long Bytes;
    public int Days;
    public DateTime LastWriteUtc;
    public FileIdentity Id;
}
public struct FileIdentity {
    public bool Ok;
    public uint VolumeSerial, IndexHigh, IndexLow;
    public ulong Index { get { return ((ulong)IndexHigh << 32) | IndexLow; } }
    public bool SameAs(FileIdentity o) {
        return Ok && o.Ok && VolumeSerial == o.VolumeSerial && IndexHigh == o.IndexHigh && IndexLow == o.IndexLow;
    }
    public override string ToString() { return Ok ? (VolumeSerial.ToString("X8") + ":" + Index.ToString("X16")) : "unknown"; }
    internal static FileIdentity FromInfo(RulesWin32.BY_HANDLE_FILE_INFORMATION i) {
        return new FileIdentity {
            Ok = true, VolumeSerial = i.VolumeSerialNumber, IndexHigh = i.FileIndexHigh, IndexLow = i.FileIndexLow
        };
    }
}

public static class FileIdentityProbe {
    [ThreadStatic] private static byte[] tlsPrefetchBuf64;
    internal static LockState TryOpenExclusiveNoReparse(string path, uint access,
        out IntPtr h, out RulesWin32.BY_HANDLE_FILE_INFORMATION info) {
        info = default(RulesWin32.BY_HANDLE_FILE_INFORMATION);
        h = RulesWin32.CreateFileW(path, access, 0, IntPtr.Zero,
            RulesWin32.OPEN_EXISTING, RulesWin32.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
        if (RulesWin32.IsInvalidHandle(h)) {
            int err = Marshal.GetLastWin32Error();
            h = IntPtr.Zero;
            return RulesWin32.ClassifyOpenFailure(err);
        }
        return (!RulesWin32.GetFileInformationByHandle(h, out info)
            || (info.FileAttributes & RulesWin32.FILE_ATTR_REPARSE_POINT) != 0) ? LockState.Unknown : LockState.Free;
    }
    internal static LockState ProbeLockAndPrefetch(string p, FileAttributes a, out FileIdentity id, out byte[] h, out long len) {
        DateTime ignored;
        return ProbeLockAndPrefetch(p, a, out id, out h, out len, out ignored);
    }
    internal static LockState ProbeLockAndPrefetch(string path, FileAttributes knownAttrs,
        out FileIdentity id, out byte[] head, out long fileLen, out DateTime writeUtc) {
        id = new FileIdentity(); head = null; fileLen = 0; writeUtc = DateTime.MinValue;
        if (string.IsNullOrEmpty(path)) return LockState.Unknown;
        const uint access = RulesWin32.FILE_READ_DATA | RulesWin32.FILE_READ_ATTRIBUTES | RulesWin32.SYNCHRONIZE;
        IntPtr h = IntPtr.Zero;
        try {
            RulesWin32.BY_HANDLE_FILE_INFORMATION info;
            LockState st = TryOpenExclusiveNoReparse(path, access, out h, out info);
            if (st != LockState.Free)
                return h == IntPtr.Zero ? (st == LockState.Occupied ? LockState.Occupied : LockProbe.Probe(path)) : st;
            if ((info.FileAttributes & RulesWin32.FILE_ATTR_DIRECTORY) != 0) return LockState.Free;
            id = FileIdentity.FromInfo(info);
            fileLen = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
            long rawFt = ((long)info.WriteHigh << 32) | info.WriteLow;
            if (rawFt > 0L && rawFt <= 2650467743999999999L) writeUtc = DateTime.FromFileTimeUtc(rawFt);
            if (fileLen <= 0) head = AsciiFast.EmptyBytes;
            else {
                int want = (int)Math.Min(fileLen, (long)ContentVerifier.StructuredHeadBytes);
                byte[] buf = want == ContentVerifier.StructuredHeadBytes
                    ? (tlsPrefetchBuf64 ?? (tlsPrefetchBuf64 = new byte[ContentVerifier.StructuredHeadBytes])) : new byte[want];
                uint got;
                if (RulesWin32.ReadFile(h, buf, (uint)want, out got, IntPtr.Zero)) {
                    if ((int)got == want) head = buf;
                    else { byte[] trimmed = new byte[(int)got]; Array.Copy(buf, trimmed, (int)got); head = trimmed; }
                }
            }
            return LockState.Free;
        } catch {
            id = new FileIdentity(); head = null; writeUtc = DateTime.MinValue;
            return LockProbe.Probe(path);
        } finally { RulesWin32.CloseIfValid(h); }
    }
    public static FileIdentity Capture(string path) {
        if (string.IsNullOrEmpty(path)) return new FileIdentity();
        IntPtr h = IntPtr.Zero;
        try {
            uint flags = RulesWin32.FILE_FLAG_BACKUP_SEMANTICS | RulesWin32.FILE_FLAG_OPEN_REPARSE_POINT;
            h = RulesWin32.CreateFileW(path, RulesWin32.FILE_READ_ATTRIBUTES, RulesWin32.SHARE_ALL,
                IntPtr.Zero, RulesWin32.OPEN_EXISTING, flags, IntPtr.Zero);
            RulesWin32.BY_HANDLE_FILE_INFORMATION info;
            if (!RulesWin32.IsInvalidHandle(h) && RulesWin32.GetFileInformationByHandle(h, out info)
                && (info.FileAttributes & RulesWin32.FILE_ATTR_REPARSE_POINT) == 0)
                return FileIdentity.FromInfo(info);
            return new FileIdentity();
        } catch { return new FileIdentity(); }
        finally { RulesWin32.CloseIfValid(h); }
    }
}
public static class PathGuard {
    private sealed class ControlledSnapshot { public CanonPrefix[] Entries; public long CreatedStamp; }
    private static readonly long ControlledRootsTtlStamps = Math.Max(1L, Stopwatch.Frequency * 5L);
    private static readonly object controlledGate = new object();
    private static volatile ControlledSnapshot currentControlled;
    [ThreadStatic] private static char[] tlsFinalPathChars;
    [ThreadStatic] private static int tlsControlledTickSkip;
    internal static void InvalidateControlledRootsCache() {
        lock (controlledGate) { currentControlled = null; }
        SafetyPolicy.ClearScanDirReparseCache();
    }
    public static bool IsLocalDrivePath(string path) {
        if (string.IsNullOrEmpty(path) || path.Length < 3) return false;
        char d = path[0];
        return ((d >= 'A' && d <= 'Z') || (d >= 'a' && d <= 'z')) && path[1] == ':' && (path[2] == '\\' || path[2] == '/');
    }
    private static bool IsBadPathChar(char c) {
        return c < 32 || c == ':' || c == '"' || c == '<' || c == '>' || c == '|' || c == '*' || c == '?';
    }
    internal static bool IsCleanExistingDir(string p) {
        return !string.IsNullOrEmpty(p) && Directory.Exists(p) && !HasAnyReparseComponent(p);
    }
    internal static bool Overlaps(string canonA, string rawOrCanonB) {
        string b = string.IsNullOrEmpty(rawOrCanonB) ? "" : Canonical(rawOrCanonB);
        return b.Length > 0 && (IsInside(b, canonA) || IsInside(canonA, b));
    }
    internal static string NormalizeDevicePath(string raw, bool expandStripped) {
        if (string.IsNullOrEmpty(raw)) return "";
        string canon = CanonicalFast(raw);
        if (canon.Length > 0) return canon;
        string s = raw.Trim();
        if (s.StartsWith("\\\\?\\UNC\\", StringComparison.OrdinalIgnoreCase)) return s;
        if (!s.StartsWith("\\\\?\\", StringComparison.Ordinal) && !s.StartsWith("\\\\.\\", StringComparison.Ordinal)) return s;
        string stripped = s.Substring(4), sc = expandStripped ? Canonical(stripped) : "";
        return sc.Length > 0 ? sc : stripped;
    }
    private static string CanonicalLexical(string path) {
        if (string.IsNullOrEmpty(path)) return "";
        string s = path.Trim();
        if (!IsLocalDrivePath(s)) return "";
        for (int i = 2; i < s.Length; i++) if (IsBadPathChar(s[i])) return "";
        try {
            string full = Path.GetFullPath(s);
            if (!IsLocalDrivePath(full) || full.IndexOf(':', 2) >= 0) return "";
            if (full.Length == 3 && full[1] == ':' && full[2] == '\\') return full;
            string trimmed = full.TrimEnd('\\', '/');
            return (trimmed.Length == 2 && trimmed[1] == ':') ? (trimmed + "\\") : trimmed;
        } catch { return ""; }
    }
    private static string ExpandLongPathCore(string lex) {
        if (string.IsNullOrEmpty(lex) || (lex.Length == 3 && lex[1] == ':' && lex[2] == '\\')) return lex ?? "";
        List<string> tail = null;
        for (string cur = lex; cur.Length > 3; ) {
            string exp = "";
            try {
                uint cap = (uint)Math.Max(260, cur.Length + 64);
                StringBuilder sb = new StringBuilder((int)cap);
                uint ret = RulesWin32.GetLongPathNameW(cur, sb, cap);
                if (ret >= cap && ret <= 32768) {
                    cap = ret + 2; sb = new StringBuilder((int)cap);
                    ret = RulesWin32.GetLongPathNameW(cur, sb, cap);
                }
                if (ret > 0 && ret < cap) exp = sb.ToString(0, (int)ret);
            } catch { }
            if (exp.Length > 0) {
                string rebuilt = exp.TrimEnd('\\', '/');
                for (int i = tail == null ? -1 : tail.Count - 1; i >= 0; i--) rebuilt = rebuilt + "\\" + tail[i];
                string norm = CanonicalLexical(rebuilt);
                return norm.Length > 0 ? norm : lex;
            }
            int sep = cur.LastIndexOf('\\');
            if (sep <= 2) break;
            if (tail == null) tail = new List<string>();
            tail.Add(cur.Substring(sep + 1));
            cur = cur.Substring(0, sep);
        }
        return lex;
    }
    public static bool TryGetLongCanonicalPath(string path, out string longCanonical) {
        longCanonical = ExpandLongPathCore(CanonicalLexical(path));
        return longCanonical.Length > 0;
    }
    internal static bool VerifyFinalDosPathEquals(IntPtr handle, string expectedLongPath) {
        string actual;
        return !string.IsNullOrEmpty(expectedLongPath) && TryGetFinalDosPath(handle, out actual)
            && string.Equals(actual, expectedLongPath, StringComparison.OrdinalIgnoreCase);
    }
    public static bool TryGetFinalDosPath(IntPtr handle, out string finalDosPath) {
        finalDosPath = "";
        try {
            if (RulesWin32.IsInvalidHandle(handle)) return false;
            char[] buf = tlsFinalPathChars ?? (tlsFinalPathChars = new char[1024]);
            uint ret = RulesWin32.GetFinalPathNameByHandleChars(handle, buf, (uint)buf.Length, RulesWin32.FILE_NAME_NORMALIZED);
            if (ret >= (uint)buf.Length && ret <= 32768) {
                buf = new char[ret + 2];
                ret = RulesWin32.GetFinalPathNameByHandleChars(handle, buf, (uint)buf.Length, RulesWin32.FILE_NAME_NORMALIZED);
            }
            if (ret == 0 || ret >= (uint)buf.Length) return false;
            int start = 0, len = (int)ret;
            if (ret >= 8 && buf[0] == '\\' && buf[1] == '\\' && buf[2] == '?' && buf[3] == '\\') {
                if ((buf[4] == 'U' || buf[4] == 'u') && (buf[5] == 'N' || buf[5] == 'n')
                    && (buf[6] == 'C' || buf[6] == 'c') && buf[7] == '\\') return false;
                start = 4; len -= 4;
            }
            if (len > 3 && buf[start + len - 1] == '\\') len--;
            if (len < 3) return false;
            string raw = new string(buf, start, len);
            string norm = IsLocalDrivePath(raw) ? CanonicalLexical(raw) : "";
            if (norm.Length == 0 || !IsLocalDrivePath(norm)) return false;
            finalDosPath = norm;
            return true;
        } catch { return false; }
    }
    public static string Canonical(string path) {
        string lex = CanonicalLexical(path);
        if (lex.Length == 0) return "";
        for (int idx = lex.IndexOf('~'); idx >= 0; idx = lex.IndexOf('~', idx + 1))
            if (idx + 1 < lex.Length && lex[idx + 1] >= '0' && lex[idx + 1] <= '9') {
                string expanded = ExpandLongPathCore(lex);
                return expanded.Length > 0 ? expanded : lex;
            }
        return lex;
    }
    internal static string CanonicalFast(string path) {
        return string.IsNullOrEmpty(path) ? "" : (IsAlreadyCanonicalDrivePath(path) ? path : Canonical(path));
    }
    private static bool IsAlreadyCanonicalDrivePath(string path) {
        int len = path.Length;
        if (len < 4 || !IsLocalDrivePath(path) || path[2] != '\\') return false;
        char last = path[len - 1], prev = '\\';
        if (last == '\\' || last == '/' || last == ' ' || last == '.') return false;
        for (int i = 3; i < len; i++) {
            char c = path[i];
            if (c == '/' || IsBadPathChar(c)) return false;
            if (c == '~' && i + 1 < len && path[i + 1] >= '0' && path[i + 1] <= '9') return false;
            if (c == '\\' && (prev == '\\' || prev == ' ' || prev == '.')) return false;
            if (c == '.' && prev == '\\' && (i + 1 == len || path[i + 1] == '\\'
                || (path[i + 1] == '.' && (i + 2 == len || path[i + 2] == '\\')))) return false;
            prev = c;
        }
        return true;
    }
    public static bool IsInside(string root, string path) {
        string r = CanonicalFast(root), p = CanonicalFast(path);
        if (r.Length == 0 || p.Length == 0 || p.Length < r.Length) return false;
        if (p.Length == r.Length) return string.Equals(r, p, StringComparison.OrdinalIgnoreCase);
        return r[r.Length - 1] == Path.DirectorySeparatorChar
            ? p.StartsWith(r, StringComparison.OrdinalIgnoreCase)
            : (p[r.Length] == Path.DirectorySeparatorChar && p.StartsWith(r, StringComparison.OrdinalIgnoreCase));
    }
    public static bool IsReparsePoint(string path) {
        if (string.IsNullOrEmpty(path)) return true;
        try { return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0; } catch { return true; }
    }
    public static bool HasAnyReparseComponent(string path) {
        string canon = Canonical(path);
        if (canon.Length == 0 || !IsLocalDrivePath(canon)) return true;
        try {
            for (int idx = 0, len = canon.Length; ; ) {
                int nextSep = idx == 0 ? (len > 3 ? 2 : -1) : canon.IndexOf('\\', idx);
                string part = idx == 0 ? canon.Substring(0, 3) : (nextSep < 0 ? canon : canon.Substring(0, nextSep));
                uint attr = RulesWin32.GetFileAttributesW(part);
                if (attr == RulesWin32.INVALID_FILE_ATTRIBUTES) {
                    int err = Marshal.GetLastWin32Error();
                    return err != RulesWin32.ERROR_FILE_NOT_FOUND && err != RulesWin32.ERROR_PATH_NOT_FOUND;
                }
                if ((attr & RulesWin32.FILE_ATTR_REPARSE_POINT) != 0) return true;
                if (nextSep < 0 || (idx = nextSep + 1) >= len) return false;
            }
        } catch { return true; }
    }
    public static bool IsFixedLocalDrive(string path) {
        try {
            string p = CanonicalFast(path);
            string root = (p.Length > 0 && IsLocalDrivePath(p)) ? Path.GetPathRoot(p) : null;
            return !string.IsNullOrEmpty(root) && new DriveInfo(root).DriveType == DriveType.Fixed;
        } catch { return false; }
    }
    public static string[] ControlledRoots() {
        CanonPrefix[] entries = GetControlledCached();
        string[] copy = new string[entries.Length];
        for (int i = 0; i < entries.Length; i++) copy[i] = entries[i].CanonDir;
        return copy;
    }
    private static CanonPrefix[] GetControlledCached() {
        ControlledSnapshot fast = currentControlled;
        if (fast != null) {
            long elapsed = (((++tlsControlledTickSkip) & 255) == 0) ? (Stopwatch.GetTimestamp() - fast.CreatedStamp) : 0L;
            if ((ulong)elapsed < (ulong)ControlledRootsTtlStamps) return fast.Entries;
        }
        List<string> roots = new List<string>(2);
        string t1 = Canonical(Path.GetTempPath());
        if (t1.Length > 0) roots.Add(t1);
        try {
            string t2 = Canonical(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
            if (t2.Length > 0 && !roots.Contains(t2)) roots.Add(t2);
        } catch { }
        CanonPrefix[] built = new CanonPrefix[roots.Count];
        for (int i = 0; i < roots.Count; i++) built[i] = CanonPrefix.Create(roots[i]);
        ControlledSnapshot snap = new ControlledSnapshot { Entries = built, CreatedStamp = Stopwatch.GetTimestamp() };
        lock (controlledGate) { currentControlled = snap; }
        return built;
    }
    public static bool IsInControlledRoot(string path) {
        string p = CanonicalFast(path);
        if (p.Length == 0) return false;
        CanonPrefix[] entries = GetControlledCached();
        for (int i = 0; i < entries.Length; i++) if (entries[i].Matches(p, p.Length)) return true;
        return false;
    }
    public static bool HasReparseAncestor(string root, string path) {
        string r = Canonical(root), p = Canonical(path);
        if (r.Length == 0 || p.Length == 0 || !IsInside(r, p) || IsReparsePoint(r)) return true;
        if (string.Equals(r, p, StringComparison.OrdinalIgnoreCase)) return false;
        int startIdx = r[r.Length - 1] == '\\' ? r.Length : (r.Length + 1), nextSep;
        for (int idx = startIdx; idx < p.Length && (nextSep = p.IndexOf('\\', idx)) >= 0; idx = nextSep + 1)
            if (IsReparsePoint(p.Substring(0, nextSep))) return true;
        return false;
    }
}

public static class CacheRoots {
    public sealed class Root { public string RuleId, Directory, Why; }
    private static string[] BuildSegTable(List<string> items) {
        int size = 32;
        while (size < items.Count * 2) size <<= 1;
        int mask = size - 1;
        string[] table = new string[size];
        for (int i = 0; i < items.Count; i++) {
            if (string.IsNullOrEmpty(items[i])) continue;
            string low = items[i].ToLowerInvariant();
            int slot = AsciiFast.HashRangeLower(low, 0, low.Length) & mask;
            while (table[slot] != null && table[slot] != low) slot = (slot + 1) & mask;
            table[slot] = low;
        }
        return table;
    }
    private static bool SegTableContains(string[] table, string str, int start, int len) {
        int mask = table.Length - 1, slot = AsciiFast.HashRangeLower(str, start, len) & mask;
        while (table[slot] != null) {
            if (table[slot].Length == len && AsciiFast.EqualsRange(str, start, table[slot])) return true;
            slot = (slot + 1) & mask;
        }
        return false;
    }
    private static void AddWithSuffixes(List<string> list, string csv, params string[] suffixes) {
        string[] names = csv.Split(',');
        for (int i = 0; i < names.Length; i++) {
            list.Add(names[i]);
            for (int k = 0; k < suffixes.Length; k++) list.Add(names[i] + suffixes[k]);
        }
    }
    private static string[] BuildBrowserProtectedTable() {
        List<string> list = new List<string>(112);
        AddWithSuffixes(list, "Cookies,Login Data,Login Data For Account,Web Data,History,Favicons,cookies.sqlite,places.sqlite,formhistory.sqlite,webappsstore.sqlite,favicons.sqlite", "-journal", "-wal", "-shm");
        AddWithSuffixes(list, "DIPS,permissions.sqlite,content-prefs.sqlite", "-wal", "-shm");
        list.AddRange(("Extension Cookies,Extension Cookies-journal,Local State,Network Persistent State,TransportSecurity,Bookmarks,Bookmarks.bak,Bookmarks.msbak,Preferences,Secure Preferences,"
            + "Local Storage,Session Storage,Sessions,IndexedDB,Sync Data,Extensions,Local Extension Settings,Sync Extension Settings,Service Worker,blob_storage,File System,databases,SharedStorage,"
            + "Collections,Top Sites,Shortcuts,Visited Links,Trust Tokens,key4.db,key3.db,logins.json,logins-backup.json,cert9.db,cert8.db,pkcs11.txt,secmod.db,signons.sqlite,prefs.js,user.js,"
            + "storage,storage.sqlite,extensions.json,bookmarkbackups,containers.json,signedInUser.json,sessionCheckpoints.json").Split(','));
        return BuildSegTable(list);
    }
    private static readonly string[] BrowserProtectedTable = BuildBrowserProtectedTable();
    private static readonly string[] AppProtectedTable = BuildSegTable(
        new List<string>("storage.json,settings.json,keybindings.json,argv.json,config.json,workspaceStorage,globalStorage,snippets".Split(',')));
    private static readonly string[] EditorParentTable = BuildSegTable(
        new List<string>("code,code - insiders,cursor,vscodium,windsurf".Split(',')));
    private sealed class CompiledRoot {
        public CanonPrefix Prefix; public string RuleId, Why; public bool Injected; public int OrderIndex;
    }
    private sealed class CompiledRootsSnapshot { public CompiledRoot[] Roots; public int ExistingGen, InjectedGen; }
    private struct ParentMatchSlot {
        public CompiledRootsSnapshot Snap; public string SamplePath, RuleId, Why, RootDir; public int ParentLen; public bool Hit;
    }
    private struct BrowserDirSlot { public string SamplePath; public int ParentLen; public byte State; }
    private static readonly object cacheGate = new object();
    private static readonly List<Root> injected = new List<Root>();
    private static volatile bool hasInjectedFlag;
    private static volatile int injectedGeneration = 1;
    private static volatile CompiledRootsSnapshot currentCompiledRoots;
    [ThreadStatic] private static ParentMatchSlot[] tlsParentMatchSlots;
    [ThreadStatic] private static BrowserDirSlot[] tlsBrowserDirSlots;
    internal static int CurrentInjectedGeneration { get { return injectedGeneration; } }
    internal static bool HasInjectedForTest { get { return hasInjectedFlag; } }
    public static Root[] Existing() { return CacheRuleRegistry.DiscoverExistingRoots(); }
    internal static void InvalidateCompiledCache() {
        lock (cacheGate) { currentCompiledRoots = null; }
        tlsParentMatchSlots = null;
    }
    public static bool IsBrowserProtectedPath(string name, string fullPath) {
        if (!string.IsNullOrEmpty(name) && MatchesBrowserProtectedRange(name, 0, name.Length)) return true;
        if (string.IsNullOrEmpty(fullPath)) return false;
        int len = fullPath.Length, lastSep = AsciiFast.LastSep(fullPath, len - 1);
        if (lastSep <= 2) return HasBrowserProtectedSegment(fullPath, len);
        if (len > lastSep + 1 && MatchesBrowserProtectedRange(fullPath, lastSep + 1, len - lastSep - 1)) return true;
        BrowserDirSlot[] bSlots = tlsBrowserDirSlots ?? (tlsBrowserDirSlots = new BrowserDirSlot[2048]);
        int bBase = (AsciiFast.HashPrefix(fullPath, lastSep, 32, 16) & 1023) << 1;
        for (int w = 0; w < 2; w++) {
            BrowserDirSlot bs = bSlots[bBase + w];
            if (bs.State != 0 && bs.ParentLen == lastSep && AsciiFast.SamePrefixIgnoreCase(fullPath, bs.SamplePath, lastSep))
                return bs.State == 2;
        }
        bool dirProt = HasBrowserProtectedSegment(fullPath, lastSep);
        bSlots[bBase + 1] = bSlots[bBase];
        bSlots[bBase] = new BrowserDirSlot { SamplePath = fullPath, ParentLen = lastSep, State = dirProt ? (byte)2 : (byte)1 };
        return dirProt;
    }
    private static bool HasBrowserProtectedSegment(string s, int limit) {
        int pos = 0, segStart, segLen;
        while (AsciiFast.NextSegment(s, limit, ref pos, out segStart, out segLen))
            if (MatchesBrowserProtectedRange(s, segStart, segLen)) return true;
        return false;
    }
    private static bool MatchesBrowserProtectedRange(string s, int start, int segLen) {
        return (segLen >= 12 && AsciiFast.EqualsRange(s, start, "sessionstore"))
            || SegTableContains(BrowserProtectedTable, s, start, segLen);
    }
    public static bool IsAppProtectedPath(string name, string fullPath) {
        if (IsBrowserProtectedPath(name, fullPath)
            || (!string.IsNullOrEmpty(name) && MatchesAppProtectedRange(name, 0, name.Length))) return true;
        if (string.IsNullOrEmpty(fullPath)) return false;
        int pos = 0, len = fullPath.Length, prevStart = -1, prevLen = 0, segStart, segLen;
        while (AsciiFast.NextSegment(fullPath, len, ref pos, out segStart, out segLen)) {
            if (MatchesAppProtectedRange(fullPath, segStart, segLen)) return true;
            if (AsciiFast.SegEquals(fullPath, segStart, segLen, "user") && prevStart >= 0
                && SegTableContains(EditorParentTable, fullPath, prevStart, prevLen)) return true;
            prevStart = segStart; prevLen = segLen;
        }
        return false;
    }
    private static bool MatchesAppProtectedRange(string s, int start, int segLen) {
        return (segLen >= 11 && AsciiFast.EqualsRange(s, start, "state.vscdb")) || SegTableContains(AppProtectedTable, s, start, segLen);
    }
    public static void InjectForTest(string ruleId, string dir) {
        string canon = PathGuard.Canonical(dir);
        lock (cacheGate) {
            injected.Add(new Root { RuleId = ruleId, Directory = canon, Why = "（测试注入）" });
            hasInjectedFlag = injected.Count > 0; injectedGeneration++; currentCompiledRoots = null;
        }
        tlsParentMatchSlots = null;
        ContentVerifier.ClearDirectoryVerifyCache();
    }
    public static void ClearInjectedForTest() {
        lock (cacheGate) { injected.Clear(); hasInjectedFlag = false; injectedGeneration++; currentCompiledRoots = null; }
        tlsParentMatchSlots = null;
        CacheRuleRegistry.ClearQuickScanRootsForTest();
    }
    internal static string[] GetInjectedDirectoriesForTest() {
        lock (cacheGate) {
            string[] dirs = new string[injected.Count];
            for (int i = 0; i < injected.Count; i++) dirs[i] = injected[i].Directory;
            return dirs;
        }
    }
    public static string[] ScanDirectories() {
        CompiledRoot[] all = GetCompiledRootsSnapshot().Roots;
        string[] paths = new string[all.Length];
        for (int i = 0; i < all.Length; i++) paths[i] = all[i].Prefix.CanonDir;
        return paths;
    }
    private static void AddCompiledRoot(List<CompiledRoot> list, Root r, bool isInjected, int index) {
        string canon = r == null ? "" : PathGuard.CanonicalFast(r.Directory);
        if (canon.Length > 0)
            list.Add(new CompiledRoot {
                Prefix = CanonPrefix.Create(canon), RuleId = r.RuleId, Why = r.Why, Injected = isInjected, OrderIndex = index
            });
    }
    private static CompiledRootsSnapshot GetCompiledRootsSnapshot() {
        int exGen;
        Root[] existing = CacheRuleRegistry.DiscoverExistingRootsCached(out exGen);
        CompiledRootsSnapshot fast = currentCompiledRoots;
        if (exGen > 0 && fast != null && fast.ExistingGen == exGen && fast.InjectedGen == injectedGeneration) return fast;
        lock (cacheGate) {
            CompiledRootsSnapshot s = currentCompiledRoots;
            if (exGen > 0 && s != null && s.ExistingGen == exGen && s.InjectedGen == injectedGeneration) return s;
            List<CompiledRoot> list = new List<CompiledRoot>(injected.Count + existing.Length);
            for (int i = 0; i < injected.Count; i++) AddCompiledRoot(list, injected[i], true, i);
            for (int i = 0; i < existing.Length; i++) AddCompiledRoot(list, existing[i], false, i);
            CompiledRoot[] sorted = list.ToArray();
            Array.Sort(sorted, delegate(CompiledRoot a, CompiledRoot b) {
                int lenCmp = b.Prefix.CanonLen.CompareTo(a.Prefix.CanonLen);
                return lenCmp != 0 ? lenCmp
                    : (a.Injected != b.Injected ? (a.Injected ? -1 : 1) : a.OrderIndex.CompareTo(b.OrderIndex));
            });
            s = new CompiledRootsSnapshot { Roots = sorted, ExistingGen = exGen, InjectedGen = injectedGeneration };
            if (exGen > 0) currentCompiledRoots = s;
            return s;
        }
    }
    private static void StoreParentSlot(ParentMatchSlot[] slots, int baseIdx, CompiledRootsSnapshot snap,
        string p, int lastSep, bool hit, string ruleId, string why, string rootDir) {
        slots[baseIdx + 1] = slots[baseIdx];
        slots[baseIdx] = new ParentMatchSlot {
            Snap = snap, SamplePath = p, ParentLen = lastSep, Hit = hit, RuleId = ruleId, Why = why, RootDir = rootDir
        };
    }
    public static bool Match(string path, out string ruleId, out string why) {
        string dir;
        return MatchWithDir(path, out ruleId, out why, out dir);
    }
    internal static bool MatchWithDir(string path, out string ruleId, out string why, out string matchedRootDir) {
        ruleId = ""; why = ""; matchedRootDir = "";
        string p = PathGuard.CanonicalFast(path);
        int pLen = p.Length;
        if (pLen == 0) return false;
        CompiledRootsSnapshot snap = GetCompiledRootsSnapshot();
        int lastSep = p.LastIndexOf('\\'), pBaseIdx = 0;
        ParentMatchSlot[] pSlots = null;
        if (lastSep > 2) {
            pSlots = tlsParentMatchSlots ?? (tlsParentMatchSlots = new ParentMatchSlot[2048]);
            pBaseIdx = (AsciiFast.HashPrefix(p, lastSep, 32, 16) & 1023) << 1;
            for (int w = 0; w < 2; w++) {
                ParentMatchSlot ps = pSlots[pBaseIdx + w];
                if (object.ReferenceEquals(ps.Snap, snap) && ps.ParentLen == lastSep && ps.SamplePath != null
                    && AsciiFast.SamePrefixIgnoreCase(p, ps.SamplePath, lastSep)) {
                    if (!ps.Hit) return false;
                    ruleId = ps.RuleId; why = ps.Why; matchedRootDir = ps.RootDir;
                    return true;
                }
            }
        }
        CompiledRoot[] roots = snap.Roots;
        for (int i = 0; i < roots.Length; i++) {
            CompiledRoot r = roots[i];
            if (!r.Prefix.Matches(p, pLen)) continue;
            ruleId = r.RuleId; why = r.Why; matchedRootDir = r.Prefix.CanonDir;
            if (pSlots != null && pLen > r.Prefix.CanonLen && !r.Prefix.EndsWithSlash && lastSep >= r.Prefix.CanonLen)
                StoreParentSlot(pSlots, pBaseIdx, snap, p, lastSep, true, ruleId, why, matchedRootDir);
            return true;
        }
        if (pSlots != null) {
            bool hasDirectChild = false;
            for (int i = 0; i < roots.Length && roots[i].Prefix.CanonLen > lastSep; i++) {
                string cd = roots[i].Prefix.CanonDir;
                if (cd[lastSep] == '\\' && cd.IndexOf('\\', lastSep + 1) < 0 && AsciiFast.SamePrefixIgnoreCase(cd, p, lastSep)) {
                    hasDirectChild = true; break;
                }
            }
            if (!hasDirectChild) StoreParentSlot(pSlots, pBaseIdx, snap, p, lastSep, false, "", "", "");
        }
        return false;
    }
}
public static class LockProbe {
    public static LockState Probe(string path) {
        if (string.IsNullOrEmpty(path)) return LockState.Unknown;
        FileAttributes a;
        try { a = File.GetAttributes(path); } catch { return LockState.Unknown; }
        if ((a & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            return (a & FileAttributes.ReparsePoint) != 0 ? LockState.Unknown : LockState.Free;
        uint rw = ((a & FileAttributes.ReadOnly) != 0)
            ? RulesWin32.GENERIC_READ : (RulesWin32.GENERIC_READ | RulesWin32.GENERIC_WRITE);
        IntPtr h = IntPtr.Zero;
        try {
            RulesWin32.BY_HANDLE_FILE_INFORMATION info;
            return FileIdentityProbe.TryOpenExclusiveNoReparse(path, rw | RulesWin32.FILE_READ_ATTRIBUTES, out h, out info);
        } catch { return LockState.Unknown; }
        finally { RulesWin32.CloseIfValid(h); }
    }
}
public enum SizeStopReason {
    None = 0, FileLimit, DirLimit, ReparsePoint, OutOfRoot, Unreadable, AttributeError, SizeError, Deleted, Cancelled
}
public sealed class SizeScanResult {
    public long Bytes, FileStats, DirVisits;
    public bool Complete = true, HasChildren;
    public SizeStopReason FirstReason = SizeStopReason.None;
    public readonly List<SizeStopReason> Reasons = new List<SizeStopReason>();
    private readonly List<string> notes = new List<string>();
    public void AddReason(SizeStopReason r, string note) {
        if (FirstReason == SizeStopReason.None) FirstReason = r;
        if (!Reasons.Contains(r)) Reasons.Add(r);
        if (!string.IsNullOrEmpty(note) && notes.Count < 8 && !notes.Contains(note)) notes.Add(note);
    }
    public string Explain() { return Complete ? "完整" : (notes.Count == 0 ? "不完整" : ("不完整：" + String.Join("；", notes.ToArray()))); }
}
public sealed class SizeLimits {
    public int MaxFiles = DirScan.DefaultMaxFiles, MaxDirs = DirScan.MaxDirsVisited;
    public SizeLimits() { }
    public SizeLimits(int maxFiles, int maxDirs) { MaxFiles = maxFiles; MaxDirs = maxDirs; }
}
public static class DirScan {
    public const int DefaultMaxFiles = 5000, MaxDirsVisited = 20000;
    public static long SizeBounded(string root, out bool complete) { return SizeBounded(root, out complete, DefaultMaxFiles); }
    public static long SizeBounded(string root, out bool complete, int maxFiles) {
        return SizeBoundedCore(root, maxFiles <= 0 ? DefaultMaxFiles : maxFiles, MaxDirsVisited, null, null, out complete);
    }
    public static long SizeBounded(string root, out SizeScanResult result) { return SizeBounded(root, out result, null, null); }
    public static long SizeBounded(string root, out SizeScanResult result, SizeLimits limits, Func<bool> cancelled) {
        result = new SizeScanResult();
        if (limits == null) limits = new SizeLimits();
        bool complete;
        return SizeBoundedCore(root, limits.MaxFiles, limits.MaxDirs, result, cancelled, out complete);
    }
    private static long SizeBoundedCore(string root, int maxFiles, int maxDirs,
        SizeScanResult r, Func<bool> cancelled, out bool complete) {
        complete = true;
        string canonRoot = PathGuard.Canonical(root);
        if (canonRoot.Length == 0) return FailRoot(r, out complete, SizeStopReason.AttributeError, "路径无法解析");
        if (!Directory.Exists(canonRoot)) return FailRoot(r, out complete, SizeStopReason.Deleted, "目录不存在或已被移除");
        if (PathGuard.HasAnyReparseComponent(canonRoot))
            return FailRoot(r, out complete, SizeStopReason.ReparsePoint, "根目录或上级路径包含符号链接 / 目录联接点（不跟随）");
        long total = 0, dirVisits = 0, fileStats = 0;
        Stack<string> stack = new Stack<string>();
        stack.Push(canonRoot);
        while (stack.Count > 0) {
            if (cancelled != null && cancelled()) { MarkInc(r, ref complete, SizeStopReason.Cancelled, "扫描已取消，体积为部分统计"); break; }
            if (dirVisits >= maxDirs) { MarkInc(r, ref complete, SizeStopReason.DirLimit, "达到目录访问上限 " + maxDirs); break; }
            dirVisits++;
            if (r != null) r.DirVisits = dirVisits;
            string cur = stack.Pop();
            try {
                foreach (string d in Directory.EnumerateDirectories(cur)) {
                    if (r != null) r.HasChildren = true;
                    if (PathGuard.IsReparsePoint(d)) MarkInc(r, ref complete, SizeStopReason.ReparsePoint, "跳过符号链接 / 目录联接点（不跟随）");
                    else if (!PathGuard.IsInside(canonRoot, d)) MarkInc(r, ref complete, SizeStopReason.OutOfRoot, "跳过越出扫描根的路径");
                    else stack.Push(d);
                }
            } catch {
                MarkChildInc(r, ref complete, SizeStopReason.Unreadable, "子目录枚举中断（权限不足或已被移除）");
                continue;
            }
            try {
                foreach (string f in Directory.EnumerateFiles(cur)) {
                    if (cancelled != null && cancelled()) {
                        MarkChildInc(r, ref complete, SizeStopReason.Cancelled, "扫描已取消，体积为部分统计");
                        if (r != null) r.Bytes = total;
                        return total;
                    }
                    if (r != null) {
                        r.HasChildren = true;
                        if (fileStats >= maxFiles) {
                            MarkInc(r, ref complete, SizeStopReason.FileLimit, "达到文件统计上限 " + maxFiles);
                            r.Bytes = total;
                            return total;
                        }
                        r.FileStats = ++fileStats;
                    }
                    try { total += new FileInfo(f).Length; } catch { MarkInc(r, ref complete, SizeStopReason.SizeError, "读取文件大小失败"); }
                    if (r == null && ++fileStats >= maxFiles) { complete = false; return total; }
                }
            } catch { MarkChildInc(r, ref complete, SizeStopReason.Unreadable, "文件枚举中断（权限不足或已被移除）"); }
        }
        if (r != null) { if (!r.Complete) r.HasChildren = true; r.Bytes = total; }
        return total;
    }
    private static long FailRoot(SizeScanResult r, out bool complete, SizeStopReason reason, string note) {
        complete = false;
        if (r != null) { r.Complete = false; r.HasChildren = true; r.AddReason(reason, note); }
        return 0;
    }
    private static void MarkInc(SizeScanResult r, ref bool complete, SizeStopReason reason, string note) {
        complete = false;
        if (r != null) { r.Complete = false; r.AddReason(reason, note); }
    }
    private static void MarkChildInc(SizeScanResult r, ref bool complete, SizeStopReason reason, string note) {
        if (r != null) r.HasChildren = true;
        MarkInc(r, ref complete, reason, note);
    }
    public static bool IsEmptyDirectory(string dir) {
        try { return Directory.GetFileSystemEntries(dir).Length == 0; } catch { return false; }
    }
}

public static class SafetyPolicy {
    public const bool RecursiveDirectoryDeleteEnabled = false;
    private static readonly TtlDirCache cleanScanDirCache = new TtlDirCache(2);
    [ThreadStatic] private static TtlSlot tlsCleanDir;
    internal static void ClearScanDirReparseCache() { cleanScanDirCache.Clear(); tlsCleanDir.Key = null; }
    private static bool HasReparseRiskForPolicy(string path, string matchedRootDir, bool isPrefetchedScan) {
        bool badRoot = !string.IsNullOrEmpty(matchedRootDir) && PathGuard.IsReparsePoint(matchedRootDir);
        if (!isPrefetchedScan) return badRoot || PathGuard.HasAnyReparseComponent(path);
        string parentDir;
        try { parentDir = PathGuard.CanonicalFast(Path.GetDirectoryName(path) ?? ""); } catch { return true; }
        if (parentDir.Length == 0) return true;
        string key = parentDir + "|" + (matchedRootDir ?? "");
        if (cleanScanDirCache.TryHit(key, ref tlsCleanDir)) return false;
        if (badRoot || PathGuard.HasAnyReparseComponent(parentDir)) return true;
        cleanScanDirCache.Store(key, ref tlsCleanDir);
        return false;
    }
    public static Evidence Decide(ScanItem it, LockState ls) { return Decide(it, ls, null, null, null); }
    public static Evidence Decide(ScanItem it, LockState ls, HashBudget hash, Func<bool> cancelled) {
        return Decide(it, ls, hash, cancelled, null);
    }
    public static Evidence Decide(ScanItem it, LockState ls, HashBudget hash, Func<bool> cancelled, Evidence preEvaluated) {
        return DecideCore(it, ls, hash, cancelled, preEvaluated, false, null, 0, DateTime.MinValue, DateTime.UtcNow);
    }
    internal static Evidence DecideWithPrefetch(ScanItem it, LockState ls, HashBudget hash, Func<bool> cancelled,
        Evidence preEvaluated, byte[] head, long len) {
        return DecideCore(it, ls, hash, cancelled, preEvaluated, false, head, len, DateTime.MinValue, DateTime.UtcNow);
    }
    internal static Evidence DecideWithOwnedPrefetch(ScanItem it, LockState ls, HashBudget hash, Func<bool> cancelled,
        Evidence ownedPreEval, byte[] head, long len, DateTime writeUtc, DateTime nowUtc) {
        return DecideCore(it, ls, hash, cancelled, ownedPreEval, true, head, len, writeUtc, nowUtc);
    }
    private static void EnforceChatDbFloor(Evidence ev, string path, bool skipIfNonSafe) {
        if ((!skipIfNonSafe || ev.Risk == EvidenceRules.RiskSafe) && ev.Risk != EvidenceRules.RiskKeep
            && ChatStorageLocator.IsChatDatabasePath(path)) {
            ev.RuleId = "KEEP-CHATDB"; ev.Risk = EvidenceRules.RiskKeep; ev.App = "微信 / QQ 聊天数据库";
            ev.Reason = "聊天记录核心数据库"; ev.Consequence = "严禁删除。删除会导致本地聊天记录永久丢失。";
        }
    }
    private static bool CheckSafeScope(Evidence ev, ScanItem it, bool validateSafe, bool prefetched,
        bool knownWrite, DateTime writeUtc, DateTime nowUtc, out bool lockCacheOk, out int hrs) {
        string cRule, cWhy, rDir;
        bool inRoot = CacheRoots.MatchWithDir(it.Path, out cRule, out cWhy, out rDir);
        CacheRuleSpec spec = CacheRuleRegistry.Find(ev.RuleId);
        hrs = ev.MinAgeHours > 0 ? ev.MinAgeHours : (spec != null ? spec.MinAgeHours : 0);
        lockCacheOk = spec != null && inRoot && string.Equals(cRule, ev.RuleId, StringComparison.Ordinal);
        if (!validateSafe) return false;
        bool inTemp = PathGuard.IsInControlledRoot(it.Path);
        bool ageOk = hrs <= 0 || (it.Days >= Math.Max(1, hrs / 24) && (knownWrite
            ? (writeUtc != DateTime.MinValue && (nowUtc - writeUtc).TotalHours >= (double)hrs)
            : IsFileOlderThanHours(it.Path, hrs)));
        string why = null;
        if (ChatStorageLocator.IsChatProtectedUserContent(it.Path)) why = "命中微信/QQ聊天记录或接收原件保护目录，严禁自动清理";
        else if (ev.RuleId == "TMP-WINUPDATE" && IsWinUpdateDataStorePath(it.Path)) why = "位于 Windows Update DataStore 数据库目录，严禁自动清理";
        else if (spec == null) why = "该规则未在注册表中登记，不允许授权";
        else if (ev.EvidenceKind == EvidenceKind.None) why = "该规则没有声明内容级证据，不允许授权";
        else if (ev.RootBound && !inRoot) why = "该规则要求位于指定的已知缓存根内（临时目录位置不算证据）";
        else if (inRoot && cRule != ev.RuleId) why = "所在缓存根只对规则 " + cRule + " 生效，本文件命中 " + ev.RuleId;
        else if (!inTemp && !inRoot) why = "位置既不在受控临时目录，也不在任何已知缓存根内";
        else if (HasReparseRiskForPolicy(it.Path, rDir, prefetched)) why = "目标路径或其缓存根目录包含重解析点（符号链接 / 联接点），拒绝授权";
        else if (!ageOk) why = (ev.RuleId == "TMP-WINUPDATE" ? "系统更新缓存修改时间未满 " : "系统临时文件修改时间未满 ") + hrs + " 小时，暂不纳入清理";
        if (why == null) return true;
        EvidenceRules.Downgrade(ev, why);
        return false;
    }
    internal static Evidence DecideForOpenExclusiveStream(ScanItem it, Stream openStream, DateTime writeUtc, DateTime nowUtc) {
        Evidence ev = EvidenceRules.Evaluate(it.Name, it.Path, it.Days);
        if (it.IsDirectory || it.IsReparse) { ev.PolicyEligible = false; ev.DenyReason = "目录或重解析点不允许永久删除"; return ev; }
        EnforceChatDbFloor(ev, it.Path, true);
        if (ev.Risk != EvidenceRules.RiskSafe) {
            ev.PolicyEligible = false;
            ev.DenyReason = ev.Risk == EvidenceRules.RiskKeep ? "风险等级为「保留」，不允许删除" : "证据不足，未获删除授权";
            return ev;
        }
        bool lockOk; int effHours;
        if (CheckSafeScope(ev, it, true, true, true, writeUtc, nowUtc, out lockOk, out effHours)) {
            string streamErr = ContentVerifier.VerifyOpenStreamWithKnownWriteTime(ev.RuleId, it.Path, openStream, writeUtc);
            ev.ContentVerified = streamErr == null;
            ev.EvidenceDetail = streamErr == null ? "独占句柄结构校验通过" : streamErr;
            if (streamErr != null) EvidenceRules.Downgrade(ev, "内容校验未通过：" + streamErr);
        }
        ev.PolicyEligible = (ev.Risk == EvidenceRules.RiskSafe) && ev.ContentVerified;
        ev.DenyReason = ev.PolicyEligible ? "" : "证据不足，未获删除授权";
        return ev;
    }
    private static string ResolveDenyReason(Evidence ev, LockState ls, int effMinHours) {
        if (ls == LockState.Occupied) return "正被某个程序占用";
        if (ls == LockState.Unknown) return "无法确认该文件是否正被使用";
        if (ev.Risk == EvidenceRules.RiskKeep) return "风险等级为「保留」，不允许删除";
        return (effMinHours > 0 && ev.Reason.IndexOf("小时", StringComparison.Ordinal) >= 0)
            ? ("临时文件修改时间未满 " + effMinHours + " 小时，暂不纳入清理")
            : "证据不足，未获删除授权（仅靠位置/名称/扩展名/时间不足以符合清理规则）";
    }
    private static Evidence DecideCore(ScanItem it, LockState ls, HashBudget hash, Func<bool> cancelled,
        Evidence preEval, bool ownPreEval, byte[] head, long len, DateTime writeUtc, DateTime nowUtc) {
        Evidence ev = preEval != null ? (ownPreEval ? preEval : preEval.Clone())
            : EvidenceRules.Evaluate(it.Name, it.Path, it.Days);
        if (it.IsDirectory) {
            if (ev.Risk == EvidenceRules.RiskSafe) { ev.Risk = EvidenceRules.RiskReview; ev.Reason = "目录内容尚未逐项核验。" + ev.Reason; }
            ev.PolicyEligible = false;
            ev.DenyReason = (it.HasChildren ? "非空目录禁止递归删除；当前版本未实现目录内容的逐项核验。" : "目录删除未启用（需逐项核验后再开放）。")
                + (!RecursiveDirectoryDeleteEnabled ? "[开关：RecursiveDirectoryDeleteEnabled=false]" : "");
            return ev;
        }
        if (it.IsReparse) {
            ev.Risk = EvidenceRules.RiskKeep;
            ev.Reason = "这是一个符号链接 / 目录联接点，指向的目标不在本次删除范围内";
            ev.Consequence = "拒绝处理。删除链接本身风险不可控，请手动确认。";
            ev.PolicyEligible = false; ev.DenyReason = "重解析点（符号链接 / 联接点）一律拒绝";
            return ev;
        }
        EnforceChatDbFloor(ev, it.Path, ownPreEval);
        if (ev.Risk != EvidenceRules.RiskSafe && ls == LockState.Free) {
            ev.PolicyEligible = false;
            CacheRuleSpec fb = (ev.MinAgeHours <= 0 && !string.IsNullOrEmpty(ev.RuleId)
                && ev.RuleId.StartsWith("TMP-", StringComparison.Ordinal)) ? CacheRuleRegistry.Find(ev.RuleId) : null;
            ev.DenyReason = ResolveDenyReason(ev, ls, fb != null ? fb.MinAgeHours : ev.MinAgeHours);
            return ev;
        }
        bool lockCacheOk; int effHours;
        if (CheckSafeScope(ev, it, ev.Risk == EvidenceRules.RiskSafe, head != null,
            head != null && writeUtc != DateTime.MinValue, writeUtc, nowUtc, out lockCacheOk, out effHours)) {
            if (ls == LockState.Free) {
                ContentEvidence ce = head != null
                    ? ContentVerifier.VerifyPrefetched(ev.RuleId, it.Path, head, len, writeUtc, hash, cancelled)
                    : ContentVerifier.Verify(ev.RuleId, it.Path, hash, cancelled);
                ev.EvidenceKind = ce.Kind; ev.EvidenceDetail = ce.Detail; ev.ContentVerified = ce.Verified;
                if (!ev.ContentVerified) EvidenceRules.Downgrade(ev, "内容校验未通过：" + ev.EvidenceDetail);
            } else {
                ev.ContentVerified = false;
                ev.EvidenceDetail = ls == LockState.Occupied ? "文件正被占用，跳过内容读取" : "无法确认占用状态，跳过内容读取";
            }
        }
        if (ls == LockState.Occupied) {
            ev.Locked = true;
            if (lockCacheOk && (effHours <= 0 || it.Days >= Math.Max(1, effHours / 24))) ev.LockedCleanableCache = true;
            ev.Risk = EvidenceRules.RiskKeep; ev.Reason = "正被某个程序占用中"; ev.Consequence = "暂时不要删除。请先关闭相关软件后再试。";
        } else if (ls == LockState.Unknown) {
            ev.Risk = EvidenceRules.RiskKeep;
            ev.Reason = "无法确认该文件是否正被使用（读取属性或占用探测失败）";
            ev.Consequence = "拒绝处理。无法确认状态的文件不予删除。";
        }
        ev.PolicyEligible = (ev.Risk == EvidenceRules.RiskSafe) && ev.ContentVerified;
        ev.DenyReason = ev.PolicyEligible ? "" : ResolveDenyReason(ev, ls, effHours);
        return ev;
    }
    internal static bool IsWinUpdateDataStorePath(string path) {
        int n = path == null ? 0 : path.Length;
        return n > 9 && (AsciiFast.Contains(path, "\\datastore\\") || AsciiFast.Contains(path, "/datastore/")
            || AsciiFast.EndsWithRange(path, 0, n, "\\datastore") || AsciiFast.EndsWithRange(path, 0, n, "/datastore"));
    }
    private static bool IsFileOlderThanHours(string path, int hours) {
        try {
            FileInfo fi = new FileInfo(path);
            return fi.Exists && (fi.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0
                && (DateTime.UtcNow - fi.LastWriteTimeUtc).TotalHours >= (double)hours;
        } catch { return false; }
    }
}
