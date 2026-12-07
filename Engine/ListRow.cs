using System;
using System.Collections.Generic;

public static class PathPool {
    public const int MaxEntries = 200000;
    private static readonly object gate = new object();
    private static readonly Dictionary<string, string> pool = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    private static volatile int epoch = 1;
    [ThreadStatic] private static int tlsEpoch;
    [ThreadStatic] private static string tlsLastDir;

    public static string InternDir(string dir) {
        if (string.IsNullOrEmpty(dir)) return "";
        if (tlsEpoch == epoch && tlsLastDir != null && string.Equals(tlsLastDir, dir, StringComparison.OrdinalIgnoreCase))
            return tlsLastDir;
        lock (gate) {
            string cached;
            if (!pool.TryGetValue(dir, out cached)) {
                cached = dir;
                if (pool.Count < MaxEntries) pool[dir] = dir;
            }
            tlsEpoch = epoch;
            return tlsLastDir = cached;
        }
    }

    public static int Count { get { lock (gate) { return pool.Count; } } }
    public static void Clear() { lock (gate) { pool.Clear(); epoch++; } tlsLastDir = null; }
}

public class ListRow {
    private string dir = "", leaf = "";
    private bool rawFallback;

    internal void InitPreSplit(string internedDir, string leafName) {
        dir = internedDir ?? ""; Name = leaf = leafName ?? ""; rawFallback = false;
    }

    public string Path { get { return GetPath(); } set { SetPath(value); } }
    public string DirectoryPath { get { return dir; } }
    internal string PathLeaf { get { return rawFallback ? "" : leaf; } }

    public string Name = "", Risk = "", App = "", Reason = "", Consequence = "";
    public string DenyReason = "", RuleId = "", Scope = "", Excludes = "", EvidenceDetail = "", SizeReason = "";
    public long Bytes;
    public int Days;
    public bool IsDirectory, PolicyEligible, LockedCleanableCache, SizeComplete = true, ContentVerified, WasReadOnly, Checked;
    public EntryState State = EntryState.Analyzed;
    public DateTime LastWriteUtc;
    public FileIdentity Id;

    private string GetPath() {
        if (rawFallback || dir.Length == 0) return leaf;
        return dir[dir.Length - 1] == '\\' ? (dir + leaf) : (dir + "\\" + leaf);
    }

    private void SetPath(string fullPath) {
        if (string.IsNullOrEmpty(fullPath)) { dir = leaf = ""; rawFallback = false; return; }
        int len = fullPath.Length, sep = fullPath.LastIndexOf('\\');
        bool uncRoot = len >= 2 && fullPath[0] == '\\' && fullPath[1] == '\\'
            && (fullPath.IndexOf('\\', 2) < 0 || fullPath.IndexOf('\\', 2) == sep);
        bool isWeird = fullPath.IndexOf('/') >= 0 || fullPath[len - 1] == '\\'
            || (len == 2 && fullPath[1] == ':') || uncRoot || (sep > 1 && fullPath[sep - 1] == '\\');
        if (isWeird) {
            string rawParent = "";
            if (!uncRoot) { try { rawParent = System.IO.Path.GetDirectoryName(fullPath) ?? ""; } catch { rawParent = ""; } }
            dir = PathPool.InternDir(rawParent); leaf = fullPath; rawFallback = true; return;
        }
        string dirPart = sep < 0 ? "" : sep == 0 ? "\\"
            : (sep == 2 && len > 3 && fullPath[1] == ':') ? fullPath.Substring(0, 3) : fullPath.Substring(0, sep);
        dir = sep < 0 ? "" : PathPool.InternDir(dirPart);
        int start = sep + 1, leafLen = len - start;
        bool sameAsName = Name != null && Name.Length == leafLen && string.CompareOrdinal(fullPath, start, Name, 0, leafLen) == 0;
        leaf = start <= 0 ? fullPath : (sameAsName ? Name : fullPath.Substring(start));
        rawFallback = false;
        if (string.IsNullOrEmpty(Name) && leaf.Length > 0) Name = leaf;
    }
}

public enum RowFilter { All = 0, Candidate = 1, Review = 2, Keep = 3 }
public enum RowSortKey { Default = 0, Size = 1 }

public static class RowClass {
    public static bool Matches(ListRow r, RowFilter f) {
        if (r == null) return false;
        if (f == RowFilter.Candidate) return r.PolicyEligible;
        if (f == RowFilter.Review) return !r.PolicyEligible && r.Risk != "保留";
        return f != RowFilter.Keep || r.Risk == "保留";
    }
    public static RowFilter Of(ListRow r) {
        if (r == null) return RowFilter.Review;
        return r.PolicyEligible ? RowFilter.Candidate : (r.Risk == "保留" ? RowFilter.Keep : RowFilter.Review);
    }
}

public static class RowList {
    public static string FormatSize(long bytes) {
        if (bytes >= 1073741824L) return (bytes / 1073741824.0).ToString("0.##") + " GB";
        if (bytes >= 1048576L) return (bytes / 1048576.0).ToString("0.#") + " MB";
        if (bytes >= 1024L) return (bytes / 1024.0).ToString("0.#") + " KB";
        return bytes + " B";
    }
}
