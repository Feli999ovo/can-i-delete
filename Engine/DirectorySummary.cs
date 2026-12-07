using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.CompilerServices;

public class DirectorySummary {
    private readonly bool multiRoot;
    private readonly string displayRoot;
    private readonly List<string> scanRoots = new List<string>();
    private readonly Dictionary<string, Node> nodes = new Dictionary<string, Node>(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Node> rawDirCache = new Dictionary<string, Node>(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<int, Node> ids = new Dictionary<int, Node>();
    private readonly string[] rawRefKeys = new string[256];
    private readonly Node[] rawRefNodes = new Node[256];
    private string lastRawDir;
    private Node lastRawNode;
    private bool hasLastRawDir, partial;
    private long session;
    private int nextId;

    private sealed class LeafRowTable {
        private string[] keys;
        private ListRow[] vals;
        private int[] hashes;
        private int count, mask;
        public int Count { get { return count; } }

        private int FindSlot(string leaf, int h, out bool matched) {
            for (int s = h & mask; ; s = (s + 1) & mask) {
                if (keys[s] == null) { matched = false; return s; }
                if (hashes[s] == h && string.Equals(keys[s], leaf, StringComparison.OrdinalIgnoreCase)) {
                    matched = true; return s;
                }
            }
        }
        public bool TryAdd(string leaf, ListRow row) {
            if (keys == null) { keys = new string[32]; vals = new ListRow[32]; hashes = new int[32]; mask = 31; }
            else if (count * 4 >= keys.Length * 3) Grow();
            int h = HashLeaf(leaf); bool matched; int s = FindSlot(leaf, h, out matched);
            if (matched) return false;
            keys[s] = leaf; vals[s] = row; hashes[s] = h; count++; return true;
        }
        public bool TryRemove(string leaf, out ListRow removed) {
            removed = null;
            if (count == 0 || keys == null) return false;
            bool matched; int s = FindSlot(leaf, HashLeaf(leaf), out matched);
            if (!matched) return false;
            removed = vals[s]; count--; RemoveAtSlot(s); return true;
        }
        private void RemoveAtSlot(int hole) {
            for (int cur = (hole + 1) & mask; keys[cur] != null; cur = (cur + 1) & mask) {
                int nat = hashes[cur] & mask;
                if ((cur > hole && (nat <= hole || nat > cur)) || (cur < hole && nat <= hole && nat > cur)) {
                    keys[hole] = keys[cur]; vals[hole] = vals[cur]; hashes[hole] = hashes[cur]; hole = cur;
                }
            }
            keys[hole] = null; vals[hole] = null; hashes[hole] = 0;
        }
        private void Grow() {
            int n = keys.Length << 1, m = n - 1;
            string[] nk = new string[n]; ListRow[] nv = new ListRow[n]; int[] nh = new int[n];
            for (int i = 0; i < keys.Length; i++) {
                if (keys[i] == null) continue;
                int s = hashes[i] & m; while (nk[s] != null) s = (s + 1) & m;
                nk[s] = keys[i]; nv[s] = vals[i]; nh[s] = hashes[i];
            }
            keys = nk; vals = nv; hashes = nh; mask = m;
        }
        public void CopyRowsTo(DirectoryRow[] dest, ref int w) {
            for (int i = 0; count > 0 && keys != null && i < keys.Length; i++) {
                if (keys[i] == null) continue;
                ListRow r = vals[i]; long rb = Math.Max(0, r.Bytes);
                bool el = r.PolicyEligible, rv = !el && r.Risk == EvidenceRules.RiskReview, kp = !el && !rv;
                dest[w++] = new DirectoryRow {
                    DirectoryId = -1, File = r, Name = r.Name, Path = r.Path, Bytes = rb, FileCount = 1,
                    EligibleCount = el ? 1 : 0, ReviewCount = rv ? 1 : 0, KeepCount = kp ? 1 : 0,
                    EligibleBytes = el ? rb : 0, ReviewBytes = rv ? rb : 0, KeepBytes = kp ? rb : 0,
                    SizeComplete = r.SizeComplete, IsPartial = !r.SizeComplete
                };
            }
        }
        private static int HashLeaf(string s) {
            uint h = 2166136261u ^ (uint)s.Length;
            for (int i = 0; i < s.Length; i++) {
                char c = s[i];
                h = (h ^ ((c >= 'A' && c <= 'Z') ? (char)(c + 32) : (c >= 128 ? char.ToUpperInvariant(c) : c))) * 16777619u;
            }
            return (int)(h ^ (h >> 15));
        }
    }

    private sealed class Node {
        public int Id, Count, Eligible, Review, Keep, Unknown;
        public string Path, DisplayName;
        public Node Parent;
        public long Bytes, EligibleBytes, ReviewBytes, KeepBytes;
        public readonly List<Node> Children = new List<Node>();
        public readonly LeafRowTable FilesByLeaf = new LeafRowTable();
        public bool RowsDirty = true, CachedPartialState;
        public DirectoryRow[] CachedSortedRows;
        public DirectoryBreadcrumb[] CachedBreadcrumbs;
    }

    private static readonly Comparison<DirectoryRow> RowSortComparison = delegate(DirectoryRow a, DirectoryRow b) {
        int c = b.Bytes.CompareTo(a.Bytes); return c != 0 ? c : StringComparer.OrdinalIgnoreCase.Compare(a.Path, b.Path);
    };

    public DirectorySummary(string root) : this(new string[] { root }, null) { }
    public DirectorySummary(IList<string> roots, string displayRootName) {
        multiRoot = roots == null || roots.Count != 1;
        displayRoot = !multiRoot ? TryNormalize(roots[0]) : (string.IsNullOrEmpty(displayRootName) ? "常见缓存位置" : displayRootName);
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; roots != null && i < roots.Count; i++) {
            string norm = !multiRoot ? displayRoot : TryNormalize(roots[i]);
            if (norm.Length > 0 && seen.Add(norm)) scanRoots.Add(norm);
        }
    }
    private static string TryNormalize(string path) {
        if (string.IsNullOrEmpty(path)) return "";
        try { string c = PathGuard.Canonical(path); return (c.Length == 0 ? Path.GetFullPath(path) : c).TrimEnd('\\', '/') + "\\"; }
        catch { return ""; }
    }
    private static string Name(string p) { string n = Path.GetFileName(p.TrimEnd('\\')); return string.IsNullOrEmpty(n) ? p : n; }

    private Node AddNode(int id, string path, string label, Node parent, bool indexByPath) {
        Node n = new Node { Id = id, Path = path, DisplayName = label, Parent = parent };
        ids[id] = n; if (indexByPath) nodes[path] = n;
        if (parent != null) { parent.Children.Add(n); parent.RowsDirty = true; }
        return n;
    }

    public void StartScan(long sessionId) {
        session = sessionId; nextId = 1; partial = hasLastRawDir = false;
        nodes.Clear(); ids.Clear(); rawDirCache.Clear();
        Array.Clear(rawRefKeys, 0, 256); Array.Clear(rawRefNodes, 0, 256);
        lastRawDir = null; lastRawNode = null;
        if (!multiRoot) {
            string p = scanRoots.Count > 0 ? scanRoots[0] : displayRoot;
            AddNode(0, p, scanRoots.Count > 0 ? Name(p) : p, null, scanRoots.Count > 0); return;
        }
        Node vRoot = AddNode(0, displayRoot, displayRoot, null, false);
        for (int i = 0; i < scanRoots.Count; i++)
            AddNode(nextId++, scanRoots[i], FriendlyRootLabel(scanRoots[i], scanRoots), vRoot, true);
    }
    private static string FriendlyRootLabel(string normRoot, List<string> allRoots) {
        string trimmed = normRoot.TrimEnd('\\'), leaf = Name(normRoot);
        int dup = 0;
        for (int i = 0; i < allRoots.Count; i++)
            if (string.Equals(Name(allRoots[i]), leaf, StringComparison.OrdinalIgnoreCase)) dup++;
        string[] p = dup > 1 ? trimmed.Split('\\') : null;
        return dup <= 1 ? leaf : (p.Length >= 3 ? (p[p.Length - 3] + "\\" + p[p.Length - 2] + "\\" + p[p.Length - 1]) : trimmed);
    }
    public void SetPartial(bool value) { partial = value; }

    private string FindMatchingRoot(string normalizedDir) {
        string best = null;
        for (int i = 0; i < scanRoots.Count; i++)
            if (normalizedDir.StartsWith(scanRoots[i], StringComparison.OrdinalIgnoreCase)
                && (best == null || scanRoots[i].Length > best.Length)) best = scanRoots[i];
        return best;
    }
    private static bool IsCleanSimpleLeaf(string leaf) {
        int len = leaf.Length;
        char last = len > 0 ? leaf[len - 1] : '\0';
        if (len == 0 || last == ' ' || last == '.' || last == '\\' || last == '/') return false;
        if (len <= 2 && leaf[0] == '.' && (len == 1 || leaf[1] == '.')) return false;
        for (int i = 0; leaf.IndexOf('~') >= 0 && i + 1 < len; i++)
            if (leaf[i] == '~' && leaf[i + 1] >= '0' && leaf[i + 1] <= '9') return false;
        return true;
    }
    private Node ResolveNodeForRawDir(string rawDir) {
        if (hasLastRawDir && object.ReferenceEquals(rawDir, lastRawDir)) return lastRawNode;
        int slot = RuntimeHelpers.GetHashCode(rawDir) & 255;
        Node resolved;
        if (object.ReferenceEquals(rawRefKeys[slot], rawDir)) resolved = rawRefNodes[slot];
        else if (!rawDirCache.TryGetValue(rawDir, out resolved)) {
            string c = PathGuard.CanonicalFast(rawDir);
            string key = c.Length == 0 ? "" : (c[c.Length - 1] == '\\' ? c : (c + "\\"));
            string root = key.Length > 0 ? FindMatchingRoot(key) : null;
            if (root != null) resolved = EnsureNode(key, root);
            if (rawDirCache.Count < 100000) rawDirCache[rawDir] = resolved;
        }
        rawRefKeys[slot] = lastRawDir = rawDir; rawRefNodes[slot] = lastRawNode = resolved; hasLastRawDir = true;
        return resolved;
    }
    private Node ResolveRowTarget(ListRow row, bool create, out string leafKey) {
        leafKey = row.PathLeaf;
        if (row.DirectoryPath.Length > 0 && IsCleanSimpleLeaf(leafKey)) return ResolveNodeForRawDir(row.DirectoryPath);
        string path = PathGuard.Canonical(row.Path), dir = "";
        if (path.Length > 0) { try { dir = TryNormalize(Path.GetDirectoryName(path)); } catch { dir = ""; } }
        leafKey = dir.Length > 0 ? Path.GetFileName(path) : "";
        if (string.IsNullOrEmpty(leafKey)) return null;
        if (!create) { Node existing; return nodes.TryGetValue(dir, out existing) ? existing : null; }
        string root = FindMatchingRoot(dir);
        return root == null ? null : EnsureNode(dir, root);
    }

    public void UpdateFromRows(List<ListRow> rows, int start) {
        if (rows == null || scanRoots.Count == 0 || start < 0) return;
        Node bn = null; long bb = 0, eb = 0, rb = 0, kb = 0; int bc = 0, el = 0, rv = 0, kp = 0, uk = 0;
        for (int i = start; i < rows.Count; i++) {
            ListRow r = rows[i]; string lk;
            if (r == null || r.IsDirectory) continue;
            Node target = ResolveRowTarget(r, true, out lk);
            if (target == null || !target.FilesByLeaf.TryAdd(lk, r)) continue;
            if (!object.ReferenceEquals(target, bn)) {
                if (bn != null && bc > 0) PropagateBatch(bn, bb, eb, rb, kb, bc, el, rv, kp, uk);
                bn = target; bb = eb = rb = kb = 0; bc = el = rv = kp = uk = 0;
            }
            long sz = Math.Max(0, r.Bytes); bb += sz; bc++;
            if (r.PolicyEligible) { el++; eb += sz; }
            else if (r.Risk == EvidenceRules.RiskReview) { rv++; rb += sz; }
            else { kp++; kb += sz; }
            if (!r.SizeComplete) uk++;
        }
        if (bn != null && bc > 0) PropagateBatch(bn, bb, eb, rb, kb, bc, el, rv, kp, uk);
    }
    private static void PropagateBatch(Node n, long b, long eb, long rb, long kb, int cnt, int el, int rv, int kp, int unk) {
        for (; n != null; n = n.Parent) {
            n.Bytes += b; n.EligibleBytes += eb; n.ReviewBytes += rb; n.KeepBytes += kb;
            n.Count += cnt; n.Eligible += el; n.Review += rv; n.Keep += kp; n.Unknown += unk; n.RowsDirty = true;
        }
    }
    private Node EnsureNode(string dir, string stopRoot) {
        Node existing;
        if (nodes.TryGetValue(dir, out existing)) return existing;
        if (string.Equals(dir, stopRoot, StringComparison.OrdinalIgnoreCase)) return null;
        string parentRaw = null; try { parentRaw = Path.GetDirectoryName(dir.TrimEnd('\\', '/')); } catch { }
        string parentDir = TryNormalize(parentRaw);
        Node parent = (parentDir.Length == 0 || string.Equals(parentDir, dir, StringComparison.OrdinalIgnoreCase))
            ? (nodes.TryGetValue(stopRoot, out existing) ? existing : null) : EnsureNode(parentDir, stopRoot);
        return parent == null ? null : AddNode(nextId++, dir, Name(dir), parent, true);
    }
    public void RemoveRows(List<ListRow> removed) {
        for (int i = 0; removed != null && i < removed.Count; i++) {
            ListRow row = removed[i], orig; string lk;
            if (row == null) continue;
            Node node = ResolveRowTarget(row, false, out lk);
            if (node == null || !node.FilesByLeaf.TryRemove(lk, out orig)) continue;
            long b = -Math.Max(0, orig.Bytes);
            bool el = orig.PolicyEligible, rv = !el && orig.Risk == EvidenceRules.RiskReview, kp = !el && !rv;
            PropagateBatch(node, b, el ? b : 0, rv ? b : 0, kp ? b : 0,
                -1, el ? -1 : 0, rv ? -1 : 0, kp ? -1 : 0, orig.SizeComplete ? 0 : -1);
        }
    }

    private DirectoryRow[] GetSortedRowsForNode(Node node) {
        bool curPartial = partial || node.Unknown > 0;
        if (!node.RowsDirty && node.CachedSortedRows != null && node.CachedPartialState == curPartial)
            return node.CachedSortedRows;
        List<Node> ch = node.Children;
        int cc = 0; for (int i = 0; i < ch.Count; i++) if (ch[i].Count > 0) cc++;
        int total = cc + node.FilesByLeaf.Count, w = 0;
        DirectoryRow[] arr = new DirectoryRow[total];
        for (int i = 0; i < ch.Count; i++) {
            Node n = ch[i];
            if (n.Count > 0)
                arr[w++] = new DirectoryRow {
                    DirectoryId = n.Id, IsDirectory = true, Name = n.DisplayName, Path = n.Path, Bytes = n.Bytes,
                    FileCount = n.Count, EligibleCount = n.Eligible, ReviewCount = n.Review, KeepCount = n.Keep,
                    EligibleBytes = n.EligibleBytes, ReviewBytes = n.ReviewBytes, KeepBytes = n.KeepBytes,
                    SizeComplete = n.Unknown == 0, IsPartial = partial || n.Unknown > 0
                };
        }
        node.FilesByLeaf.CopyRowsTo(arr, ref w);
        if (total > 1) Array.Sort(arr, RowSortComparison);
        node.CachedSortedRows = arr; node.CachedPartialState = curPartial; node.RowsDirty = false;
        return arr;
    }
    private static DirectoryBreadcrumb[] GetBreadcrumbsForNode(Node node) {
        if (node.CachedBreadcrumbs != null) return node.CachedBreadcrumbs;
        int d = 0; for (Node n = node; n != null; n = n.Parent) d++;
        DirectoryBreadcrumb[] crumbs = new DirectoryBreadcrumb[d];
        for (Node n = node; n != null; n = n.Parent)
            crumbs[--d] = new DirectoryBreadcrumb { DirectoryId = n.Id, Name = n.DisplayName, Path = n.Path };
        return node.CachedBreadcrumbs = crumbs;
    }
    public DirectoryPage Query(long sessionId, int directoryId, int offset) {
        Node node;
        if (sessionId != session || directoryId < 0 || offset < 0 || !ids.TryGetValue(directoryId, out node)) return null;
        DirectoryRow[] all = GetSortedRowsForNode(node);
        int total = all.Length, off = total == 0 ? 0 : Math.Min(offset, ((total - 1) / 100) * 100);
        int take = total == 0 ? 0 : Math.Min(100, total - off);
        DirectoryRow[] pageRows = (off == 0 && take == total) ? all : new DirectoryRow[take];
        if (pageRows != all && take > 0) Array.Copy(all, off, pageRows, 0, take);
        Node p = node.Parent;
        DirectoryParentInfo pi = p == null ? null : new DirectoryParentInfo {
            DirectoryId = p.Id, Name = p.DisplayName, Path = p.Path
        };
        return new DirectoryPage {
            DirectoryId = node.Id, CurrentPath = node.Path, CurrentName = node.DisplayName, ParentDirectory = pi,
            Breadcrumb = GetBreadcrumbsForNode(node), TotalBytes = node.Bytes, TotalFileCount = node.Count,
            EligibleCount = node.Eligible, ReviewCount = node.Review, KeepCount = node.Keep, EligibleBytes = node.EligibleBytes,
            ReviewBytes = node.ReviewBytes, KeepBytes = node.KeepBytes, TotalRows = total, PageLimit = 100, PageOffset = off,
            IsPartial = partial || node.Unknown > 0, Rows = pageRows
        };
    }

    public class DirectoryPage {
        public int DirectoryId, TotalFileCount, EligibleCount, ReviewCount, KeepCount, TotalRows, PageLimit, PageOffset;
        public long TotalBytes, EligibleBytes, ReviewBytes, KeepBytes;
        public string CurrentPath, CurrentName;
        public bool IsPartial;
        public DirectoryParentInfo ParentDirectory;
        public DirectoryBreadcrumb[] Breadcrumb;
        public DirectoryRow[] Rows;
    }
    public class DirectoryParentInfo { public int DirectoryId; public string Name, Path; }
    public class DirectoryBreadcrumb { public int DirectoryId; public string Name, Path; }
    public class DirectoryRow {
        public int DirectoryId, FileCount, EligibleCount, ReviewCount, KeepCount;
        public string Name, Path;
        public long Bytes, EligibleBytes, ReviewBytes, KeepBytes;
        public bool IsDirectory, SizeComplete, IsPartial;
        public ListRow File;
    }
}
