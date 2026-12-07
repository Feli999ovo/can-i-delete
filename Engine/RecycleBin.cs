using System;
using System.IO;
using System.Text;
using Microsoft.Win32;
using Kind = DeleteRefusalKind;

public static class RecycleBinProbe {
    public static long QuotaOverrideBytes = 0;
    private const string PolicyKey = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string BucketKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket";
    private static bool Fail(Kind k, string m, out string r, out Kind kind) { kind = k; r = m; return false; }

    public static bool IsSupported(string path, long bytes, bool sizeComplete, out string reason, out Kind kind) {
        reason = ""; kind = Kind.None;
        if (!sizeComplete) return Fail(Kind.DirSizeIncomplete, "给的体积不完整（仅为已知下界），不能用于容量判断", out reason, out kind);
        if (bytes < 0) return Fail(Kind.DirSizeIncomplete, "目标体积无效（负数），不能用于容量判断", out reason, out kind);
        string canon = PathGuard.Canonical(path);
        if (canon.Length == 0) return Fail(Kind.PathNotCanonical, "路径无法解析", out reason, out kind);
        if (!PathGuard.IsLocalDrivePath(canon)) return Fail(Kind.VolumeNotSupported, "目标不在本地磁盘路径上（网络位置或扩展设备路径无法保证进入回收站）", out reason, out kind);
        if (canon.Length >= 260) return Fail(Kind.VolumeNotSupported, "目标路径长度达到或超过 260 字符，Shell 回收站无法保证移入", out reason, out kind);
        if (!PathGuard.IsFixedLocalDrive(canon)) return Fail(Kind.VolumeNotSupported, "目标不在本地固定磁盘上（网络位置 / 可移动磁盘无法保证进入回收站）", out reason, out kind);
        string root = Path.GetPathRoot(canon);
        if (String.IsNullOrEmpty(root)) return Fail(Kind.VolumeNotSupported, "无法确定所属磁盘", out reason, out kind);
        if (IsSubstOrNonPhysicalDrive(root)) return Fail(Kind.VolumeNotSupported, "该盘符为 SUBST 虚拟映射或非物理卷，删除会直接永久删除", out reason, out kind);
        string guid = VolumeKeyName(root);
        if (QuotaOverrideBytes == 0 && guid.Length == 0) return Fail(Kind.VolumeNotSupported, "无法识别该磁盘的卷 GUID，无法核实回收站策略，已拒绝", out reason, out kind);
        string bin = Path.Combine(root, "$Recycle.Bin");
        if (!Directory.Exists(bin)) return Fail(Kind.VolumeNotSupported, "该磁盘上没有回收站目录（" + bin + "），删除会直接永久删除", out reason, out kind);
        if (NukeOnDelete(guid)) return Fail(Kind.NukeOnDelete, "该磁盘或系统策略已禁用回收站（NukeOnDelete / NoRecycleFiles），删除会直接永久删除", out reason, out kind);
        long quota = MaxCapacityBytes(guid);
        if (quota <= 0) return Fail(Kind.CapacityUnknown, "无法确定该磁盘的回收站配额；无法排除目标被永久删除，已拒绝", out reason, out kind);
        if (bytes > quota)
            return Fail(Kind.CapacityInsufficient,
                "目标体积（" + bytes + " 字节）超过该磁盘回收站配额（" + quota + " 字节），可能被永久删除", out reason, out kind);
        return true;
    }

    public static bool IsSupported(string path, long bytes, out string reason) {
        Kind k; return IsSupported(path, bytes, true, out reason, out k);
    }

    private static bool IsSubstOrNonPhysicalDrive(string volumeRoot) {
        try {
            if (String.IsNullOrEmpty(volumeRoot) || volumeRoot.Length < 2 || volumeRoot[1] != ':') return true;
            StringBuilder sb = new StringBuilder(512);
            if (EngineWin32.QueryDosDeviceW(volumeRoot.Substring(0, 2), sb, 512u) == 0) return true;
            string t = sb.ToString();
            int nul = t.IndexOf('\0');
            if (nul >= 0) t = t.Substring(0, nul);
            return t.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase)
                || !t.StartsWith(@"\Device\", StringComparison.OrdinalIgnoreCase);
        } catch { return true; }
    }

    private static bool NukeOnDelete(string guid) {
        if (ReadUInt64(Registry.LocalMachine, PolicyKey, "NoRecycleFiles") != 0UL
            || ReadUInt64(Registry.CurrentUser, PolicyKey, "NoRecycleFiles") != 0UL
            || ReadUInt64(Registry.CurrentUser, BucketKey, "NukeOnDelete") != 0UL) return true;
        return guid.Length == 0
            ? QuotaOverrideBytes == 0
            : ReadUInt64(Registry.CurrentUser, BucketKey + @"\Volume\" + guid, "NukeOnDelete") != 0UL;
    }

    private static long MaxCapacityBytes(string guid) {
        if (QuotaOverrideBytes == -1) return 0;
        if (QuotaOverrideBytes > 0) return QuotaOverrideBytes;
        ulong raw = guid.Length > 0 ? ReadUInt64(Registry.CurrentUser, BucketKey + @"\Volume\" + guid, "MaxCapacity") : 0UL;
        long mb = raw <= (ulong)long.MaxValue ? (long)raw : 0L;
        if (mb <= 0) {
            raw = ReadUInt64(Registry.CurrentUser, BucketKey, "MaxCapacity");
            mb = raw <= (ulong)long.MaxValue ? (long)raw : 0L;
        }
        return mb <= 0 ? 0 : (mb > (long.MaxValue / 1048576L) ? long.MaxValue : mb * 1048576L);
    }

    public static string VolumeKeyName(string volumeRoot) {
        try {
            if (String.IsNullOrEmpty(volumeRoot)) return "";
            string mp = volumeRoot.EndsWith("\\", StringComparison.Ordinal) ? volumeRoot : (volumeRoot + "\\");
            StringBuilder sb = new StringBuilder(64);
            if (!EngineWin32.GetVolumeNameForVolumeMountPointW(mp, sb, 64u)) return "";
            string s = sb.ToString();
            int i = s.IndexOf('{'), j = i >= 0 ? s.IndexOf('}', i) : -1;
            return j > i ? s.Substring(i, j - i + 1) : "";
        } catch { return ""; }
    }

    private static ulong ReadUInt64(RegistryKey hive, string subKey, string name) {
        try {
            if (hive == null) return 0UL;
            using (RegistryKey k = hive.OpenSubKey(subKey, false)) {
                object o = k == null ? null : k.GetValue(name);
                if (o == null) return 0UL;
                if (o is int) return (ulong)(uint)(int)o;
                if (o is long) return unchecked((ulong)(long)o);
                if (o is short) return (ulong)(ushort)(short)o;
                byte[] a = o as byte[];
                if (a != null)
                    return a.Length >= 8 ? BitConverter.ToUInt64(a, 0)
                        : a.Length >= 4 ? BitConverter.ToUInt32(a, 0) : a.Length >= 1 ? a[0] : 0UL;
                return Convert.ToUInt64(o);
            }
        } catch { return 0UL; }
    }

    public sealed class BinEntry {
        public string OriginalPath = "", MetadataFile = "", PayloadFile = "";
        public long Size;
        public DateTime DeletedUtc;
    }

    public static bool Confirm(
        string path, long expectedBytes, DateTime notBeforeUtc, out string evidence, out bool inconclusive) {
        evidence = ""; inconclusive = false;
        string canon = PathGuard.Canonical(path), root = Path.GetPathRoot(canon);
        string[] dirs = null;
        try {
            string binDir = String.IsNullOrEmpty(root) ? "" : Path.Combine(root, "$Recycle.Bin");
            if (binDir.Length > 0 && Directory.Exists(binDir)) dirs = Directory.GetDirectories(binDir);
        } catch { }
        if (dirs == null || dirs.Length == 0) { inconclusive = true; return false; }
        bool scannedAny = false;
        foreach (string dir in dirs) {
            string[] meta;
            try { meta = Directory.GetFiles(dir, "$I*"); } catch { continue; }
            foreach (string m in meta) {
                scannedAny = true;
                BinEntry e = ParseMetadata(m);
                if (e == null || !string.Equals(PathGuard.Canonical(e.OriginalPath), canon, StringComparison.OrdinalIgnoreCase))
                    continue;
                if ((expectedBytes >= 0 && e.Size != expectedBytes)
                    || e.DeletedUtc == DateTime.MinValue || e.DeletedUtc < notBeforeUtc.AddSeconds(-5)) continue;
                string payload = Path.Combine(Path.GetDirectoryName(m), "$R" + Path.GetFileName(m).Substring(2));
                e.MetadataFile = m;
                e.PayloadFile = (File.Exists(payload) || Directory.Exists(payload)) ? payload : "";
                evidence = "回收站记录 " + Path.GetFileName(m) + "，原路径 " + e.OriginalPath + "，大小 " + e.Size
                    + "B，删除时间 " + e.DeletedUtc.ToString("u")
                    + (e.PayloadFile.Length > 0 ? "，内容项 " + Path.GetFileName(e.PayloadFile) : "，内容项未找到（可能已被清理，但元数据与本次匹配）");
                return true;
            }
        }
        if (!scannedAny) inconclusive = true;
        return false;
    }

    public static BinEntry ParseMetadata(string file) {
        byte[] b; int read = 0;
        try {
            FileInfo fi = new FileInfo(file);
            if (fi.Length < 24) return null;
            b = new byte[(int)Math.Min(fi.Length, 4096)];
            using (FileStream fs = File.OpenRead(file))
                while (read < b.Length) {
                    int n = fs.Read(b, read, b.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
            if (read < 24) return null;
        } catch { return null; }
        BinEntry e = new BinEntry { Size = BitConverter.ToInt64(b, 8) };
        try { e.DeletedUtc = DateTime.FromFileTimeUtc(BitConverter.ToInt64(b, 16)); } catch { e.DeletedUtc = DateTime.MinValue; }
        bool v2 = BitConverter.ToInt64(b, 0) >= 2;
        int off = v2 ? 28 : 24, maxChars = v2 ? (read >= 28 ? BitConverter.ToInt32(b, 24) : 0) : 260;
        int avail = maxChars > 0 ? Math.Min(maxChars, Math.Max(0, (read - off) / 2)) : 0;
        string p = avail > 0 ? Encoding.Unicode.GetString(b, off, avail * 2) : "";
        int nul = p.IndexOf('\0');
        e.OriginalPath = nul >= 0 ? p.Substring(0, nul) : p;
        return e;
    }
}
