using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class DeleteLog {
    public const string IntentMark = "I", OutcomeMark = "O";
    public const long DefaultRotateBytes = 5L * 1024 * 1024;
    private static readonly string OpIdPrefix = Guid.NewGuid().ToString("N").Substring(0, 16);
    private static long opIdSequence;
    private static string ExMsg(Exception ex) { return ex.GetType().Name + "：" + ex.Message; }
    public static string NewOpId() {
        ulong seq = (ulong)Interlocked.Increment(ref opIdSequence);
        return OpIdPrefix + seq.ToString("x16", CultureInfo.InvariantCulture);
    }

    public sealed class WriterSession : IDisposable {
        private readonly object sync = new object();
        private readonly StringBuilder lineBuffer = new StringBuilder(384);
        private FileStream fs;
        private int writeCount;
        private bool disposed;
        internal WriterSession(FileStream stream) { fs = stream; }
        private bool WriteCore(bool isIntent, string opId, string batchId,
            DeleteRequest r, string target, DeleteOutcome o, out string why) {
            lock (sync) {
                why = "";
                if (disposed || fs == null) { why = "日志写入会话已关闭"; return false; }
                try {
                    lineBuffer.Length = 0;
                    FormatRecord(lineBuffer, isIntent, opId, batchId, r, target, o);
                    lineBuffer.Append("\r\n");
                    byte[] utf8 = Encoding.UTF8.GetBytes(lineBuffer.ToString());
                    fs.Write(utf8, 0, utf8.Length);
                    bool hard = !isIntent && o != null
                        && (o.Status == DeleteStatus.OutcomeUnknown || o.Status == DeleteStatus.PendingReconciliation);
                    if (hard || (++writeCount & 4095) == 0) fs.Flush(true);
                    else if (isIntent) fs.Flush(false);
                    return true;
                } catch (Exception ex) { why = ExMsg(ex); return false; }
            }
        }
        public bool WriteIntent(string opId, string batchId, DeleteRequest r, string target, out string why) {
            return WriteCore(true, opId, batchId, r, target, null, out why);
        }
        public bool WriteOutcome(string opId, string batchId, DeleteOutcome o, out string why) {
            return WriteCore(false, opId, batchId, null, null, o, out why);
        }
        public void Dispose() {
            lock (sync) {
                if (disposed) return;
                disposed = true;
                if (fs != null) {
                    try { fs.Flush(true); } catch { }
                    try { fs.Dispose(); } catch { }
                    fs = null;
                }
            }
        }
    }

    private static bool VerifyLogFileHandle(
        IntPtr h, string canon, out EngineWin32.BY_HANDLE_FILE_INFORMATION info, out string why) {
        why = "";
        if (!EngineWin32.GetFileInformationByHandle(h, out info)) { why = "无法读取日志文件句柄信息"; return false; }
        uint bad = EngineWin32.FILE_ATTRIBUTE_DIRECTORY | EngineWin32.FILE_ATTRIBUTE_REPARSE_POINT;
        if ((info.dwFileAttributes & bad) != 0) { why = "日志路径指向目录或重解析点"; return false; }
        if (info.nNumberOfLinks > 1) { why = "日志文件存在多个硬链接"; return false; }
        string expectedLong;
        if (!EngineWin32.MatchesFinalDosPath(h, canon, out expectedLong)) {
            why = "日志文件真实路径与目标路径不一致（存在重解析点或重定向）"; return false;
        }
        return true;
    }

    private static string ValidateLogPathAndParent(string logPath, out string dir, out string why) {
        dir = ""; why = "";
        if (String.IsNullOrEmpty(logPath)) { why = "未指定日志路径"; return ""; }
        string canon = PathGuard.Canonical(logPath);
        if (canon.Length == 0 || !PathGuard.IsLocalDrivePath(canon)) { why = "日志路径无效（仅支持本地磁盘路径）"; return ""; }
        try { dir = Path.GetDirectoryName(canon) ?? ""; } catch { dir = ""; }
        if (dir.Length == 0) { why = "无法确定日志父目录"; return ""; }
        if (PathGuard.HasAnyReparseComponent(dir)) { why = "日志所在目录链包含符号链接或重解析点"; return ""; }
        return canon;
    }

    private static FileStream OpenVerifiedNoReparse(string logPath, uint access, uint share, uint disposition,
        uint flags, FileAccess managedAccess, int bufferSize, bool ensureParentDir, bool seekToEnd, out string why) {
        string dir, canon = ValidateLogPathAndParent(logPath, out dir, out why);
        if (canon.Length == 0) return null;
        if (ensureParentDir && !Directory.Exists(dir)) {
            try { Directory.CreateDirectory(dir); } catch (Exception ex) { why = ExMsg(ex); return null; }
            if (PathGuard.HasAnyReparseComponent(dir)) { why = "创建日志目录后检测到重解析点"; return null; }
        }
        IntPtr h = EngineWin32.OpenNoReparse(canon, access, share, disposition, flags);
        if (EngineWin32.IsInvalid(h)) { why = "打开日志文件失败（" + EngineWin32.LastWin32Message() + "）"; return null; }
        bool owned = false;
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info;
            if (!VerifyLogFileHandle(h, canon, out info, out why)) return null;
            SafeFileHandle sfh = new SafeFileHandle(h, true); owned = true;
            try {
                FileStream fs = new FileStream(sfh, managedAccess, bufferSize, false);
                if (seekToEnd) fs.Seek(0, SeekOrigin.End);
                return fs;
            } catch (Exception ex) { try { sfh.Dispose(); } catch { } why = ExMsg(ex); return null; }
        } finally { if (!owned) EngineWin32.CloseHandle(h); }
    }

    public static WriterSession OpenSession(string logPath, out string why) {
        uint acc = EngineWin32.GENERIC_WRITE | EngineWin32.FILE_READ_ATTRIBUTES;
        FileStream stream = OpenVerifiedNoReparse(
            logPath, acc, EngineWin32.SHARE_READ, EngineWin32.OPEN_ALWAYS, 0, FileAccess.Write, 65536, true, true, out why);
        if (stream == null) return null;
        try {
            byte[] probe = Encoding.UTF8.GetBytes("# writability-probe\r\n");
            stream.Write(probe, 0, probe.Length); stream.Flush(true);
            return new WriterSession(stream);
        } catch (Exception ex) { try { stream.Dispose(); } catch { } why = ExMsg(ex); return null; }
    }

    public static bool EnsureWritable(string logPath, out string why) {
        using (WriterSession s = OpenSession(logPath, out why)) return s != null;
    }
    public static bool WriteIntent(string logPath, string opId, string batchId, DeleteRequest r, string target, out string why) {
        return AppendRecord(logPath, true, opId, batchId, r, target, null, out why);
    }
    public static bool WriteOutcome(string logPath, string opId, string batchId, DeleteOutcome o, out string why) {
        return AppendRecord(logPath, false, opId, batchId, null, null, o, out why);
    }

    private static void AppendKv(StringBuilder sb, string key, string val) { sb.Append(key); AppendEscaped(sb, val); }
    private static void FormatRecord(StringBuilder sb, bool isIntent, string opId, string batchId,
        DeleteRequest r, string target, DeleteOutcome o) {
        CultureInfo inv = CultureInfo.InvariantCulture;
        sb.Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff", inv)).Append('\t').Append(isIntent ? IntentMark : OutcomeMark);
        AppendKv(sb, "\top=", opId); AppendKv(sb, "\tbatch=", batchId);
        if (isIntent) {
            AppendKv(sb, "\tpath=", String.IsNullOrEmpty(target) ? (r == null ? "" : r.Path) : target);
            sb.Append("\tdir=").Append((r != null && r.WasDirectory) ? "1" : "0");
            sb.Append("\tsize=").Append(r == null ? "0" : r.BytesAtScan.ToString(inv));
            sb.Append("\tmtime=").Append(r == null ? "0" : r.LastWriteUtcAtScan.Ticks.ToString(inv));
            sb.Append("\tro=").Append((r != null && r.WasReadOnly) ? "1" : "0");
            sb.Append("\tvol=").Append((r != null && r.IdAtScan.Ok) ? r.IdAtScan.VolumeSerial.ToString(inv) : "-");
            sb.Append("\tidx=").Append((r != null && r.IdAtScan.Ok) ? r.IdAtScan.Index.ToString(inv) : "-");
            AppendKv(sb, "\trisk=", r == null ? "" : r.Risk);
        } else {
            sb.Append("\tstatus=").Append(o == null ? DeleteStatus.OutcomeUnknown.ToString() : o.Status.ToString());
            sb.Append("\tkind=").Append(o == null ? DeleteRefusalKind.None.ToString() : o.Kind.ToString());
            AppendKv(sb, "\tpath=", o == null ? "" : o.Path);
            AppendKv(sb, "\tdetail=", o == null ? "" : o.Detail);
        }
    }

    private static void AppendEscaped(StringBuilder b, string s) {
        for (int i = 0; !String.IsNullOrEmpty(s) && i < s.Length; i++) {
            char c = s[i];
            if (c == '\\') b.Append("\\\\");
            else if (c == '\t') b.Append("\\t");
            else if (c == '\r') b.Append("\\r");
            else if (c == '\n') b.Append("\\n");
            else b.Append(c);
        }
    }

    private static bool AppendRecord(string logPath, bool isIntent, string opId, string batchId,
        DeleteRequest r, string target, DeleteOutcome o, out string why) {
        StringBuilder sb = new StringBuilder(256);
        FormatRecord(sb, isIntent, opId, batchId, r, target, o);
        uint acc = EngineWin32.GENERIC_WRITE | EngineWin32.FILE_READ_ATTRIBUTES;
        using (FileStream fs = OpenVerifiedNoReparse(logPath, acc, EngineWin32.SHARE_READ,
            EngineWin32.OPEN_ALWAYS, EngineWin32.FILE_FLAG_WRITE_THROUGH, FileAccess.Write, 4096, true, true, out why)) {
            if (fs == null) return false;
            try {
                sb.Append("\r\n");
                byte[] bytes = Encoding.UTF8.GetBytes(sb.ToString());
                fs.Write(bytes, 0, bytes.Length); fs.Flush(true); return true;
            } catch (Exception ex) { why = ExMsg(ex); return false; }
        }
    }

    public static string Esc(string s) {
        if (String.IsNullOrEmpty(s)) return "";
        StringBuilder b = new StringBuilder(s.Length + 8); AppendEscaped(b, s); return b.ToString();
    }
    public static string Unesc(string s) {
        if (String.IsNullOrEmpty(s)) return "";
        StringBuilder b = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++) {
            if (s[i] != '\\' || i + 1 >= s.Length) { b.Append(s[i]); continue; }
            char n = s[++i];
            if (n == '\\') b.Append('\\');
            else if (n == 't') b.Append('\t');
            else if (n == 'r') b.Append('\r');
            else if (n == 'n') b.Append('\n');
            else b.Append('\\').Append(n);
        }
        return b.ToString();
    }

    private static void ScanStreamLines(Stream fs, Action<string, string, string> onLine) {
        using (StreamReader sr = new StreamReader(fs, Encoding.UTF8)) {
            string raw;
            while ((raw = sr.ReadLine()) != null) {
                string[] parts = raw.Split('\t');
                if (parts.Length < 3) continue;
                string op = "", path = "";
                for (int i = 2; i < parts.Length; i++) {
                    int eq = parts[i].IndexOf('=');
                    if (eq <= 0) continue;
                    string k = parts[i].Substring(0, eq), v = parts[i].Substring(eq + 1);
                    if (k == "op") op = Unesc(v); else if (k == "path") path = Unesc(v);
                }
                if (op.Length > 0) onLine(parts[1], op, path);
            }
        }
    }

    private static List<KeyValuePair<string, string>> PendingFromStream(Stream fs) {
        Dictionary<string, string> intents = new Dictionary<string, string>();
        List<string> order = new List<string>();
        HashSet<string> outcomes = new HashSet<string>();
        ScanStreamLines(fs, delegate(string mark, string op, string path) {
            if (mark == IntentMark) { if (!intents.ContainsKey(op)) { intents[op] = path; order.Add(op); } }
            else if (mark == OutcomeMark) outcomes.Add(op);
        });
        List<KeyValuePair<string, string>> pending = new List<KeyValuePair<string, string>>();
        foreach (string op in order)
            if (!outcomes.Contains(op)) pending.Add(new KeyValuePair<string, string>(op, intents[op]));
        return pending;
    }

    private static FileStream OpenExistingLogForRead(string logPath, out bool missing, out string error) {
        missing = false;
        string dir, canon = ValidateLogPathAndParent(logPath, out dir, out error);
        if (canon.Length == 0) return null;
        try {
            FileAttributes attrs = File.GetAttributes(canon);
            if ((attrs & FileAttributes.ReparsePoint) != 0) { error = "日志文件为符号链接或重解析点"; return null; }
            if ((attrs & FileAttributes.Directory) != 0) { error = "日志路径指向目录而非普通文件"; return null; }
        } catch (FileNotFoundException) { missing = true; return null; }
        catch (DirectoryNotFoundException) { missing = true; return null; }
        catch (Exception ex) { error = "无法读取日志属性：" + ex.GetType().Name; return null; }
        uint acc = EngineWin32.GENERIC_READ | EngineWin32.FILE_READ_ATTRIBUTES;
        return OpenVerifiedNoReparse(
            canon, acc, EngineWin32.SHARE_ALL, EngineWin32.OPEN_EXISTING, 0, FileAccess.Read, 16384, false, false, out error);
    }

    public static bool TryPendingOps(string logPath, out List<KeyValuePair<string, string>> pending, out string error) {
        pending = new List<KeyValuePair<string, string>>();
        bool missing;
        using (FileStream fs = OpenExistingLogForRead(logPath, out missing, out error)) {
            if (missing) return true;
            if (fs == null) { pending = null; return false; }
            try { pending = PendingFromStream(fs); return true; }
            catch (Exception ex) { pending = null; error = ExMsg(ex); return false; }
        }
    }

    public static List<KeyValuePair<string, string>> PendingOps(string logPath) {
        List<KeyValuePair<string, string>> pending; string error;
        return (TryPendingOps(logPath, out pending, out error) && pending != null)
            ? pending : new List<KeyValuePair<string, string>>();
    }

    public static List<string> AllOpIds(string logPath) {
        List<string> ids = new List<string>();
        bool missing; string err;
        using (FileStream fs = OpenExistingLogForRead(logPath, out missing, out err)) {
            if (fs == null) return ids;
            HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
            try { ScanStreamLines(fs, delegate(string m, string op, string p) { if (seen.Add(op)) ids.Add(op); }); } catch { }
        }
        return ids;
    }

    public static bool RotateIfOversizedAndClean(string logPath, long maxBytes) {
        if (maxBytes < 0) return false;
        string dir, err, canon = ValidateLogPathAndParent(logPath, out dir, out err);
        if (canon.Length == 0) return false;
        uint acc = EngineWin32.DELETE | EngineWin32.GENERIC_READ | EngineWin32.GENERIC_WRITE | EngineWin32.FILE_READ_ATTRIBUTES;
        IntPtr h = EngineWin32.OpenNoReparse(canon, acc, 0, EngineWin32.OPEN_EXISTING, 0);
        if (EngineWin32.IsInvalid(h)) return false;
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info;
            long len = VerifyLogFileHandle(h, canon, out info, out err)
                ? (((long)info.nFileSizeHigh << 32) | info.nFileSizeLow) : -1L;
            if (len <= maxBytes) return false;
            using (FileStream fs = new FileStream(new SafeFileHandle(h, false), FileAccess.Read, 16384, false))
                if (PendingFromStream(fs).Count > 0) return false;
            string stem = Path.GetFileNameWithoutExtension(canon), ext = Path.GetExtension(canon);
            string oldName = String.IsNullOrEmpty(stem)
                ? "delete-log.old.txt" : (String.IsNullOrEmpty(ext) ? (stem + ".old") : (stem + ".old" + ext));
            string archivePath = Path.Combine(dir, oldName);
            return IsArchiveTargetSafe(archivePath) && RenameHandleReplaceIfExists(h, archivePath);
        } catch { return false; } finally { EngineWin32.CloseHandle(h); }
    }

    private static bool IsArchiveTargetSafe(string archivePath) {
        string canon = PathGuard.Canonical(archivePath);
        if (canon.Length == 0 || !PathGuard.IsLocalDrivePath(canon)) return false;
        IntPtr h = EngineWin32.OpenNoReparse(
            canon, EngineWin32.FILE_READ_ATTRIBUTES, EngineWin32.SHARE_ALL, EngineWin32.OPEN_EXISTING, 0);
        if (EngineWin32.IsInvalid(h)) return Marshal.GetLastWin32Error() == EngineWin32.ERROR_FILE_NOT_FOUND;
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info; string why;
            return VerifyLogFileHandle(h, canon, out info, out why);
        } finally { EngineWin32.CloseHandle(h); }
    }

    private static bool RenameHandleReplaceIfExists(IntPtr handle, string destFullPath) {
        byte[] nameBytes = Encoding.Unicode.GetBytes(destFullPath);
        int headerSize = IntPtr.Size * 2 + 4, totalSize = headerSize + nameBytes.Length + 2;
        IntPtr buf = Marshal.AllocHGlobal(totalSize);
        try {
            for (int i = 0; i < headerSize; i++) Marshal.WriteByte(buf, i, 0);
            Marshal.WriteByte(buf, 0, 1); Marshal.WriteInt32(buf, IntPtr.Size * 2, nameBytes.Length);
            Marshal.Copy(nameBytes, 0, new IntPtr(buf.ToInt64() + headerSize), nameBytes.Length);
            Marshal.WriteInt16(buf, headerSize + nameBytes.Length, 0);
            return EngineWin32.SetFileInformationByHandle(handle, EngineWin32.FileRenameInfo, buf, (uint)totalSize);
        } finally { Marshal.FreeHGlobal(buf); }
    }
}
