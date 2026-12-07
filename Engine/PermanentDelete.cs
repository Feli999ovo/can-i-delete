using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

public sealed class PermanentDeleteBin : IRecycleBin {
    private const uint ExclusiveAccess = EngineWin32.DELETE | EngineWin32.FILE_READ_ATTRIBUTES | EngineWin32.GENERIC_READ;

    public bool IsAvailable(string path, long bytes, bool sizeComplete, out string reason, out DeleteRefusalKind kind) {
        reason = sizeComplete ? "" : "目标体积不完整";
        kind = sizeComplete ? DeleteRefusalKind.None : DeleteRefusalKind.DirSizeIncomplete; return sizeComplete;
    }
    public RecycleEvidence SendFile(string path) { throw new NotSupportedException("请使用 DeleteVerified"); }
    public static string DeleteVerified(string p, FileIdentity id) { return DeleteVerified(p, id, -1, DateTime.MinValue, null); }

    private static bool TryWriteTime(ref EngineWin32.BY_HANDLE_FILE_INFORMATION i, out DateTime utc) {
        utc = DateTime.MinValue; long raw = ((long)i.ftWriteHigh << 32) | i.ftWriteLow;
        if (raw <= 0) return false;
        try { utc = DateTime.FromFileTimeUtc(raw); return true; } catch { return false; }
    }
    private static T RunWithStream<T>(IntPtr h, long size, Func<Stream, T> fn) {
        HandleReadStream hs = tlsHandleStream ?? (tlsHandleStream = new HandleReadStream());
        hs.Attach(h, size); try { return fn(hs); } finally { hs.Detach(); }
    }
    private static bool ReadVerifiedFileInfo(IntPtr h, string canon, bool checkDosPath,
        out EngineWin32.BY_HANDLE_FILE_INFORMATION info, out FileIdentity id, out string expectedLong, out string reason) {
        id = new FileIdentity(); expectedLong = ""; reason = "";
        if (!EngineWin32.GetFileInformationByHandle(h, out info)) { reason = "无法读取句柄文件信息"; return false; }
        if ((info.dwFileAttributes & EngineWin32.FILE_ATTRIBUTE_DIRECTORY) != 0) { reason = "句柄指向目录，不是普通文件"; return false; }
        if ((info.dwFileAttributes & EngineWin32.FILE_ATTRIBUTE_REPARSE_POINT) != 0) { reason = "句柄指向重解析点"; return false; }
        if (info.nNumberOfLinks != 1) { reason = "文件存在多个硬链接，拒绝移入回收站"; return false; }
        if (checkDosPath && !EngineWin32.MatchesFinalDosPath(h, canon, out expectedLong)) {
            reason = "句柄真实路径与目标路径不一致（存在上级重解析点或重定向）"; return false;
        }
        id = new FileIdentity {
            Ok = true, VolumeSerial = info.dwVolumeSerialNumber, IndexHigh = info.nFileIndexHigh, IndexLow = info.nFileIndexLow
        };
        return true;
    }

    public static string DeleteVerified(string path, FileIdentity expected, long expectedBytes,
        DateTime expectedWriteUtc, Func<Stream, string> verifyContent) {
        string canon = PathGuard.Canonical(path);
        if (canon.Length == 0 || !PathGuard.IsLocalDrivePath(canon)) return "目标路径无效，未删除";
        IntPtr h = EngineWin32.OpenNoReparse(canon, ExclusiveAccess, 0, EngineWin32.OPEN_EXISTING, 0);
        if (EngineWin32.IsInvalid(h)) return "无法独占打开（" + EngineWin32.LastWin32Message() + "），未删除";
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info; string expectedLong; DateTime w;
            if (!EngineWin32.GetFileInformationByHandle(h, out info)) return "无法读取句柄身份，未删除";
            if ((info.dwFileAttributes & (EngineWin32.FILE_ATTRIBUTE_DIRECTORY | EngineWin32.FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
                return "句柄指向目录或重解析点，未删除";
            if (!EngineWin32.MatchesFinalDosPath(h, canon, out expectedLong))
                return "句柄真实路径与目标路径不一致（存在上级重解析点或重定向），未删除";
            ulong index = ((ulong)info.nFileIndexHigh << 32) | info.nFileIndexLow;
            if (!expected.Ok || info.dwVolumeSerialNumber != expected.VolumeSerial || index != expected.Index)
                return "打开的文件与扫描时不是同一个（已被替换），未删除";
            if (info.nNumberOfLinks != 1) return "文件存在多个硬链接，删除一处无法收回空间，未删除";
            long size = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
            if (expectedBytes >= 0 && size != expectedBytes) return "文件大小已变化，未删除";
            if (expectedWriteUtc != DateTime.MinValue) {
                if (!TryWriteTime(ref info, out w)) return "文件修改时间无效，未删除";
                if (Math.Abs((w - expectedWriteUtc).TotalSeconds) > 2) return "文件修改时间已变化，未删除";
            }
            string bad = verifyContent == null ? null : RunWithStream(h, size, verifyContent);
            if (bad != null) return "最终内容复核未通过（" + bad + "），未删除";
            return EngineWin32.DisposeStandard(h) ? null : ("设置删除标记失败（" + EngineWin32.LastWin32Message() + "），未删除");
        } finally { EngineWin32.CloseHandle(h); }
    }

    internal static DeleteOutcome BuildPermanentOutcome(string reqPath, string opId, string target,
        FileIdentity nowId, string refused, bool checkManaged) {
        bool gone = IsPathGoneFast(target) && (!checkManaged || (!File.Exists(target) && !Directory.Exists(target)));
        DeleteStatus st = DeleteStatus.OutcomeUnknown; string det;
        if (refused == null && gone) {
            st = DeleteStatus.DeletedVerified;
            det = "已永久删除（不可恢复）；删除前已在同一句柄上核对最终路径、身份、大小、时间与内容";
        } else if (refused != null && !gone) {
            FileIdentity after = FileIdentityProbe.Capture(target); bool same = after.Ok && after.SameAs(nowId);
            st = same ? DeleteStatus.FailedStillPresent : DeleteStatus.OutcomeUnknown;
            det = refused + (same ? "；原文件仍在、未改变" : "；原位置对象身份已变化，请人工核实");
        } else det = "删除结果无法核对（报告=" + (refused ?? "成功") + "，原路径仍在=" + !gone + "），已停止";
        return new DeleteOutcome { Path = reqPath, OpId = opId, Dispatch = DispatchState.Dispatched, Status = st, Detail = det };
    }
    internal static bool TryFastVerifyAndDelete(DeleteRequest r, string target, string leafName, string expLong,
        DateTime nowUtc, string bId, string opId, DeleteLog.WriterSession log, ref bool intent, out DeleteOutcome outcome) {
        outcome = null;
        if (log == null || !r.IdAtScan.Ok || r.BytesAtScan < 0 || r.LastWriteUtcAtScan == DateTime.MinValue) return false;
        IntPtr h = EngineWin32.OpenNoReparse(target, ExclusiveAccess, 0, EngineWin32.OPEN_EXISTING, 0);
        if (EngineWin32.IsInvalid(h)) return false;
        FileIdentity nowId; bool closed = false; string refused = null;
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info; string u1, u2; DateTime writeUtc;
            if (!ReadVerifiedFileInfo(h, target, false, out info, out nowId, out u1, out u2)) return false;
            long size = ((long)info.nFileSizeHigh << 32) | info.nFileSizeLow;
            bool roNow = (info.dwFileAttributes & EngineWin32.FILE_ATTRIBUTE_READONLY) != 0;
            if (!nowId.SameAs(r.IdAtScan) || size != r.BytesAtScan || roNow != r.WasReadOnly) return false;
            if (!TryWriteTime(ref info, out writeUtc) || Math.Abs((writeUtc - r.LastWriteUtcAtScan).TotalSeconds) > 2.0)
                return false;
            if (!PathGuard.VerifyFinalDosPathEquals(h, expLong)) return false;
            ScanItem live = new ScanItem {
                Path = target, Name = leafName, Bytes = size, SizeComplete = true,
                LastWriteUtc = writeUtc, Days = Math.Max(0, (int)(nowUtc - writeUtc).TotalDays)
            };
            Evidence fresh = RunWithStream(h, size, delegate(Stream s) {
                return SafetyPolicy.DecideForOpenExclusiveStream(live, s, writeUtc, nowUtc);
            });
            if (!fresh.PolicyEligible || fresh.Risk != r.Risk) return false;
            string intentWhy;
            if (!log.WriteIntent(opId, bId, r, target, out intentWhy)) {
                outcome = DeleteEngine.NoDispatch(r, opId, DeleteRefusalKind.LogUnwritable, "审计日志写入 intent 失败，已拒绝派发操作（" + intentWhy + "）。未执行任何操作。");
                return true;
            }
            intent = true;
            if (!EngineWin32.MarkHandleForImmediateDelete(h)) refused = "设置删除标记失败（" + EngineWin32.LastWin32Message() + "），未删除";
            EngineWin32.CloseHandle(h); closed = true;
        } finally { if (!closed) EngineWin32.CloseHandle(h); }
        outcome = BuildPermanentOutcome(r.Path, opId, target, nowId, refused, false);
        return true;
    }
    internal static bool IsPathGoneFast(string path) {
        if (EngineWin32.GetFileAttributesW(path) != EngineWin32.INVALID_FILE_ATTRIBUTES) return false;
        int err = Marshal.GetLastWin32Error();
        return err == EngineWin32.ERROR_FILE_NOT_FOUND || err == EngineWin32.ERROR_PATH_NOT_FOUND;
    }
    public static bool TryDeleteEmptyDirVerified(string dir) {
        string canon = PathGuard.Canonical(dir);
        if (canon.Length <= 3 || !PathGuard.IsLocalDrivePath(canon)) return false;
        IntPtr h = EngineWin32.OpenNoReparse(canon, EngineWin32.DELETE | EngineWin32.FILE_READ_ATTRIBUTES,
            0, EngineWin32.OPEN_EXISTING, EngineWin32.FILE_FLAG_BACKUP_SEMANTICS);
        if (EngineWin32.IsInvalid(h)) return false;
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info; string expectedLong;
            return EngineWin32.GetFileInformationByHandle(h, out info)
                && (info.dwFileAttributes & EngineWin32.FILE_ATTRIBUTE_DIRECTORY) != 0
                && (info.dwFileAttributes & EngineWin32.FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && EngineWin32.MatchesFinalDosPath(h, canon, out expectedLong) && EngineWin32.DisposeStandard(h);
        } finally { EngineWin32.CloseHandle(h); }
    }
    internal static bool VerifySingleFileHandle(string path, out FileIdentity id, out string expectedLong, out string reason) {
        id = new FileIdentity(); expectedLong = ""; reason = "";
        string canon = PathGuard.Canonical(path);
        if (canon.Length == 0 || !PathGuard.IsLocalDrivePath(canon)) { reason = "目标路径无效"; return false; }
        uint sh = EngineWin32.SHARE_ALL;
        IntPtr h = EngineWin32.OpenNoReparse(canon, EngineWin32.FILE_READ_ATTRIBUTES, sh, EngineWin32.OPEN_EXISTING, 0);
        if (EngineWin32.IsInvalid(h)) { reason = "无法读取目标文件句柄（" + EngineWin32.LastWin32Message() + "）"; return false; }
        try {
            EngineWin32.BY_HANDLE_FILE_INFORMATION info;
            return ReadVerifiedFileInfo(h, canon, true, out info, out id, out expectedLong, out reason);
        } finally { EngineWin32.CloseHandle(h); }
    }

    internal sealed class HandleReadStream : Stream {
        private IntPtr handle;
        private long fileLen, logicalPos, handlePos;
        private readonly byte[] headCache = new byte[512];
        private int headCachedBytes;
        private bool headLoaded;
        public void Attach(IntPtr h, long len) {
            handle = h; fileLen = len; logicalPos = handlePos = headCachedBytes = 0; headLoaded = false;
        }
        public void Detach() { handle = IntPtr.Zero; }
        public override bool CanRead { get { return true; } }
        public override bool CanSeek { get { return true; } }
        public override bool CanWrite { get { return false; } }
        public override long Length { get { return fileLen; } }
        public override long Position { get { return logicalPos; } set { Seek(value, SeekOrigin.Begin); } }
        public override void Flush() { }
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] buffer, int offset, int count) { throw new NotSupportedException(); }
        public override long Seek(long off, SeekOrigin origin) {
            if (origin != SeekOrigin.Begin && origin != SeekOrigin.Current && origin != SeekOrigin.End)
                throw new ArgumentOutOfRangeException("origin");
            long target = origin == SeekOrigin.Begin ? off : origin == SeekOrigin.Current ? logicalPos + off : fileLen + off;
            if (target < 0) throw new IOException("Seek before beginning of stream.");
            return logicalPos = target;
        }
        private void EnsureOsPos(long pos) {
            if (handlePos != pos && !EngineWin32.SetFilePointerEx(handle, pos, out handlePos, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
        public override int Read(byte[] buffer, int offset, int count) {
            if (buffer == null) throw new ArgumentNullException("buffer");
            if (offset < 0 || count < 0 || offset + count > buffer.Length) throw new ArgumentOutOfRangeException();
            if (count == 0 || logicalPos >= fileLen) return 0;
            if (!headLoaded && logicalPos == 0 && count <= headCache.Length) {
                EnsureOsPos(0); uint got, want = (uint)Math.Min((long)headCache.Length, fileLen);
                if (!EngineWin32.ReadFile(handle, headCache, want, out got, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                headCachedBytes = (int)got; handlePos = got; headLoaded = true;
            }
            bool inHead = headLoaded && logicalPos < headCachedBytes
                && (logicalPos + count <= headCachedBytes || headCachedBytes == fileLen);
            if (inHead) {
                int avail = Math.Min(count, (int)(headCachedBytes - logicalPos));
                Buffer.BlockCopy(headCache, (int)logicalPos, buffer, offset, avail);
                logicalPos += avail; return avail;
            }
            EnsureOsPos(logicalPos);
            int maxRead = (int)Math.Min((long)count, fileLen - logicalPos);
            byte[] dst = offset == 0 ? buffer : new byte[Math.Min(maxRead, 8192)];
            uint gotBytes, ask = (uint)(offset == 0 ? maxRead : dst.Length);
            if (!EngineWin32.ReadFile(handle, dst, ask, out gotBytes, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            if (offset != 0 && gotBytes > 0) Buffer.BlockCopy(dst, 0, buffer, offset, (int)gotBytes);
            logicalPos += gotBytes; handlePos += gotBytes; return (int)gotBytes;
        }
    }
    [ThreadStatic] private static HandleReadStream tlsHandleStream;
}
