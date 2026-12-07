using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

internal static class ShellRecycle {
    private const UnmanagedType WStr = UnmanagedType.LPWStr;
    [ComImport, Guid("3ad05575-8857-4850-9277-11b85bdb8e09")] internal class FileOperation { }
    [ComImport, Guid("947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IFileOperation {
        [PreserveSig] int Advise(IFileOperationProgressSink pfops, out uint cookie);
        [PreserveSig] int Unadvise(uint cookie);
        [PreserveSig] int SetOperationFlags(uint flags);
        [PreserveSig] int SetProgressMessage([MarshalAs(WStr)] string msg);
        [PreserveSig] int SetProgressDialog(IntPtr pd);
        [PreserveSig] int SetProperties(IntPtr pproparray);
        [PreserveSig] int SetOwnerWindow(IntPtr hwnd);
        [PreserveSig] int ApplyPropertiesToItem(IShellItem psi);
        [PreserveSig] int ApplyPropertiesToItems(IntPtr punkItems);
        [PreserveSig] int RenameItem(IShellItem psi, [MarshalAs(WStr)] string name, IFileOperationProgressSink pfopsItem);
        [PreserveSig] int RenameItems(IntPtr punkItems, [MarshalAs(WStr)] string name);
        [PreserveSig] int MoveItem(IShellItem psi, IShellItem dest, [MarshalAs(WStr)] string n, IFileOperationProgressSink s);
        [PreserveSig] int MoveItems(IntPtr punkItems, IShellItem psiDest);
        [PreserveSig] int CopyItem(IShellItem psi, IShellItem dest, [MarshalAs(WStr)] string n, IFileOperationProgressSink s);
        [PreserveSig] int CopyItems(IntPtr punkItems, IShellItem psiDest);
        [PreserveSig] int DeleteItem(IShellItem psi, IFileOperationProgressSink pfopsItem);
        [PreserveSig] int DeleteItems(IntPtr punkItems);
        [PreserveSig] int NewItem(IShellItem d, uint a, [MarshalAs(WStr)] string n, [MarshalAs(WStr)] string t,
            IFileOperationProgressSink s);
        [PreserveSig] int PerformOperations();
        [PreserveSig] int GetAnyOperationsAborted([MarshalAs(UnmanagedType.Bool)] out bool aborted);
    }
    [ComImport, Guid("43826d1e-e718-42ee-bc55-a1e261c37bfe"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IShellItem {
        [PreserveSig] int BindToHandler(IntPtr pbc, ref Guid bhid, ref Guid riid, out IntPtr ppv);
        [PreserveSig] int GetParent(out IShellItem parent);
        [PreserveSig] int GetDisplayName(uint sigdnName, [MarshalAs(WStr)] out string name);
        [PreserveSig] int GetAttributes(uint mask, out uint attrs);
        [PreserveSig] int Compare(IShellItem other, uint hint, out int order);
    }
    [ComImport, Guid("04b0f1a7-9490-44bc-96e1-4296a31252e2"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IFileOperationProgressSink {
        [PreserveSig] int StartOperations();
        [PreserveSig] int FinishOperations(int hrResult);
        [PreserveSig] int PreRenameItem(uint flags, IShellItem psi, [MarshalAs(WStr)] string newName);
        [PreserveSig] int PostRenameItem(uint f, IShellItem p, [MarshalAs(WStr)] string n, int hr, IShellItem created);
        [PreserveSig] int PreMoveItem(uint flags, IShellItem psi, IShellItem psiDest, [MarshalAs(WStr)] string newName);
        [PreserveSig] int PostMoveItem(uint f, IShellItem p, IShellItem d, [MarshalAs(WStr)] string n, int hr, IShellItem c);
        [PreserveSig] int PreCopyItem(uint flags, IShellItem psi, IShellItem psiDest, [MarshalAs(WStr)] string newName);
        [PreserveSig] int PostCopyItem(uint f, IShellItem p, IShellItem d, [MarshalAs(WStr)] string n, int hr, IShellItem c);
        [PreserveSig] int PreDeleteItem(uint flags, IShellItem psi);
        [PreserveSig] int PostDeleteItem(uint flags, IShellItem psi, int hrDelete, IShellItem psiNewlyCreated);
        [PreserveSig] int PreNewItem(uint flags, IShellItem psiDest, [MarshalAs(WStr)] string newName);
        [PreserveSig] int PostNewItem(uint f, IShellItem d, [MarshalAs(WStr)] string n, [MarshalAs(WStr)] string t,
            uint a, int hr, IShellItem c);
        [PreserveSig] int UpdateProgress(uint workTotal, uint workSoFar);
        [PreserveSig] int ResetTimer();
        [PreserveSig] int PauseTimer();
        [PreserveSig] int ResumeTimer();
    }
    internal const uint FOF_NOCONFIRMATION = 0x00000010u, FOF_ALLOWUNDO = 0x00000040u, FOF_NOERRORUI = 0x00000400u;
    internal const uint FOFX_RECYCLEONDELETE = 0x00080000u, FOFX_EARLYFAILURE = 0x00100000u;
    internal const uint Flags = FOFX_RECYCLEONDELETE | FOFX_EARLYFAILURE | FOF_NOERRORUI | FOF_ALLOWUNDO | FOF_NOCONFIRMATION;
    internal const uint TSF_DELETE_RECYCLE_IF_POSSIBLE = 0x0080u, SIGDN_DESKTOPABSOLUTEPARSING = 0x80028000u;
    internal const int HR_ERROR_CANCELLED = unchecked((int)0x800704C7);
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    internal static extern void SHCreateItemFromParsingName(
        [MarshalAs(WStr)] string path, IntPtr pbc, [MarshalAs(UnmanagedType.LPStruct)] Guid riid, out IShellItem item);
    internal static IShellItem Item(string path) {
        IShellItem it; SHCreateItemFromParsingName(path, IntPtr.Zero, typeof(IShellItem).GUID, out it); return it;
    }
    internal static string Display(IShellItem it) {
        try { string s; return (it != null && it.GetDisplayName(SIGDN_DESKTOPABSOLUTEPARSING, out s) >= 0) ? (s ?? "") : ""; }
        catch { return ""; }
    }
}
public sealed class RecycleEvidence {
    public int HrPerform = -1, HrDelete;
    public bool PostDeleteItemFired, NewlyCreatedPresent, Aborted;
    public string RecycledTo = "";
    public bool CancelledBeforeDispatch { get { return PostDeleteItemFired && HrDelete == ShellRecycle.HR_ERROR_CANCELLED; } }
    internal RecycleEvidence Fail(int hr) { HrPerform = hr; return this; }
}
internal sealed class RecycleSink : ShellRecycle.IFileOperationProgressSink {
    private readonly string expectedLongPath;
    private readonly FileIdentity expectedId;
    private readonly bool enforceIdentity;
    public int PostDeleteItemCount, StartCalls, FinishCalls, HrDelete;
    public bool NewlyCreatedPresent;
    public string RecycledTo = "";
    public RecycleSink(string lp, FileIdentity id, bool enf) {
        expectedLongPath = lp ?? ""; expectedId = id; enforceIdentity = enf;
    }
    public int StartOperations() { StartCalls++; return 0; }
    public int FinishOperations(int hrResult) { FinishCalls++; return 0; }
    public int PreRenameItem(uint f, ShellRecycle.IShellItem p, string n) { return 0; }
    public int PostRenameItem(uint f, ShellRecycle.IShellItem p, string n, int hr, ShellRecycle.IShellItem c) { return 0; }
    public int PreMoveItem(uint f, ShellRecycle.IShellItem p, ShellRecycle.IShellItem d, string n) { return 0; }
    public int PostMoveItem(
        uint f, ShellRecycle.IShellItem p, ShellRecycle.IShellItem d, string n, int hr, ShellRecycle.IShellItem c) { return 0; }
    public int PreCopyItem(uint f, ShellRecycle.IShellItem p, ShellRecycle.IShellItem d, string n) { return 0; }
    public int PostCopyItem(
        uint f, ShellRecycle.IShellItem p, ShellRecycle.IShellItem d, string n, int hr, ShellRecycle.IShellItem c) { return 0; }
    public int PreNewItem(uint f, ShellRecycle.IShellItem d, string n) { return 0; }
    public int PostNewItem(
        uint f, ShellRecycle.IShellItem d, string n, string t, uint a, int hr, ShellRecycle.IShellItem c) { return 0; }
    public int UpdateProgress(uint workTotal, uint workSoFar) { return 0; }
    public int ResetTimer() { return 0; }
    public int PauseTimer() { return 0; }
    public int ResumeTimer() { return 0; }
    public int PreDeleteItem(uint flags, ShellRecycle.IShellItem psi) {
        try {
            string dp = ((flags & ShellRecycle.TSF_DELETE_RECYCLE_IF_POSSIBLE) != 0 && psi != null)
                ? ShellRecycle.Display(psi) : "";
            FileIdentity liveId; string liveLong, why;
            if (dp.Length == 0 || !PathGuard.IsLocalDrivePath(dp) || PathGuard.HasAnyReparseComponent(dp)
                || !PermanentDeleteBin.VerifySingleFileHandle(dp, out liveId, out liveLong, out why))
                return ShellRecycle.HR_ERROR_CANCELLED;
            bool pathDiff = expectedLongPath.Length > 0
                && !String.Equals(liveLong, expectedLongPath, StringComparison.OrdinalIgnoreCase);
            return (pathDiff || (enforceIdentity && (!expectedId.Ok || !liveId.SameAs(expectedId))))
                ? ShellRecycle.HR_ERROR_CANCELLED : 0;
        } catch { return ShellRecycle.HR_ERROR_CANCELLED; }
    }
    public int PostDeleteItem(uint flags, ShellRecycle.IShellItem psi, int hrDelete, ShellRecycle.IShellItem psiNewlyCreated) {
        if (++PostDeleteItemCount == 1) {
            HrDelete = hrDelete; RecycledTo = psiNewlyCreated != null ? ShellRecycle.Display(psiNewlyCreated) : "";
            NewlyCreatedPresent = hrDelete >= 0 && psiNewlyCreated != null
                && RecycledTo.IndexOf("\\$Recycle.Bin\\", StringComparison.OrdinalIgnoreCase) >= 0;
        } else NewlyCreatedPresent = false;
        return 0;
    }
}
public sealed class WindowsRecycleBin : IRecycleBin {
    public static int RealDispatchAttempts, RealGateBypasses;
    private int singleFileQuota;
    private readonly string expectedLongPath;
    private readonly FileIdentity expectedId;
    private readonly bool hasExpectedIdentity;
    public WindowsRecycleBin() : this(0, "", default(FileIdentity), false) { }
    private WindowsRecycleBin(int quota, string longPath, FileIdentity id, bool hasId) {
        singleFileQuota = quota; expectedLongPath = longPath ?? ""; expectedId = id; hasExpectedIdentity = hasId;
    }
    internal static WindowsRecycleBin CreateForSingleFile() { return new WindowsRecycleBin(1, "", default(FileIdentity), false); }
    internal static WindowsRecycleBin CreateForSingleFile(string p, FileIdentity i) {
        return new WindowsRecycleBin(1, p, i, i.Ok);
    }
    public bool IsAvailable(string p, long b, bool sc, out string r, out DeleteRefusalKind k) {
        return RecycleBinProbe.IsSupported(p, b, sc, out r, out k);
    }
    public RecycleEvidence SendFile(string path) {
        Interlocked.Increment(ref RealDispatchAttempts);
        RecycleEvidence ev = new RecycleEvidence();
        ShellRecycle.IFileOperation op = null; ShellRecycle.IShellItem item = null;
        uint cookie = 0; bool advised = false, comCreated = false;
        const int BadArg = unchecked((int)0x80070057);
        try {
            if (Interlocked.Exchange(ref singleFileQuota, 0) != 1) {
                DeleteEngine.RequireGate(); Interlocked.Increment(ref RealGateBypasses);
            }
            string canon = PathGuard.Canonical(path);
            if (canon.Length == 0 || !PathGuard.IsLocalDrivePath(canon) || Directory.Exists(canon)
                || PathGuard.IsReparsePoint(canon) || PathGuard.HasAnyReparseComponent(canon)) return ev.Fail(BadArg);
            if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA) return ev.Fail(unchecked((int)0x80010106));
            FileIdentity liveId; string liveLong, why;
            if (!PermanentDeleteBin.VerifySingleFileHandle(canon, out liveId, out liveLong, out why)) return ev.Fail(BadArg);
            if ((expectedLongPath.Length > 0 && !String.Equals(liveLong, expectedLongPath, StringComparison.OrdinalIgnoreCase))
                || (hasExpectedIdentity && (!expectedId.Ok || !liveId.SameAs(expectedId))))
                return ev.Fail(ShellRecycle.HR_ERROR_CANCELLED);
            string sinkPath = expectedLongPath.Length > 0 ? expectedLongPath : liveLong;
            RecycleSink sink = new RecycleSink(sinkPath, hasExpectedIdentity ? expectedId : liveId, true);
            op = (ShellRecycle.IFileOperation)new ShellRecycle.FileOperation(); comCreated = true;
            if ((ev.HrPerform = op.SetOperationFlags(ShellRecycle.Flags)) < 0
                || (ev.HrPerform = op.Advise(sink, out cookie)) < 0) return ev;
            advised = true; item = ShellRecycle.Item(canon);
            if ((ev.HrPerform = op.DeleteItem(item, null)) < 0) return ev;
            ev.HrPerform = op.PerformOperations();
            bool aborted; try { op.GetAnyOperationsAborted(out aborted); ev.Aborted = aborted; } catch { }
            ev.HrDelete = sink.HrDelete; ev.PostDeleteItemFired = sink.PostDeleteItemCount > 0; ev.RecycledTo = sink.RecycledTo;
            ev.NewlyCreatedPresent = sink.PostDeleteItemCount == 1 && sink.HrDelete >= 0 && sink.NewlyCreatedPresent
                && sink.RecycledTo.IndexOf("\\$Recycle.Bin\\", StringComparison.OrdinalIgnoreCase) >= 0;
            return ev;
        } finally {
            if (item != null) { try { Marshal.ReleaseComObject(item); } catch { } }
            if (advised && op != null) { try { op.Unadvise(cookie); } catch { } }
            if (op != null) { try { Marshal.ReleaseComObject(op); } catch { } }
            if (comCreated) { GC.Collect(); GC.WaitForPendingFinalizers(); }
        }
    }
    public static DeleteStatus Classify(RecycleEvidence ev, bool sourceStillThere, bool identitySame) {
        if (sourceStillThere) return identitySame ? DeleteStatus.FailedStillPresent : DeleteStatus.OutcomeUnknown;
        return (ev != null && ev.PostDeleteItemFired && ev.NewlyCreatedPresent)
            ? DeleteStatus.RecycledVerified : DeleteStatus.OutcomeUnknown;
    }
    public static string Describe(RecycleEvidence ev, bool sourceStillThere, bool identitySame) {
        if (sourceStillThere)
            return identitySame
                ? "未回收：原位置仍是同一个对象（文件标识与扫描时一致）。注意：本次**没有**重新校验其内容与元数据，所以不能断言它未被修改。"
                  + ((ev != null && ev.CancelledBeforeDispatch) ? "（hrDelete=ERROR_CANCELLED：派发前被取消）" : "")
                : "原路径仍然存在，但**文件标识与扫描时不一致或读不到**，无法判断发生了什么，请人工核实。";
        if (ev == null) return "没有取到回收证据，且原路径已消失：请立即人工核实。";
        if (ev.PostDeleteItemFired && ev.NewlyCreatedPresent)
            return "已确认进入回收站" + (ev.RecycledTo.Length > 0 ? "：" + ev.RecycledTo : "")
                + "（psiNewlyCreated != NULL）" + (ev.Aborted ? "；注意 GetAnyOperationsAborted=true" : "");
        return "原路径已消失，但 **psiNewlyCreated == NULL：没有回收证据**。无法区分它是被永久删除还是别的情形，请立即人工核实回收站与原位置。";
    }
}
