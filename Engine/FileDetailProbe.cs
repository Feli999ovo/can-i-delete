using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

public sealed class FileTechInfo {
    public string Created = "未读取", Accessed = "未读取", Attributes = "未读取", Process = "未读取";
}

public static class FileDetailProbe {
    private const int ERROR_SUCCESS = 0, ERROR_MORE_DATA = 234, CCH_RM_MAX_APP_NAME = 255, CCH_RM_MAX_SVC_NAME = 63;
    private const uint MaxRmProcInfos = 1024u;
    private const long StartTimeToleranceTicks = 10000000L;
    private static readonly SemaphoreSlim RmGate = new SemaphoreSlim(4, 4);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO {
        public int dwProcessId;
        public uint ftStartLow, ftStartHigh;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_APP_NAME + 1)] public string strAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CCH_RM_MAX_SVC_NAME + 1)] public string strServiceShortName;
        public int ApplicationType;
        public uint AppStatus, TSSessionId;
        [MarshalAs(UnmanagedType.Bool)] public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        uint h, uint nFiles, string[] files, uint nApps, IntPtr apps, uint nSvcs, string[] svcs);
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmGetList(
        uint h, out uint needed, ref uint count, [In, Out] RM_PROCESS_INFO[] apps, ref uint reasons);
    [DllImport("rstrtmgr.dll")] private static extern int RmEndSession(uint dwSessionHandle);

    private static FileTechInfo Unreadable() {
        return new FileTechInfo { Created = "无法读取", Accessed = "无法读取", Attributes = "无法读取", Process = "无法读取" };
    }

    public static FileTechInfo Inspect(string path) {
        string fullPath = (string.IsNullOrEmpty(path) || path.Trim().Length == 0) ? "" : PathGuard.Canonical(path);
        EngineWin32.WIN32_FILE_ATTRIBUTE_DATA fad;
        if (fullPath.Length == 0 || !PathGuard.IsLocalDrivePath(fullPath)) return Unreadable();
        if (!EngineWin32.GetFileAttributesExW(fullPath, 0, out fad)) return Unreadable();

        FileAttributes directAttr = (FileAttributes)fad.dwFileAttributes;
        if ((int)directAttr == -1 || (directAttr & FileAttributes.Directory) != 0) return Unreadable();
        if ((directAttr & FileAttributes.ReparsePoint) != 0 || PathGuard.HasAnyReparseComponent(fullPath))
            return new FileTechInfo {
                Created = "无法读取", Accessed = "无法读取", Attributes = FormatAttributes(directAttr), Process = "未探测（重解析点）"
            };
        return new FileTechInfo {
            Created = FormatFileTimeLocal(fad.ftCreationTimeHigh, fad.ftCreationTimeLow),
            Accessed = FormatFileTimeLocal(fad.ftLastAccessTimeHigh, fad.ftLastAccessTimeLow),
            Attributes = FormatAttributes(directAttr),
            Process = LockProbe.Probe(fullPath) == LockState.Free ? "未占用" : ProbeLockingProcesses(fullPath)
        };
    }

    private static string FormatFileTimeLocal(uint high, uint low) {
        long ft = (((long)high) << 32) | low;
        if (ft <= 0) return "无法读取";
        try {
            DateTime utc = DateTime.FromFileTimeUtc(ft);
            return (utc == DateTime.MinValue || utc.Year <= 1601)
                ? "无法读取" : utc.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        } catch { return "无法读取"; }
    }

    private static readonly FileAttributes[] AttrFlags = {
        FileAttributes.ReadOnly, FileAttributes.Hidden, FileAttributes.System, FileAttributes.Compressed,
        FileAttributes.Encrypted, FileAttributes.Temporary, FileAttributes.ReparsePoint,
        FileAttributes.Offline, FileAttributes.Archive
    };
    private static readonly string[] AttrNames = { "只读", "隐藏", "系统", "压缩", "加密", "临时", "重解析点", "脱机", "存档" };

    private static string FormatAttributes(FileAttributes attr) {
        List<string> tags = new List<string>();
        for (int i = 0; i < AttrFlags.Length; i++) if ((attr & AttrFlags[i]) != 0) tags.Add(AttrNames[i]);
        return tags.Count == 0 ? "普通文件" : String.Join("、", tags.ToArray());
    }

    private static string ProbeLockingProcesses(string fullPath) {
        uint session = 0, needed = 0, count = 0, reasons = 0;
        bool started = false, entered = false;
        try {
            if (!(entered = RmGate.Wait(1500)) || RmStartSession(out session, 0, new StringBuilder(64)) != ERROR_SUCCESS)
                return "无法读取";
            started = true;
            if (RmRegisterResources(session, 1u, new string[] { fullPath }, 0u, IntPtr.Zero, 0u, null) != ERROR_SUCCESS)
                return "无法读取";
            int rc = RmGetList(session, out needed, ref count, null, ref reasons);
            if (rc == ERROR_SUCCESS && needed == 0) return "未占用";
            RM_PROCESS_INFO[] infos = null;
            for (int attempt = 0; attempt < 3 && rc == ERROR_MORE_DATA; attempt++) {
                if (needed > MaxRmProcInfos) return "无法读取";
                count = Math.Min(needed + 4u, MaxRmProcInfos + 4u);
                infos = new RM_PROCESS_INFO[count];
                rc = RmGetList(session, out needed, ref count, infos, ref reasons);
            }
            if (rc != ERROR_SUCCESS) return "无法读取";
            if (count == 0 || infos == null) return "未占用";
            List<string> results = new List<string>();
            HashSet<int> seen = new HashSet<int>();
            for (int i = 0, lim = (int)Math.Min((uint)infos.Length, count); i < lim && results.Count < 3; i++)
                if (infos[i].dwProcessId > 0 && seen.Add(infos[i].dwProcessId))
                    results.Add(FormatProcessEntry(infos[i].dwProcessId, infos[i]));
            return results.Count == 0 ? "未占用" : String.Join("、", results.ToArray());
        } catch { return "无法读取"; }
        finally {
            if (started) { try { RmEndSession(session); } catch { } }
            if (entered) { try { RmGate.Release(); } catch { } }
        }
    }

    private static string FormatProcessEntry(int pid, RM_PROCESS_INFO info) {
        long rmStart = (((long)info.ftStartHigh) << 32) | info.ftStartLow;
        string name = "";
        try {
            using (Process p = Process.GetProcessById(pid)) {
                bool timeOk = rmStart <= 0 || Math.Abs(p.StartTime.ToFileTimeUtc() - rmStart) <= StartTimeToleranceTicks;
                if (timeOk && !string.IsNullOrEmpty(p.ProcessName)) {
                    name = p.ProcessName.Trim();
                    if (name.Length > 0 && !name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name += ".exe";
                }
            }
        } catch { }
        if (name.Length == 0 && !string.IsNullOrEmpty(info.strAppName)) name = info.strAppName.Trim();
        if (name.Length == 0 && !string.IsNullOrEmpty(info.strServiceShortName)) name = info.strServiceShortName.Trim();
        return (name.Length == 0 ? "进程" : name) + " (PID " + pid + ")";
    }
}
