using System;
using System.Collections;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

internal static class HostWin32 {
    private const string K32 = "kernel32.dll", U32 = "user32.dll", S32 = "shell32.dll", WT = "wintrust.dll";
    private const CharSet Uni = CharSet.Unicode;
    internal const uint FILE_READ_ATTRIBUTES = 0x80, GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    internal const uint FILE_SHARE_READ = 0x01, SHARE_ALL = 0x07, OPEN_EXISTING = 3, OPEN_ALWAYS = 4;
    internal const uint FILE_ATTRIBUTE_NORMAL = 0x80, FILE_ATTR_DIRECTORY = 0x10, FILE_ATTR_REPARSE_POINT = 0x0400;
    internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000, FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    internal delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);
    [StructLayout(LayoutKind.Sequential)] internal struct FILETIME { public uint Low, High; }
    [StructLayout(LayoutKind.Sequential)] internal struct DpiRect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] internal struct WINTRUST_FILE_INFO { public uint cbStruct; public IntPtr pcwszFilePath, hFile, pgKnownSubject; }
    [StructLayout(LayoutKind.Sequential)] internal struct BY_HANDLE_FILE_INFORMATION {
        public uint FileAttributes; public FILETIME CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }
    [StructLayout(LayoutKind.Sequential)] internal struct WINTRUST_DATA {
        public uint cbStruct; public IntPtr pPolicyCallbackData, pSIPClientData;
        public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice; public IntPtr pFile;
        public uint dwStateAction; public IntPtr hWVTStateData, pwszURLReference;
        public uint dwProvFlags, dwUIContext; public IntPtr pSignatureSettings;
    }
    [DllImport(K32, CharSet = Uni, SetLastError = true)] internal static extern bool SetDllDirectory(string p);
    [DllImport(K32, SetLastError = true)] internal static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport(K32, CharSet = Uni, SetLastError = true)] internal static extern bool QueryFullProcessImageNameW(IntPtr h, uint f, StringBuilder s, ref uint n);
    [DllImport(K32, SetLastError = true, CharSet = Uni)] internal static extern IntPtr CreateFileW(string n, uint a, uint s, IntPtr p, uint d, uint f, IntPtr t);
    [DllImport(K32, SetLastError = true)] internal static extern bool GetFileInformationByHandle(IntPtr h, out BY_HANDLE_FILE_INFORMATION info);
    [DllImport(K32, SetLastError = true)] internal static extern bool CloseHandle(IntPtr handle);
    [DllImport(WT, ExactSpelling = true, SetLastError = true)] internal static extern int WinVerifyTrust(IntPtr h, ref Guid g, ref WINTRUST_DATA d);
    [DllImport(U32)] internal static extern int SetProcessDpiAwarenessContext(IntPtr value);
    [DllImport(U32)] internal static extern bool SetProcessDPIAware();
    [DllImport(U32, CharSet = Uni, SetLastError = true)] internal static extern uint RegisterWindowMessage(string s);
    [DllImport(U32, SetLastError = true)] internal static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport(U32, SetLastError = true)] internal static extern bool AllowSetForegroundWindow(int pid);
    [DllImport(U32, SetLastError = true)] internal static extern bool EnumWindows(EnumWindowsProc fn, IntPtr lParam);
    [DllImport(U32, SetLastError = true)] internal static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport(U32, CharSet = Uni, SetLastError = true)] internal static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport(U32, CharSet = Uni, SetLastError = true)] internal static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport(U32, SetLastError = true)] internal static extern bool DestroyIcon(IntPtr hIcon);
    [DllImport(U32)] internal static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport(U32)] internal static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport(U32)] internal static extern bool IsIconic(IntPtr hWnd);
    [DllImport(U32, SetLastError = true)] internal static extern bool ChangeWindowMessageFilterEx(IntPtr h, uint m, uint a, IntPtr p);
    [DllImport(U32)] internal static extern bool SystemParametersInfo(uint act, uint p, out bool v, uint flags);
    [DllImport(U32)] internal static extern bool ReleaseCapture();
    [DllImport(U32)] internal static extern IntPtr SendMessage(IntPtr hWnd, int Msg, IntPtr wParam, IntPtr lParam);
    [DllImport(S32, CharSet = Uni, ExactSpelling = true)] internal static extern IntPtr ILCreateFromPathW(string p);
    [DllImport(S32, ExactSpelling = true)] internal static extern void ILFree(IntPtr pidl);
    [DllImport(S32, ExactSpelling = true)] internal static extern int SHOpenFolderAndSelectItems(IntPtr p, uint c, IntPtr a, uint f);
    internal static void SafeCloseHandle(IntPtr h) { if (h != IntPtr.Zero && h != new IntPtr(-1)) { try { CloseHandle(h); } catch { } } }
}

public static class Program {
    private const int ERROR_CANCELLED = 1223, ERROR_ACCESS_DENIED = 5;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new Guid("{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}");
    private static readonly byte[] WebView2PublicKeyToken = new byte[] { 0x2a, 0x8a, 0xb4, 0x80, 0x44, 0xd2, 0x60, 0x1e };
    private static readonly string[] SensitiveWebViewVars = new string[] {
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS", "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
        "WEBVIEW2_DEFAULT_BACKGROUND_COLOR", "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER", "WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
        "COREWEBVIEW2_FORCED_HOSTING_MODE"
    };
    private static string startupAutoAction = "";
    private static bool waitForPreviousInstance, instanceMutexOwned;
    private static Mutex instanceMutex;
    private static uint activateWindowMessageId;

    private static bool Fail(out string dst, string msg) { dst = msg; return false; }
    internal static bool IsTrustedLocalPath(string p) { return !string.IsNullOrEmpty(p) && PathGuard.IsLocalDrivePath(p) && !PathGuard.HasAnyReparseComponent(p); }
    public static string StartupAutoAction { get { return startupAutoAction ?? ""; } set { startupAutoAction = value ?? ""; } }
    public static string BuildInstanceMutexName(string p) { return "Local\\AnPing_Instance_" + ComputeDataRootHex16(p); }
    public static string BuildActivateMessageName(string p) { return "AnPing_Activate_" + ComputeDataRootHex16(p); }
    public static string ConsumeStartupAutoAction() { string act = startupAutoAction ?? ""; startupAutoAction = ""; return act; }
    public static ProcessStartInfo BuildRevealStartInfo(string fn, string args) { return new ProcessStartInfo(fn, args) { UseShellExecute = false, CreateNoWindow = true }; }
    public static uint ActivateWindowMessageId {
        get {
            if (activateWindowMessageId == 0) { try { activateWindowMessageId = HostWin32.RegisterWindowMessage(BuildActivateMessageName(AppDataPaths.Root)); } catch { } }
            return activateWindowMessageId;
        }
    }
    internal static void ClearSensitiveWebView2EnvironmentOverrides() {
        foreach (string v in SensitiveWebViewVars) { try { Environment.SetEnvironmentVariable(v, null); } catch { } }
        try {
            IDictionary env = Environment.GetEnvironmentVariables();
            if (env == null) return;
            foreach (DictionaryEntry de in env) {
                string k = de.Key as string;
                if (!string.IsNullOrEmpty(k) && !string.Equals(k, "WEBVIEW2_USER_DATA_FOLDER", StringComparison.OrdinalIgnoreCase)
                    && (k.StartsWith("WEBVIEW2_", StringComparison.OrdinalIgnoreCase) || string.Equals(k, "COREWEBVIEW2_FORCED_HOSTING_MODE", StringComparison.OrdinalIgnoreCase)))
                    try { Environment.SetEnvironmentVariable(k, null); } catch { }
            }
        } catch { }
    }
    private static string ComputeDataRootHex16(string dataRootPath) {
        string canon = PathGuard.Canonical(dataRootPath);
        if (string.IsNullOrEmpty(canon)) canon = (dataRootPath ?? "").Trim().Replace('/', '\\').TrimEnd('\\');
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(canon.ToLowerInvariant())), 0, 8).Replace("-", "").ToLowerInvariant();
    }
    public static void ReleaseInstanceMutexForRelaunch() {
        Mutex m = instanceMutex; instanceMutex = null; if (m == null) return;
        if (instanceMutexOwned) { instanceMutexOwned = false; try { m.ReleaseMutex(); } catch { } }
        try { m.Dispose(); } catch { }
    }
    public static void ParseStartupArgs(string[] args) {
        startupAutoAction = ""; waitForPreviousInstance = false; if (args == null) return;
        foreach (string raw in args) {
            string a = (raw ?? "").Trim();
            if (string.Equals(a, "--quick-scan", StringComparison.OrdinalIgnoreCase)) startupAutoAction = "quick";
            else if (string.Equals(a, "--chat-scan", StringComparison.OrdinalIgnoreCase)) startupAutoAction = "chat";
            else if (string.Equals(a, "--wait-prev", StringComparison.OrdinalIgnoreCase)) waitForPreviousInstance = true;
        }
    }
    public static bool IsCurrentProcessAdmin() {
        try { using (var id = WindowsIdentity.GetCurrent()) return id != null && new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator); }
        catch { return false; }
    }
    public static bool TryRelaunchAsAdmin(string autoActionArg, out bool cancelledByUser, out string error) {
        cancelledByUser = false; error = "";
        string rawArg = (autoActionArg ?? "").Trim(), rawExe = "";
        if (rawArg.Length > 0 && !string.Equals(rawArg, "--quick-scan", StringComparison.OrdinalIgnoreCase)
            && !string.Equals(rawArg, "--chat-scan", StringComparison.OrdinalIgnoreCase))
            return Fail(out error, "启动参数不在允许范围内，已拒绝重启。");
        try { rawExe = Application.ExecutablePath; } catch { }
        string exePath = PathGuard.Canonical(rawExe);
        if (!IsTrustedLocalPath(exePath) || !File.Exists(exePath))
            return Fail(out error, "当前可执行文件路径无效或不受信任，无法以管理员身份重新启动。");
        try {
            string args = rawArg.Length == 0 ? "--wait-prev" : (rawArg.ToLowerInvariant() + " --wait-prev");
            Process started = Process.Start(new ProcessStartInfo(exePath, args) {
                UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory
            });
            if (started == null) return Fail(out error, "未能启动管理员进程，继续以普通模式运行。");
            ReleaseInstanceMutexForRelaunch(); try { started.Dispose(); } catch { }
            return true;
        } catch (Win32Exception wex) {
            cancelledByUser = wex.NativeErrorCode == ERROR_CANCELLED;
            return Fail(out error, cancelledByUser ? "已取消管理员授权，继续以普通模式运行。" : ("无法以管理员身份重新启动（" + wex.Message + "）。"));
        } catch (Exception ex) { return Fail(out error, "无法以管理员身份重新启动（" + ex.GetType().Name + "：" + ex.Message + "）。"); }
    }
    private static void SignalExistingInstance(uint activateMsgId) {
        if (activateMsgId == 0) return;
        int selfPid = 0; string selfExe = "";
        try { selfPid = Process.GetCurrentProcess().Id; selfExe = PathGuard.Canonical(Application.ExecutablePath); } catch { }
        StringBuilder titleBuf = new StringBuilder(64), classBuf = new StringBuilder(128), pathBuf = new StringBuilder(1024);
        try {
            HostWin32.EnumWindows(delegate(IntPtr hWnd, IntPtr lParam) {
                uint winPid;
                if (hWnd == IntPtr.Zero) return true;
                HostWin32.GetWindowThreadProcessId(hWnd, out winPid); titleBuf.Length = 0;
                if (winPid == 0 || (int)winPid == selfPid || HostWin32.GetWindowTextW(hWnd, titleBuf, 64) <= 0
                    || !string.Equals(titleBuf.ToString(), "按平", StringComparison.Ordinal)) return true;
                bool matched = false;
                IntPtr hProc = HostWin32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, winPid);
                if (hProc != IntPtr.Zero) {
                    try {
                        uint cap = 1024; pathBuf.Length = 0;
                        bool ok = HostWin32.QueryFullProcessImageNameW(hProc, 0, pathBuf, ref cap) && cap > 0;
                        matched = ok && !string.IsNullOrEmpty(selfExe)
                            && string.Equals(PathGuard.Canonical(pathBuf.ToString()), selfExe, StringComparison.OrdinalIgnoreCase);
                    } finally { HostWin32.SafeCloseHandle(hProc); }
                } else if (Marshal.GetLastWin32Error() == ERROR_ACCESS_DENIED) {
                    classBuf.Length = 0;
                    matched = HostWin32.GetClassNameW(hWnd, classBuf, 128) > 0
                        && classBuf.ToString().StartsWith("WindowsForms10.Window.", StringComparison.Ordinal);
                }
                if (matched) {
                    try { HostWin32.AllowSetForegroundWindow((int)winPid); } catch { }
                    try { HostWin32.PostMessage(hWnd, activateMsgId, IntPtr.Zero, IntPtr.Zero); } catch { }
                }
                return !matched;
            }, IntPtr.Zero);
        } catch { }
    }
    private static bool VerifyWebView2LoaderBeforeHost(out string failureMessage) {
        failureMessage = ""; string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        if (string.IsNullOrEmpty(baseDir)) return true;
        string loaderPath = Path.Combine(baseDir, "WebView2Loader.dll");
        FileAttributes attrs;
        try { attrs = File.GetAttributes(loaderPath); }
        catch (FileNotFoundException) { return true; } catch (DirectoryNotFoundException) { return true; }
        catch { return Fail(out failureMessage, "无法读取 WebView2Loader.dll 的文件属性，已拒绝启动。"); }
        if (!IsTrustedLocalPath(loaderPath) || (attrs & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
            return Fail(out failureMessage, "检测到 WebView2Loader.dll 路径不受信任或为符号链接，已拒绝加载。");
        return !IsCurrentProcessAdmin() || VerifyMicrosoftAuthenticode(loaderPath, "WebView2Loader.dll", out failureMessage);
    }
    private static bool VerifyMicrosoftAuthenticode(string filePath, string name, out string err) {
        err = ""; string expectedLong, actualFinal;
        if (!PathGuard.TryGetLongCanonicalPath(filePath, out expectedLong) || string.IsNullOrEmpty(expectedLong))
            return Fail(out err, "无法解析 " + name + " 的规范路径，已拒绝在管理员模式下加载。");
        IntPtr hFile = IntPtr.Zero, pathPtr = IntPtr.Zero, fileInfoPtr = IntPtr.Zero; bool wvtOpened = false;
        var data = new HostWin32.WINTRUST_DATA(); Guid actionGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        try {
            hFile = HostWin32.CreateFileW(filePath, HostWin32.GENERIC_READ, HostWin32.FILE_SHARE_READ,
                IntPtr.Zero, HostWin32.OPEN_EXISTING, HostWin32.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (hFile == IntPtr.Zero || hFile == new IntPtr(-1))
                return Fail(out err, "无法打开 " + name + " 进行数字签名校验，已拒绝启动。");
            HostWin32.BY_HANDLE_FILE_INFORMATION info;
            uint badAttr = HostWin32.FILE_ATTR_REPARSE_POINT | HostWin32.FILE_ATTR_DIRECTORY;
            if (!HostWin32.GetFileInformationByHandle(hFile, out info) || (info.FileAttributes & badAttr) != 0)
                return Fail(out err, name + " 属性校验失败（可能为重解析点），已拒绝启动。");
            if (!PathGuard.TryGetFinalDosPath(hFile, out actualFinal)
                || !string.Equals(actualFinal, expectedLong, StringComparison.OrdinalIgnoreCase))
                return Fail(out err, name + " 真实路径与预期不符，已拒绝启动。");
            pathPtr = Marshal.StringToCoTaskMemUni(actualFinal);
            int fiSize = Marshal.SizeOf(typeof(HostWin32.WINTRUST_FILE_INFO));
            fileInfoPtr = Marshal.AllocCoTaskMem(fiSize);
            Marshal.StructureToPtr(new HostWin32.WINTRUST_FILE_INFO { cbStruct = (uint)fiSize, pcwszFilePath = pathPtr, hFile = hFile }, fileInfoPtr, false);
            data.cbStruct = (uint)Marshal.SizeOf(typeof(HostWin32.WINTRUST_DATA));
            data.dwUIChoice = 2; data.dwUnionChoice = 1; data.pFile = fileInfoPtr; data.dwStateAction = 1; data.dwProvFlags = 0x10u | 0x1000u;
            int hr = HostWin32.WinVerifyTrust(new IntPtr(-1), ref actionGuid, ref data); wvtOpened = true;
            if (hr != 0) return Fail(out err, name + " 数字签名校验未通过（错误码 0x" + hr.ToString("X8") + "），已拒绝在管理员模式下运行。");
            using (X509Certificate cert = X509Certificate.CreateFromSignedFile(actualFinal))
                if ((cert != null ? (cert.Subject ?? "") : "").IndexOf("CN=Microsoft Corporation", StringComparison.OrdinalIgnoreCase) < 0)
                    return Fail(out err, name + " 签名发布者不是 Microsoft Corporation，已拒绝在管理员模式下运行。");
            return true;
        } catch (Exception ex) { return Fail(out err, "校验 " + name + " 完整性失败（" + ex.GetType().Name + "），已拒绝启动。"); }
        finally {
            if (wvtOpened) { data.dwStateAction = 2; try { HostWin32.WinVerifyTrust(new IntPtr(-1), ref actionGuid, ref data); } catch { } }
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
            if (pathPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(pathPtr);
            HostWin32.SafeCloseHandle(hFile);
        }
    }
    [STAThread] public static void Main(string[] args) {
        try { HostWin32.SetDllDirectory(""); } catch { }
        ClearSensitiveWebView2EnvironmentOverrides(); ParseStartupArgs(args);
        try { HostWin32.SetProcessDpiAwarenessContext(new IntPtr(-4)); }
        catch { try { HostWin32.SetProcessDPIAware(); } catch { } }
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
        AppDomain.CurrentDomain.AssemblyResolve += OnAssemblyResolve;
        uint activateMsgId = ActivateWindowMessageId; string mutexName = BuildInstanceMutexName(AppDataPaths.Root);
        int waitMs = (!string.IsNullOrEmpty(StartupAutoAction) || waitForPreviousInstance) ? 4000 : 0;
        bool acquired = false, createdNew = false;
        try {
            MutexSecurity sec = null;
            try {
                using (var id = WindowsIdentity.GetCurrent())
                    if (id != null && id.User != null) {
                        sec = new MutexSecurity();
                        sec.AddAccessRule(new MutexAccessRule(id.User, MutexRights.Synchronize | MutexRights.Modify, AccessControlType.Allow));
                    }
            } catch { sec = null; }
            instanceMutex = sec != null ? new Mutex(false, mutexName, out createdNew, sec) : new Mutex(false, mutexName, out createdNew);
            acquired = instanceMutex.WaitOne(waitMs, false);
        } catch (AbandonedMutexException) { acquired = true; } catch { acquired = false; }
        if (!acquired) {
            if (instanceMutex != null) { try { instanceMutex.Dispose(); } catch { } instanceMutex = null; }
            instanceMutexOwned = false; if (!createdNew && activateMsgId != 0) SignalExistingInstance(activateMsgId); return;
        }
        instanceMutexOwned = true;
        try {
            string loaderErr;
            if (!VerifyWebView2LoaderBeforeHost(out loaderErr)) {
                MessageBox.Show("「按平」安全校验未通过，已拒绝启动（未修改任何文件）。\n\n" + loaderErr, "按平 · 组件完整性校验失败", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            RunHost();
        } catch (FileNotFoundException) { ShowWebView2MissingDialog(null); }
        catch (BadImageFormatException ex) { ShowWebView2MissingDialog(ex.Message); }
        catch (Exception ex) {
            MessageBox.Show("「按平」启动遇到异常，已安全退出（未创建任何文件操作会话）。\n\n" + ex.GetType().Name + "：" + ex.Message, "按平 · 启动异常", MessageBoxButtons.OK, MessageBoxIcon.Error);
        } finally { ReleaseInstanceMutexForRelaunch(); }
    }
    [MethodImpl(MethodImplOptions.NoInlining)] private static void RunHost() { Application.Run(new AnPingForm()); }
    internal static Assembly OnAssemblyResolve(object sender, ResolveEventArgs resolveArgs) {
        try {
            if (resolveArgs == null || string.IsNullOrEmpty(resolveArgs.Name)) return null;
            string name = new AssemblyName(resolveArgs.Name).Name, baseDir = AppDomain.CurrentDomain.BaseDirectory;
            bool isWv = string.Equals(name, "Microsoft.Web.WebView2.Core", StringComparison.Ordinal)
                || string.Equals(name, "Microsoft.Web.WebView2.WinForms", StringComparison.Ordinal);
            if (!isWv || !IsTrustedLocalPath(baseDir)) return null;
            string libDir = Path.Combine(baseDir, "lib"), libPath = Path.Combine(libDir, name + ".dll");
            if (!Directory.Exists(libDir) || !IsTrustedLocalPath(libDir) || !File.Exists(libPath) || !IsTrustedLocalPath(libPath))
                return null;
            byte[] token = AssemblyName.GetAssemblyName(libPath).GetPublicKeyToken();
            if (token == null || token.Length != WebView2PublicKeyToken.Length) return null;
            for (int i = 0; i < token.Length; i++) { if (token[i] != WebView2PublicKeyToken[i]) return null; }
            string sigErr;
            return (IsCurrentProcessAdmin() && !VerifyMicrosoftAuthenticode(libPath, name + ".dll", out sigErr))
                ? null : Assembly.LoadFrom(libPath);
        } catch { return null; }
    }
    internal static void ShowWebView2MissingDialog(string detail) {
        string msg = "「按平」白瓷界面需要 Microsoft Edge WebView2 Runtime 运行时支持。\n\n当前系统未检测到可用的 WebView2 运行时组件，程序将安全退出（未修改任何文件）。\n\n请前往微软官方下载页面安装「Microsoft Edge WebView2 Runtime（常青版引导程序）」后重新打开本程序。";
        MessageBox.Show(string.IsNullOrEmpty(detail) ? msg : (msg + "\n\n技术信息：" + detail),
            "按平 · 缺少 WebView2 运行时", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }
    internal static bool HasShellClsidSegment(string path) {
        if (string.IsNullOrEmpty(path)) return false;
        foreach (string seg in path.Split(new char[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries))
            for (int i = seg.IndexOf(".{", StringComparison.Ordinal); i >= 0; i = seg.IndexOf(".{", i + 2, StringComparison.Ordinal)) {
                int end = seg.IndexOf('}', i + 2); Guid g;
                if (end > i + 2 && Guid.TryParse(seg.Substring(i + 2, end - i - 2), out g)) return true;
            }
        return false;
    }
    private static bool ContainsControlChar(string s) {
        for (int i = 0; s != null && i < s.Length; i++) { if (s[i] < 0x20) return true; }
        return false;
    }
    internal static bool TryValidateLocalRevealPath(string path, out string canonicalPath, out string why) {
        canonicalPath = ""; why = "";
        if (string.IsNullOrEmpty(path)) return Fail(out why, "路径为空。");
        if (ContainsControlChar(path)) return Fail(out why, "路径包含控制字符，已拒绝。");
        if (!PathGuard.IsLocalDrivePath(path)) return Fail(out why, "仅支持本地磁盘绝对路径，已拒绝。");
        string p;
        try { p = PathGuard.Canonical(path); } catch { return Fail(out why, "路径无法规范化。"); }
        if (string.IsNullOrEmpty(p) || ContainsControlChar(p) || !PathGuard.IsLocalDrivePath(p))
            return Fail(out why, "路径无法规范化或不是本地磁盘路径。");
        if (p.Length <= 3) return Fail(out why, "驱动器根目录无法用 /select 定位。");
        if (HasShellClsidSegment(p)) return Fail(out why, "路径包含 Shell CLSID 扩展段，已拒绝定位。");
        if (PathGuard.HasAnyReparseComponent(p)) return Fail(out why, "路径包含符号链接或重解析点，已拒绝定位。");
        bool exists = false;
        try { exists = File.Exists(p) || Directory.Exists(p); } catch { }
        if (!exists) return Fail(out why, "该项目已不存在，或已不可访问（可能已被删除、移动或重命名）。");
        canonicalPath = p; return true;
    }
    public static bool TryBuildRevealCommand(string path, out string fileName, out string arguments, out string why) {
        fileName = ""; arguments = ""; why = "";
        if (string.IsNullOrEmpty(path)) return Fail(out why, "路径为空。");
        if (ContainsControlChar(path) || path.IndexOf('"') >= 0 || path.IndexOf(',') >= 0)
            return Fail(out why, "路径包含引号、逗号或控制字符，已拒绝拼接。");
        string p;
        if (!TryValidateLocalRevealPath(path, out p, out why)) return false;
        if (p.IndexOf('"') >= 0 || p.IndexOf(',') >= 0) return Fail(out why, "路径包含引号或逗号，已拒绝拼接。");
        string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        fileName = Path.Combine(string.IsNullOrEmpty(win) ? "C:\\Windows" : win, "explorer.exe");
        arguments = "/select,\"" + p + "\""; return true;
    }
}
