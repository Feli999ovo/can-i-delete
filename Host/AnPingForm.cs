using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;

public class AnPingForm : Form {
    private WebView2 webView;
    private AnPingBridge bridge;
    private Icon ownedFormIcon;
    private bool isFormClosingInProgress; private long lastActivateTicks; private int lastTextScale = 100;
    private bool? lastMotion, lastContrast;
    private readonly Timer preferencesTimer = new Timer { Interval = 500 };
    private const int CS_DROPSHADOW = 0x00020000, SW_RESTORE = 9; private const uint MSGFLT_ALLOW = 1;
    private static readonly byte[] HitTestMap = new byte[] { 13, 12, 14, 10, 0, 11, 16, 15, 17 };
    private const string ZipExtractHint = "提示：如果你是直接在压缩软件（ZIP）窗口里双击打开的，请先将整个压缩包完整解压到普通文件夹（如桌面或 D 盘）后再运行。";
    private const string ConsoleHookScript = "(function(){var l=console.log,e=console.error,s=Array.prototype.slice;"
        + "console.log=function(){window.chrome.webview.postMessage(JSON.stringify({action:'log',level:'info',msg:s.call(arguments).join(' ')}));l.apply(console,arguments);};"
        + "console.error=function(){window.chrome.webview.postMessage(JSON.stringify({action:'log',level:'error',msg:s.call(arguments).join(' ')}));e.apply(console,arguments);};"
        + "window.onerror=function(m,u,n){window.chrome.webview.postMessage(JSON.stringify({action:'log',level:'fatal',msg:m+' at '+u+':'+n}));};})();";

    protected override CreateParams CreateParams { get { var cp = base.CreateParams; cp.ClassStyle |= CS_DROPSHADOW; return cp; } }
    private static Size GetScaledMinimumSize(double s) { return new Size((int)Math.Round(760 * s), (int)Math.Round(520 * s)); }
    private void FatalClose(string m, string t, MessageBoxIcon i) { MessageBox.Show(this, m, t, MessageBoxButtons.OK, i); Close(); }
    public AnPingForm() {
        Text = "按平"; StartPosition = FormStartPosition.CenterScreen; FormBorderStyle = FormBorderStyle.None;
        BackColor = Color.FromArgb(244, 242, 238);
        float dpiScale = 1.0f;
        try { using (Graphics g = CreateGraphics()) dpiScale = g.DpiX / 96.0f; } catch { }
        ClientSize = new Size((int)Math.Round(960 * dpiScale), (int)Math.Round(640 * dpiScale));
        MinimumSize = GetScaledMinimumSize(dpiScale); LoadFormIcon();
        webView = new WebView2 { Dock = DockStyle.Fill }; Controls.Add(webView);
        bridge = new AnPingBridge(this, webView);
        FormClosed += delegate {
            preferencesTimer.Dispose(); SystemEvents.UserPreferenceChanged -= OnSystemPreferencesChanged;
            if (bridge != null) bridge.Dispose();
            if (ownedFormIcon != null) { try { ownedFormIcon.Dispose(); } catch { } ownedFormIcon = null; }
        };
        preferencesTimer.Tick += delegate {
            bool anim;
            if (HostWin32.SystemParametersInfo(0x1042, 0, out anim, 0)
                && (lastMotion != !anim || lastContrast != SystemInformation.HighContrast || lastTextScale != ReadTextScale()))
                PublishSystemPreferences();
        };
        preferencesTimer.Start(); SystemEvents.UserPreferenceChanged += OnSystemPreferencesChanged;
        Shown += delegate { InitWebViewAsync(); };
    }
    private void LoadFormIcon() {
        try {
            string p = Application.ExecutablePath; if (File.Exists(p)) ownedFormIcon = Icon.ExtractAssociatedIcon(p);
        } catch { }
        if (ownedFormIcon == null) {
            try {
                using (Stream s = typeof(AnPingForm).Assembly.GetManifestResourceStream("AppLogo"))
                using (Bitmap bmp = s != null ? new Bitmap(s) : null)
                    if (bmp != null) {
                        IntPtr h = IntPtr.Zero;
                        try { h = bmp.GetHicon(); using (Icon tmp = Icon.FromHandle(h)) ownedFormIcon = (Icon)tmp.Clone(); }
                        finally { if (h != IntPtr.Zero) HostWin32.DestroyIcon(h); }
                    }
            } catch { }
        }
        if (ownedFormIcon != null) Icon = ownedFormIcon;
    }
    private static bool IsAllowedAppUri(string rawUri, bool mainDocOnly) {
        Uri uri;
        if (string.IsNullOrEmpty(rawUri) || !Uri.TryCreate(rawUri, UriKind.Absolute, out uri) || uri == null) return false;
        if (!string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(uri.Host, "anping.local", StringComparison.OrdinalIgnoreCase)
            || !uri.IsDefaultPort || !string.IsNullOrEmpty(uri.UserInfo)) return false;
        return !mainDocOnly || string.Equals(uri.AbsolutePath, "/index.html", StringComparison.OrdinalIgnoreCase);
    }
    private async void InitWebViewAsync() {
        try { AppDataPaths.Prepare(); }
        catch (Exception ex) {
            FatalClose("无法在程序旁创建或写入 data 文件夹。\n\n" + AppDataPaths.Root
                + "\n\n请把完整程序文件夹放到有写入权限的位置后重试。没有改用 C 盘 AppData。\n" + ZipExtractHint + "\n\n" + ex.Message,
                "按平 · 数据目录不可用", MessageBoxIcon.Error); return;
        }
        try {
            Program.ClearSensitiveWebView2EnvironmentOverrides();
            string ver = null;
            try { ver = CoreWebView2Environment.GetAvailableBrowserVersionString(); } catch (WebView2RuntimeNotFoundException) { }
            if (string.IsNullOrEmpty(ver)) { Program.ShowWebView2MissingDialog(null); Close(); return; }
            var options = new CoreWebView2EnvironmentOptions { AdditionalBrowserArguments = "" };
            int maxAttempts = !string.IsNullOrEmpty(Program.StartupAutoAction) ? 6 : 1;
            for (int attempt = 1; ; attempt++) {
                try {
                    var env = await CoreWebView2Environment.CreateAsync(null, AppDataPaths.WebView, options);
                    await webView.EnsureCoreWebView2Async(env); break;
                } catch { if (attempt >= maxAttempts || IsDisposed) throw; }
                await Task.Delay(220);
            }
            string baseDir = AppDomain.CurrentDomain.BaseDirectory;
            string uiDir = Path.Combine(baseDir, "ui"), indexFile = Path.Combine(uiDir, "index.html");
            if (!Program.IsTrustedLocalPath(baseDir) || !Directory.Exists(uiDir) || !Program.IsTrustedLocalPath(uiDir)
                || !File.Exists(indexFile) || !Program.IsTrustedLocalPath(indexFile)) {
                FatalClose("未找到有效的 UI 界面资源目录：\n" + uiDir
                    + "\n\n请确保 ui 文件夹与 can-i-delete.exe 位于同一目录且不是符号链接。\n\n" + ZipExtractHint,
                    "按平 · 资源缺失", MessageBoxIcon.Error); return;
            }
            CoreWebView2 core = webView.CoreWebView2;
            core.SetVirtualHostNameToFolderMapping("anping.local", uiDir, CoreWebView2HostResourceAccessKind.Deny);
            CoreWebView2Settings st = core.Settings;
            st.IsWebMessageEnabled = true;
            st.AreDevToolsEnabled = st.AreDefaultContextMenusEnabled = st.AreDefaultScriptDialogsEnabled = false;
            st.AreHostObjectsAllowed = st.AreBrowserAcceleratorKeysEnabled = st.IsStatusBarEnabled = false;
            st.IsZoomControlEnabled = st.IsPinchZoomEnabled = st.IsSwipeNavigationEnabled = false;
            st.IsBuiltInErrorPageEnabled = st.IsGeneralAutofillEnabled = st.IsPasswordAutosaveEnabled = false;
            core.NavigationStarting += delegate(object s, CoreWebView2NavigationStartingEventArgs e)
            { if (!IsAllowedAppUri(e.Uri, true)) e.Cancel = true; };
            core.FrameNavigationStarting += delegate(object s, CoreWebView2NavigationStartingEventArgs e) { e.Cancel = true; };
            core.NewWindowRequested += delegate(object s, CoreWebView2NewWindowRequestedEventArgs e) { e.Handled = true; };
            core.PermissionRequested += delegate(object s, CoreWebView2PermissionRequestedEventArgs e)
            { e.State = CoreWebView2PermissionState.Deny; };
            core.DownloadStarting += delegate(object s, CoreWebView2DownloadStartingEventArgs e) { e.Cancel = true; };
            core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
            core.WebResourceRequested += delegate(object s, CoreWebView2WebResourceRequestedEventArgs e) {
                string reqUri = e.Request != null ? e.Request.Uri : "";
                if (!IsAllowedAppUri(reqUri, false) && !reqUri.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
                    e.Response = core.Environment.CreateWebResourceResponse(null, 403, "Forbidden", "");
            };
            core.WebMessageReceived += delegate(object s, CoreWebView2WebMessageReceivedEventArgs e) {
                try {
                    if (!IsAllowedAppUri(e.Source, false)) return;
                    string raw = e.TryGetWebMessageAsString();
                    if (string.IsNullOrEmpty(raw)) raw = e.WebMessageAsJson;
                    if (!string.IsNullOrEmpty(raw)) bridge.HandleWebMessage(raw);
                } catch (Exception ex) { Console.WriteLine("[CoreWebView2 Message Error] " + ex.GetType().Name); }
            };
            core.DOMContentLoaded += delegate { core.ExecuteScriptAsync(ConsoleHookScript); };
            core.Navigate("https://anping.local/index.html");
        } catch (Exception ex) {
            FatalClose("WebView2 界面组件初始化失败，程序将安全退出（未执行任何扫描或文件修改）：\n\n" + ex.Message
                + "\n\n请确认系统已安装最新版 Microsoft Edge WebView2 Runtime，并保留程序同目录下的 WebView2Loader.dll 与 lib、ui 文件夹。",
                "按平 · 启动异常", MessageBoxIcon.Warning);
        }
    }
    protected override void OnResize(EventArgs e) {
        base.OnResize(e); Region old = Region;
        if (WindowState == FormWindowState.Maximized || Width < 2 || Height < 2) Region = null;
        else {
            float d = 16f * DeviceDpi / 96f;
            using (var p = new GraphicsPath()) {
                p.AddArc(0, 0, d, d, 180, 90); p.AddArc(Width - d, 0, d, d, 270, 90);
                p.AddArc(Width - d, Height - d, d, d, 0, 90); p.AddArc(0, Height - d, d, d, 90, 90);
                p.CloseFigure(); Region = new Region(p);
            }
        }
        if (old != null) old.Dispose();
        MaximizedBounds = Screen.FromControl(this).WorkingArea;
        if (webView != null && webView.CoreWebView2 != null) {
            string stateJson = WindowState == FormWindowState.Maximized ? "true" : "false";
            webView.CoreWebView2.PostWebMessageAsJson("{\"action\":\"windowState\",\"maximized\":" + stateJson + "}");
        }
    }
    private static int ReadTextScale() {
        try {
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Accessibility")) {
                object v = k == null ? null : k.GetValue("TextScaleFactor");
                return v is int ? Math.Max(100, Math.Min(225, (int)v)) : 100;
            }
        } catch (System.Security.SecurityException) { return 100; }
    }
    public void PublishSystemPreferences() {
        if (IsDisposed || webView == null || webView.IsDisposed || webView.CoreWebView2 == null) return;
        bool anim;
        lastMotion = HostWin32.SystemParametersInfo(0x1042, 0, out anim, 0) && !anim;
        lastContrast = SystemInformation.HighContrast; lastTextScale = ReadTextScale();
        webView.CoreWebView2.PostWebMessageAsJson(AnPingBridge.SerializePayloadForTest(new {
            action = "systemPreferences", reduceMotion = lastMotion.Value,
            highContrast = lastContrast.Value, textScale = lastTextScale / 100.0
        }));
    }
    private void OnSystemPreferencesChanged(object sender, UserPreferenceChangedEventArgs e) {
        if (IsHandleCreated && !IsDisposed)
        { try { BeginInvoke(new Action(PublishSystemPreferences)); } catch (InvalidOperationException) { } }
    }
    protected override void OnHandleCreated(EventArgs e) {
        base.OnHandleCreated(e); uint msg = Program.ActivateWindowMessageId;
        if (msg != 0) { try { HostWin32.ChangeWindowMessageFilterEx(Handle, msg, MSGFLT_ALLOW, IntPtr.Zero); } catch { } }
    }
    protected override void OnFormClosing(FormClosingEventArgs e) {
        if (isFormClosingInProgress) { e.Cancel = true; return; }
        isFormClosingInProgress = true;
        try { base.OnFormClosing(e); if (!e.Cancel && bridge != null) bridge.StopFileOpGracefully(1500); }
        finally { isFormClosingInProgress = false; }
    }
    protected override void WndProc(ref Message m) {
        uint activateMsg = Program.ActivateWindowMessageId;
        if (activateMsg != 0 && (uint)m.Msg == activateMsg) {
            long now = Stopwatch.GetTimestamp(), minGap = Math.Max(1L, Stopwatch.Frequency / 2L);
            if (lastActivateTicks == 0L || (now - lastActivateTicks) >= minGap) {
                lastActivateTicks = now;
                if (WindowState == FormWindowState.Minimized || (IsHandleCreated && HostWin32.IsIconic(Handle))) {
                    if (IsHandleCreated) HostWin32.ShowWindow(Handle, SW_RESTORE);
                    WindowState = FormWindowState.Normal;
                }
                Show(); Activate(); BringToFront(); if (IsHandleCreated) HostWin32.SetForegroundWindow(Handle);
            }
            m.Result = IntPtr.Zero; return;
        }
        base.WndProc(ref m);
        if (m.Msg == 0x001A && webView != null) OnSystemPreferencesChanged(this, null);
        if (m.Msg == 0x02E0 && m.LParam != IntPtr.Zero) {
            int dpi = (int)(m.WParam.ToInt64() & 0xFFFFL);
            if (dpi > 0) MinimumSize = GetScaledMinimumSize(dpi / 96.0);
            var r = (HostWin32.DpiRect)Marshal.PtrToStructure(m.LParam, typeof(HostWin32.DpiRect));
            Bounds = Rectangle.FromLTRB(r.Left, r.Top, r.Right, r.Bottom);
        }
        if (m.Msg == 0x84 && m.Result == (IntPtr)1) {
            long lp = m.LParam.ToInt64();
            Point p = PointToClient(new Point((short)(lp & 0xFFFFL), (short)((lp >> 16) & 0xFFFFL)));
            int b; using (Graphics g = CreateGraphics()) b = Math.Max(6, (int)(6 * g.DpiX / 96));
            int idx = (p.Y <= b ? 0 : (p.Y >= ClientSize.Height - b ? 2 : 1)) * 3
                + (p.X <= b ? 0 : (p.X >= ClientSize.Width - b ? 2 : 1));
            if (HitTestMap[idx] != 0) m.Result = (IntPtr)HitTestMap[idx];
        }
    }
}
