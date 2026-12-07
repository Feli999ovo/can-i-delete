using System;
using System.IO;

// Portable data follows the executable, never the working directory or AppData.
public static class AppDataPaths
{
    public static string Root { get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "data"); } }
    public static string WebView { get { return Path.Combine(Root, "WebView2Data"); } }
    public static string DeleteLog { get { return Path.Combine(Root, "delete-log.txt"); } }
    public static string Diagnostics { get { return Path.Combine(Root, "bridge-diagnostics.log"); } }

    public static void Prepare()
    {
        string baseDir = AppDomain.CurrentDomain.BaseDirectory;
        if (string.IsNullOrEmpty(baseDir) || !PathGuard.IsLocalDrivePath(baseDir) || PathGuard.HasAnyReparseComponent(baseDir))
            throw new IOException("程序所在目录不受信任或包含符号链接：" + (baseDir ?? ""));

        foreach (string dir in new[] { Root, WebView })
        {
            string parent = Path.GetDirectoryName(dir.TrimEnd('\\', '/'));
            if (string.IsNullOrEmpty(parent) || PathGuard.HasAnyReparseComponent(parent))
                throw new IOException("数据目录父级包含符号链接或重解析点：" + dir);
            try
            {
                FileAttributes preAttr = File.GetAttributes(dir);
                if ((preAttr & FileAttributes.ReparsePoint) != 0) throw new IOException("数据目录不能是指向其他位置的链接：" + dir);
                if ((preAttr & FileAttributes.Directory) == 0) throw new IOException("数据目录路径已被同名文件占用：" + dir);
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }

            Directory.CreateDirectory(dir);
            if (PathGuard.HasAnyReparseComponent(dir)) throw new IOException("数据目录不能是指向其他位置的链接：" + dir);
            VerifyDirectoryHandle(dir);
            using (var probe = new FileStream(Path.Combine(dir, ".write-" + Guid.NewGuid().ToString("N")),
                FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
                probe.WriteByte(0);
        }
        Environment.SetEnvironmentVariable("WEBVIEW2_USER_DATA_FOLDER", WebView);
    }

    private static void VerifyDirectoryHandle(string dir)
    {
        string expectedLong, actualFinal;
        if (!PathGuard.TryGetLongCanonicalPath(dir, out expectedLong) || string.IsNullOrEmpty(expectedLong))
            throw new IOException("无法解析数据目录的规范路径：" + dir);
        IntPtr h = IntPtr.Zero;
        uint flags = HostWin32.FILE_FLAG_BACKUP_SEMANTICS | HostWin32.FILE_FLAG_OPEN_REPARSE_POINT;
        try
        {
            h = HostWin32.CreateFileW(dir, HostWin32.FILE_READ_ATTRIBUTES, HostWin32.SHARE_ALL,
                IntPtr.Zero, HostWin32.OPEN_EXISTING, flags, IntPtr.Zero);
            if (h == IntPtr.Zero || h == new IntPtr(-1)) throw new IOException("无法打开数据目录句柄进行安全校验：" + dir);
            HostWin32.BY_HANDLE_FILE_INFORMATION info;
            if (!HostWin32.GetFileInformationByHandle(h, out info)) throw new IOException("无法读取数据目录句柄属性：" + dir);
            if ((info.FileAttributes & HostWin32.FILE_ATTR_REPARSE_POINT) != 0)
                throw new IOException("数据目录不能是指向其他位置的链接：" + dir);
            if ((info.FileAttributes & HostWin32.FILE_ATTR_DIRECTORY) == 0)
                throw new IOException("数据目录不是有效文件夹：" + dir);
            if (!PathGuard.TryGetFinalDosPath(h, out actualFinal)
                || !string.Equals(actualFinal, expectedLong, StringComparison.OrdinalIgnoreCase))
                throw new IOException("数据目录真实路径与预期不一致（可能被链接重定向）：" + dir);
        }
        finally { HostWin32.SafeCloseHandle(h); }
    }
}
