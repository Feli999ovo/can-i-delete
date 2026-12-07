using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;
using System.Threading;

// Display-only interpretation of existing observations. Never feeds Rules, Safety or deletion.
public static class AnPingExplanation {
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(200);
    private const RegexOptions RxOpts = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private static readonly Regex[] rxSlots = new Regex[72];
    private static readonly string StaticInstallerCache = InitInstallerCache();
    private static string InitInstallerCache() {
        string w = AsciiFast.SafeGetSpecialFolder(Environment.SpecialFolder.Windows);
        return w.Length > 0 ? PathGuard.Canonical(Path.Combine(w, "Installer")) : "";
    }
    private static bool MatchRx(int slot, string pattern, string input) {
        if (string.IsNullOrEmpty(input)) return false;
        try {
            Regex r = rxSlots[slot];
            if (r == null) {
                Interlocked.CompareExchange(ref rxSlots[slot], new Regex(pattern, RxOpts, RegexTimeout), null);
                r = rxSlots[slot];
            }
            return r.IsMatch(input);
        } catch { return false; }
    }
    private static byte MatchFirstSlot(string input, int baseSlot, string[] patterns) {
        for (int i = 0; i < patterns.Length; i++) if (MatchRx(baseSlot + i, patterns[i], input)) return (byte)(i + 1);
        return 0;
    }
    public sealed class Evidence {
        public string state, text, strength;
        internal readonly byte KindFlag; // 0=other, 1=strongY, 2=medY, 3=contraryN
        public Evidence(string s, string t, string w) {
            state = s; text = t; strength = w;
            KindFlag = s == "n" ? (byte)3 : (s == "y" ? (w == "强证据" ? (byte)1 : (w == "中证据" ? (byte)2 : (byte)0)) : (byte)0);
        }
    }
    public sealed class Detail {
        public string type, purpose, basis, summary = "", source = "", sourceUrl = "";
        public string risk = "无法判断", riskText = "不知道它属于哪个程序，删除后的影响无法预估。", confidence = "无法确定";
        public string[] steps = DefaultSteps;
        public List<Evidence> evidence = new List<Evidence>(6);
    }
    private struct AppIdentityRow {
        public string App, Short, Active, Locked, Purpose;
        public AppIdentityRow(string a, string s, string act, string lck, string p) {
            App = a; Short = s; Active = act; Locked = lck; Purpose = p;
        }
    }
    private const string RiskLoss = "可能丢失你的内容", RiskImpact = "可能影响软件运行", RiskLow = "影响很小";
    private static string[] S(string a, string b) { return new string[] { a, b }; }
    private static Evidence Strong(string text) { return new Evidence("y", text, "强证据"); }
    private static Evidence Med(string text) { return new Evidence("y", text, "中证据"); }
    private static Evidence Unk(string text, string w = "未检查") { return new Evidence("u", text, w); }
    private static readonly string[] DefaultSteps = { "不确定时，保留它。" };
    private static readonly Evidence EvUncheckedFormat = Unk("文件内容格式和实际用途");
    private static readonly Evidence EvUnreadProcess = Unk("具体所属软件、正在占用它的进程", "未读取");
    private static readonly Evidence EvRecheckAfterClose = Unk("关闭对应程序后是否立即解除占用（重扫可确认）");
    private static readonly Evidence EvUncheckedCopy = Unk("是否有其他副本或可重建");
    private static readonly Evidence EvNoRuleMatched = Unk("没有匹配的规则");
    private static readonly Evidence EvDedicatedCacheDir = Strong("位于该类缓存的专用目录内");
    private static readonly Evidence EvOccupiedCacheDir = Strong("位于专用缓存目录，当前正被运行中的程序占用");
    private static readonly Evidence EvChatDbFmt = Strong("命中本地聊天记录数据库或索引格式");
    private static readonly Evidence EvPendingWhitelist = Med("位于缓存目录，但未通过自动清理结构白名单");
    private static readonly Evidence EvUserDlDesktop = Med("位于下载或桌面个人目录");
    private static readonly Evidence EvMediaIndep = Med("属于非系统缓存的独立媒体文件");
    private static readonly Evidence EvDesignIndep = Med("属于个人创作工程类文件");
    private static readonly Evidence EvPartialDl = Med("命中浏览器或下载器未完成分片后缀");
    private static readonly Evidence EvInstallerMid = Med("符合软件安装包或下载程序位置/命名特征");
    private static readonly string[][] WinKbRows = {
        null,
        new string[] { RiskImpact, "Windows 组件存储库 (WinSxS)", "Windows 运行、更新与驱动依赖的核心系统组件。", "位于 Windows 受保护核心系统目录", "Windows 核心组件 · 严禁手动删除", "手动删除会导致系统功能损坏甚至无法开机。", "保留它；按平已将系统核心目录硬性保护。", "如需精简旧更新备份，请使用系统设置中的「存储感知」。", "位于 Windows 核心系统组件目录" },
        new string[] { RiskImpact, "Windows 系统核心组件", "Windows 运行、更新与驱动依赖的核心系统组件。", "位于 Windows 受保护核心系统目录", "Windows 核心组件 · 严禁手动删除", "手动删除会导致系统功能损坏甚至无法开机。", "保留它；按平已将系统核心目录硬性保护。", "如需精简旧更新备份，请使用系统设置中的「存储感知」。", "位于 Windows 核心系统组件目录" },
        new string[] { RiskLow, "Windows 更新下载缓存", "系统更新下载的安装包缓存副本。", "位于 Windows 更新下载缓存目录", "系统更新缓存 · 可由系统存储感知清理", "已安装完的更新缓存可在系统存储感知中清理。", "不要在系统正在下载或安装更新时手动强删。", "可在「Windows 设置 → 系统 → 存储 → 临时文件」中清理。", "位于 Windows SoftwareDistribution\\Download 更新缓存目录" },
        new string[] { "不建议删除", "Windows 启动预读取优化文件", "系统记录常用软件启动顺序以加速打开的数据。", "位于 Windows Prefetch 预读取目录", "系统启动加速数据 · 建议保留", "删后不会省多少空间，反而会让软件下次启动变慢。", "保留它；Windows 会自动维护并限制该目录体积。", "手动清空只会让常用软件下次打开变慢。", "位于 Windows Prefetch 启动预读取专用目录" },
        new string[] { RiskImpact, "旧版 Windows 升级备份文件", "系统大版本升级后留存的旧系统备份（Windows.old）。", "位于系统盘 Windows.old 备份目录", "旧系统升级备份 · 请用系统存储设置清理", "清理后无法回退旧系统；切勿手动零散删除内部文件。", "不要手动单删内部文件（易产生权限残留）。", "确认新系统稳定后，在「Windows 设置 → 系统 → 存储 → 临时文件」中完整清理。", "位于 Windows.old 旧系统升级备份目录" }
    };
    private static readonly string[][] ChatKbRows = {
        new string[] { RiskLow, "微信小程序缓存", "浏览朋友圈或打开小程序自动生成的缓存，非聊天原件。", "微信朋友圈或小程序专用缓存目录", "朋友圈或小程序缓存 · 可在微信设置内清理", "属于朋友圈或小程序缓存（非聊天原件），按需会自动重下。", "可在微信「设置 → 存储空间 → 缓存」中安全清理。", "不会删除聊天文字记录或聊天收发的文件原件。", "位于微信朋友圈（SNS\\Cache）或小程序（Applet / WMPF）缓存目录" },
        new string[] { RiskLow, "微信朋友圈缓存", "浏览朋友圈或打开小程序自动生成的缓存，非聊天原件。", "微信朋友圈或小程序专用缓存目录", "朋友圈或小程序缓存 · 可在微信设置内清理", "属于朋友圈或小程序缓存（非聊天原件），按需会自动重下。", "可在微信「设置 → 存储空间 → 缓存」中安全清理。", "不会删除聊天文字记录或聊天收发的文件原件。", "位于微信朋友圈（SNS\\Cache）或小程序（Applet / WMPF）缓存目录" },
        new string[] { RiskLoss, "QQ 聊天接收文件", "QQ 好友、群聊或手机传来的文件原件。", "QQ 接收文件专用目录（FileRecv / MobileFile）", "QQ 聊天接收文件 · 无用可移入回收站", "若发送方已过期未另存，删除后可能无法重新下载。", "先确认重要文件已另存到其他文件夹。", "确认不再需要后，可在下方点「移入回收站」。", "位于 QQ 聊天接收文件专用目录（FileRecv / MobileFile）" },
        new string[] { RiskLoss, "微信聊天接收文件", "好友或群聊发送并下载到本地的文档或压缩包。", "微信聊天接收文件专用目录", "微信聊天接收文件 · 无用可移入回收站", "若发送方已过期未另存，删除后可能无法重新下载。", "先确认重要工作或个人文件已另存到其他文件夹。", "确认不再需要后，可在下方点「移入回收站」。", "位于微信聊天接收文件专用目录（FileStorage\\File）" },
        new string[] { RiskLoss, "企业微信聊天接收文件", "企业微信会话中接收下载的工作文档或附件。", "企业微信接收文件专用目录", "企业微信接收文件 · 无用可移入回收站", "若会话文件已过期未另存，删除后可能无法重新下载。", "先确认重要工作文件已另存到其他文件夹。", "确认不再需要后，可在下方点「移入回收站」。", "位于企业微信接收文件专用目录" },
        new string[] { RiskLoss, "微信聊天视频", "聊天中接收或保存的视频文件。", "微信聊天视频专用目录", "微信聊天视频 · 确认无用可移入回收站", "删除后对应聊天记录里的视频将无法再次播放。", "先确认重要视频是否已导出保存。", "确认无需保留后，可在下方点「移入回收站」。", "位于微信聊天视频存储目录（FileStorage\\Video）" },
        new string[] { RiskLoss, "微信聊天加密图片", "微信聊天中接收的图片本地加密存储文件。", "微信聊天加密图片存储目录", "微信聊天图片数据 · 谨慎处理", "删除后聊天记录里的对应图片将无法查看。", "不确定是否为重要聊天图片时请保留。", "也可在微信「设置 → 存储空间 → 聊天数据」按会话管理。", "位于微信聊天加密图片存储目录（FileStorage\\Image）" },
        new string[] { RiskLoss, "微信 / QQ 聊天视频", "聊天或群聊中接收播放并保存在本地的视频。", "聊天软件视频存储目录", "聊天保存的视频 · 确认无用可移入回收站", "删除后对应聊天记录里的视频将无法再次播放。", "先确认重要视频是否已导出保存。", "也可在微信/QQ「设置 → 存储空间」按群聊管理。", "位于聊天软件视频目录且符合视频特征" },
        new string[] { RiskLoss, "聊天软件本地数据或缓存", "聊天软件生成的预览缩略图、语音或本地记录文件。", "位于微信或 QQ 本地数据目录", "聊天本地数据 · 建议在软件设置内管理", "直接手动删除可能导致聊天记录、表情或附件损坏。", "优先使用微信或 QQ 内置的「存储空间管理」清理缓存。", "不确定用途的聊天目录文件请保留。", "位于微信或 QQ 本地数据目录" }
    };
    private static readonly string[][] StaticKbRows = {
        new string[] { RiskImpact, "Windows 安装程序缓存", "可能是为软件修复、更新或卸载保留的安装包副本。", "系统专用位置和安装包扩展名", "软件修复与卸载必需 · 请保留", "删除后，对应的软件可能无法更新、修复或正常卸载。", "保留它；按平已将这类文件归为「建议保留」。", "需要卸载软件时，使用设置中的正式卸载入口。" },
        new string[] { RiskLoss, "浏览器登录与个人数据", "可能是浏览器保存的登录状态、密码、历史或书签。", "浏览器配置目录位置与数据文件名", "登录状态与书签密码 · 已排除保护", "删除后可能退出网站登录，或丢失已存密码与书签。", "保留它；浏览器缓存清理已硬性排除此类文件。", "如需管理凭据或记录，请在浏览器设置中操作。" },
        new string[] { RiskLoss, "微信/QQ 聊天记录数据库", "保存本地全部文字聊天记录与索引的核心数据库。", "聊天软件核心消息目录与数据库格式", "本地聊天记录库 · 已强制保护", "删除后本地聊天记录将永久丢失且无法恢复。", "保留它；按平已将其强制归为「建议保留」。", "如需迁移聊天记录，请使用微信或 QQ 设置中的迁移功能。" },
        new string[] { RiskImpact, "Windows 更新下载缓存", "Windows Update 近期下载、可能正待安装的更新包。", "系统更新缓存目录与最近修改时间", "近期下载的系统更新包 · 未满 48 小时暂不清理", "未满 48 小时的更新包可能正准备重启安装。", "近期刚下载的系统更新包会自动跳过保护，避免打断安装。", "更新完成并超过 48 小时后重扫即可自动纳入清理。" },
        new string[] { RiskImpact, "近期生成的临时文件", "软件近期刚写入临时目录的文件，可能仍在使用。", "临时目录位置与最近修改时间", "近期生成的临时文件 · 暂不清理", "刚生成的临时文件可能正在参与安装或运行。", "刚生成不久的临时文件会自动跳过保护。", "过一两天不再使用后重扫即可自动纳入清理。" },
        new string[] { RiskLoss, "疑似文档或程序（位于缓存目录）", "虽在缓存或临时目录，但文件头疑似文档或程序。", "文件头安全复核拦截", "文件头疑似个人内容 · 已拦截保护", "可能是临时打开或下载的内容，直接删除可能丢失数据。", "在资源管理器中查看是否仍需要此文件。", "按平已自动排除它以保护你的内容。" },
        new string[] { RiskImpact, "{0}（待核实）", "位于缓存目录，但文件结构不在自动清理白名单内。", "缓存目录位置与文件结构复核", "缓存目录辅助或待核实项 · 建议保留", "可能是缓存索引或辅助状态文件，自动清理默认跳过。", "建议保留；常规缓存清理无需删除此文件。", "交由所属程序自行管理即可。" },
        new string[] { RiskImpact, "Windows 休眠状态文件", "系统休眠与快速启动保存内存状态的系统文件。", "Windows 系统根文件名称", "系统休眠专用文件 · 不可手动删除", "系统正在锁定管理它，不可直接手动删除。", "保留它；Windows 会自动管理其占用。", "若完全不用休眠，可在管理员命令行用 powercfg /h off 关闭。" },
        new string[] { RiskImpact, "Windows 虚拟内存交换文件", "物理内存不足时，系统借用磁盘空间的虚拟内存。", "Windows 虚拟内存页面文件名", "系统虚拟内存 · 不可手动删除", "系统运行期间持续占用，不可手动删除。", "保留它；强行禁用虚拟内存可能导致大型软件闪退。", "如需迁移盘符，请在「高级系统设置 → 虚拟内存」调整。" },
        new string[] { RiskLoss, "压缩包临时预览文件{0}", "在压缩软件内直接打开文件时临时解压出的副本。", "压缩软件临时预览目录与文件类型", "压缩包预览副本 · 确认已另存前请保留", "若在预览时编辑过但未另存到别处，直接删除会丢失修改。", "先确认原压缩包仍在，且预览中的修改已另存妥当。", "按平已排除压缩软件预览目录，防止误删个人文档。" },
        new string[] { RiskLoss, "WSL / Docker 虚拟磁盘镜像 ({0})", "WSL Linux 子系统或 Docker 容器的完整虚拟硬盘。", "虚拟磁盘扩展名与子系统/容器路径", "子系统/容器虚拟硬盘 · 切勿直接删除", "直接删除会毁掉整个 Linux 子系统或全部容器数据！", "切勿直接删除文件！请在 Docker 或 wsl 命令中清理无用镜像。", "清理内部数据后可用 Optimize-VHD 或 diskpart 压缩虚拟盘体积。" },
        new string[] { RiskLoss, "虚拟机磁盘镜像 ({0})", "虚拟机软件使用的整块虚拟硬盘映像文件。", "虚拟机磁盘镜像扩展名", "虚拟机硬盘镜像 · 切勿随意删除", "删除后虚拟机内的系统与全部文件将一并丢失。", "切勿直接删除正在使用的虚拟机磁盘文件。", "仅当整台虚拟机已废弃时，在虚拟机软件中移除。" },
        new string[] { RiskImpact, "已安装软件程序文件 ({0})", "已安装软件的主程序或运行组件。", "位于软件安装目录与可执行扩展名", "已安装软件组件 · 请通过系统设置卸载", "直接单删安装目录内的程序文件会导致该软件无法运行。", "不要手动单删软件安装目录里的文件。", "如不再使用该软件，请在「Windows 设置 → 应用」中正式卸载。" },
        new string[] { RiskLoss, "{0}", "下载的软件安装程序或独立运行工具。", "位于下载/桌面目录或命中安装包特征", "软件装完无需留备份时可移入回收站", "普通安装包删后不影响已装软件；免安装绿色软件删后即移除。", "确认软件已安装完成（且它不是直接运行的免安装绿色软件）。", "无需留作重装备份时，可在下方点「移入回收站」。" },
        new string[] { RiskLoss, "未完成的下载残留 ({0})", "浏览器或下载工具尚未下载完成的分片文件。", "下载中断临时文件扩展名", "未完成下载分片 · 确认已废弃可移入回收站", "若下载仍在进行，删除会中断任务；旧中断残留删后无碍。", "先检查浏览器下载列表是否还有正在进行的下载任务。", "确认是早已中断废弃的残留后，可点「移入回收站」。" },
        new string[] { RiskImpact, "Windows 事件日志 (.evtx)", "Windows 记录系统运行与故障事件的日志文件。", "事件日志扩展名 (.evtx)", "Windows 事件日志 · 建议保留", "系统事件查看器可能正在使用或依赖此记录。", "系统目录内的事件日志请保留。", "若是自己导出的旧备份副本，确认无用后可移入回收站。" },
        new string[] { RiskLow, "运行或诊断日志文件 ({0})", "软件或系统记录运行过程与排查故障的日志。", "日志文件扩展名（{0}）", "运行诊断日志 · 无需排障时可移入回收站", "一般只影响历史排障记录；正在运行的软件日志请勿强删。", "若近期无需排查对应软件故障，过大的旧日志可移入回收站。", "正在运行软件刚写入的当前日志建议保留。" },
        new string[] { RiskLoss, "{0} 个人配置文件 (.json)", "{0} 保存的个人偏好设置、快捷键或状态配置。", "编辑器用户配置目录与配置文件名", "{0} 个人配置 · 已排除保护", "删除后会丢失你的编辑器个性化设置或快捷键。", "保留它；桌面软件缓存清理已硬性排除 User 配置目录。", "如需调整选项，请在编辑器设置界面操作。" },
        new string[] { RiskLoss, "微信收到的图片", "可能是微信收到的图片；是否原图尚未核实。", "微信附件专用路径和图片扩展名", "微信聊天图片 · 删后聊天内无法查看", "删除后，聊天里的图片可能无法再打开；其他副本尚未核实。", "先在微信里确认这张图片是否已保存到别处。", "没有确认其他副本时，保留它。" },
        new string[] { RiskLoss, "Office 临时锁或草稿文件", "Word、Excel 或 PPT 打开文档时生成的临时状态文件。", "Office 临时文件名前缀", "Office 编辑锁文件 · 先保存关闭文档", "若对应文档尚未保存关闭，删除可能导致未存修改丢失。", "先保存并关闭正在编辑的 Office 文档。", "关闭软件后若仍残留旧锁文件，再单独移入回收站。" },
        new string[] { RiskImpact, "可执行程序文件 ({0})", "可直接运行的软件程序，或独立安装包。", "可执行文件扩展名（{0}）", "可执行程序 · 确认用途后再处理", "若是软件主程序删后将无法启动；若是旧安装包则影响很小。", "先点「在资源管理器中显示」查看它属于哪个软件文件夹。", "仅在确认它是已装完的无用安装包时再移入回收站。" }
    };
    private static readonly string[][] ExtKbRows = {
        null, null,
        new string[] { "2", RiskLoss, "系统或磁盘镜像 ({0})", "操作系统、大型软件或游戏的光盘安装镜像文件。", "光盘或磁盘映像扩展名", "安装完无需保留时可移入回收站", "删除不影响已装好的系统或软件，但重装时需重新下载。", "若系统或软件已安装完成且无需留作备份，可点「移入回收站」。", "若是重要系统恢复盘镜像，建议转移到外部硬盘保存。" },
        null,
        new string[] { "0", RiskImpact, "程序动态链接库 (.dll)", "软件或插件运行时调用的功能模块文件。", "动态链接库扩展名 (.dll)", "软件运行模块 · 不建议单独删除", "单独删除后，所属软件或插件可能报错无法启动。", "保留它；不要单独删除软件目录里的 .dll 文件。", "如不再使用对应软件，请通过系统卸载入口完整移除。" },
        new string[] { "2", RiskLoss, "压缩归档包 ({0})", "打包压缩的文件夹、资料备份或软件分发包。", "常见压缩归档扩展名", "确认已解压保存后可移入回收站", "若里面是唯一原件且尚未解压保存，删除会丢失内容。", "先确认压缩包里的文件是否已解压并妥善保存在别处。", "若已解压且不再需要原压缩包，可点「移入回收站」。" },
        new string[] { "3", RiskLoss, "个人视频或录屏媒体 ({0})", "录屏、视频电影或拍摄素材文件。", "常见音视频媒体扩展名", "个人音视频素材 · 确认无需保留可移入回收站", "删除后会失去这段音视频内容（移入回收站后仍可还原）。", "可在资源管理器中打开确认是否还需要保留。", "确认已备份或不再需要后，可点「移入回收站」。" },
        new string[] { "3", RiskLoss, "个人音频媒体 ({0})", "音乐、录音或音频素材文件。", "常见音视频媒体扩展名", "个人音视频素材 · 确认无需保留可移入回收站", "删除后会失去这段音视频内容（移入回收站后仍可还原）。", "可在资源管理器中打开确认是否还需要保留。", "确认已备份或不再需要后，可点「移入回收站」。" },
        new string[] { "4", RiskLoss, "设计或剪辑工程源文件 ({0})", "图像设计、视频剪辑或制图软件的可编辑工程原件。", "专业创作工程扩展名", "创作工程原件 · 确认有备份前请保留", "删除后将丢失图层与工程进度，无法从导出成品还原。", "创作工程源文件通常很重要，建议优先保留或备份。", "仅在确认项目彻底完结且已有备份时再移入回收站。" },
        new string[] { "1", RiskLoss, "个人办公文档 ({0})", "文档、电子表格、演示文稿或文本阅读资料。", "常见办公文档扩展名", "个人文档资料 · 建议保留核实", "可能是你的工作或学习资料原件，删除会丢失文档内容。", "建议保留；常规清理空间无需删除个人文档。", "如确认是无用的重复下载件，可在详情页移入回收站。" },
        new string[] { "1", RiskLoss, "个人图片或照片 ({0})", "照片、截图或保存的图像文件。", "图片文件扩展名", "个人图片文件 · 确认无需保留可移入回收站", "删除后会失去这张图片（移入回收站后仍可还原）。", "先确认不是重要的照片或截图原件。", "确认不再需要后可在详情页点「移入回收站」。" },
        null, null,
        new string[] { "1", RiskLoss, "备份副本文件 ({0})", "软件升级或修改数据前自动留存的旧版本备份。", "备份文件扩展名（{0}）", "旧版备份副本 · 确认无需回退可移入回收站", "删除后将无法用这份备份回退到修改前的旧版本。", "先确认对应的正式文件或软件当前运行完全正常。", "确认不再需要回退旧版本后，可单独移入回收站。" },
        new string[] { "1", RiskLoss, "本地软件数据库 ({0})", "软件保存本地记录、索引、历史或配置的数据文件。", "数据库文件扩展名（{0}）", "软件本地数据库 · 建议保留勿删", "删除后所属软件可能丢失本地记录、历史数据或设置。", "保留它；大多数软件依赖数据库文件存放核心本地数据。", "除非明确确认属于早已卸载的无用软件，否则请勿删除。" },
        new string[] { "0", RiskLoss, "内存转储或数据文件 (.dmp)", "扩展名为 .dmp，但不在系统标准崩溃转储目录内。", "扩展名 .dmp（非标准转储目录）", "非标准目录转储 · 确认非备份再处理", "部分数据库导出文件也使用 .dmp 后缀，勿盲目当垃圾删除。", "先点「在资源管理器中显示」核实它属于哪个项目或程序。", "确认只是无用的旧调试转储后，再单独移入回收站。" }
    };

    private static readonly AppIdentityRow[] BrowserIdentities = {
        new AppIdentityRow("对应浏览器", "浏览器", null, null, ""),
        new AppIdentityRow("Google Chrome", " Chrome ", "Chrome 网页与渲染缓存", "Chrome 缓存（正在使用）", ""),
        new AppIdentityRow("Microsoft Edge", " Edge ", "Edge 网页与渲染缓存", "Edge 缓存（正在使用）", ""),
        new AppIdentityRow("Mozilla Firefox", " Firefox ", "Firefox 网页缓存", "Firefox 缓存（正在使用）", "Mozilla Firefox 保存的网页资源或启动缓存。"),
        new AppIdentityRow("Brave 浏览器", " Brave ", "Brave 浏览器缓存", "Brave 缓存（正在使用）", "Brave 浏览器保存的网页资源、脚本或渲染缓存。"),
        new AppIdentityRow("Vivaldi 浏览器", " Vivaldi ", "Vivaldi 浏览器缓存", "Vivaldi 缓存（正在使用）", "Vivaldi 浏览器保存的网页资源、脚本或渲染缓存。"),
        new AppIdentityRow("Opera 浏览器", " Opera ", "Opera 浏览器缓存", "Opera 缓存（正在使用）", "Opera 浏览器保存的网页资源、脚本或渲染缓存。")
    };
    private static readonly AppIdentityRow[] PkgIdentities = {
        new AppIdentityRow("开发工具", "开发工具", null, null, ""),
        new AppIdentityRow("Go 工具链", " Go ", "Go 编译缓存", "Go 编译缓存（正在使用）", "Go 编译器生成的中间构建与增量编译缓存。"),
        new AppIdentityRow("Python uv", " uv ", "Python uv 缓存", "Python uv 缓存（正在使用）", "Python uv 包管理器下载的离线轮子与元数据缓存。"),
        new AppIdentityRow("npm", " npm ", null, null, ""), new AppIdentityRow("Python pip", " pip ", null, null, ""),
        new AppIdentityRow("NuGet", " NuGet ", null, null, ""), new AppIdentityRow("Yarn", " Yarn ", null, null, ""),
        new AppIdentityRow("pnpm", " pnpm ", null, null, "")
    };
    private static readonly AppIdentityRow[] ShaderIdentities = {
        new AppIdentityRow("DirectX 图形程序", "图形程序", null, null, ""),
        new AppIdentityRow("NVIDIA 显卡驱动", "显卡驱动", "NVIDIA 着色器缓存", "NVIDIA 着色器缓存（正在使用）", "NVIDIA 显卡驱动保存的已编译图形着色器缓存。"),
        new AppIdentityRow("AMD 显卡驱动", "显卡驱动", "AMD 着色器缓存", "AMD 着色器缓存（正在使用）", "AMD 显卡驱动保存的已编译图形着色器缓存。"),
        new AppIdentityRow("Intel 图形驱动", "图形驱动", "Intel 着色器缓存", "Intel 着色器缓存（正在使用）", "Intel 图形驱动保存的已编译图形着色器缓存。")
    };
    private static readonly AppIdentityRow[] ChatIdentities = {
        new AppIdentityRow("聊天软件", "聊天软件", null, null, ""),
        new AppIdentityRow("企业微信", "企业微信", "企业微信缓存", "企业微信缓存（正在使用）", "企业微信自动生成的动态媒体或内置网页缓存。"),
        new AppIdentityRow("QQ", " QQ ", "QQ 临时与网页缓存", "QQ 缓存（正在使用）", "QQ 运行期间生成的临时缓存与内置网页资源。"),
        new AppIdentityRow("微信", "微信", "微信朋友圈缓存", "微信朋友圈缓存（正在使用）", "浏览微信朋友圈时自动缓存的图片或视频副本。"),
        new AppIdentityRow("微信", "微信", "微信小程序缓存", "微信小程序缓存（正在使用）", "打开微信小程序时自动下载的运行包与资源缓存。"),
        new AppIdentityRow("微信", "微信", "微信内置网页缓存", "微信网页缓存（正在使用）", "微信内置浏览器与组件生成的网页渲染缓存。")
    };

    private const byte ExtGrpNone = 0, ExtGrpVmDisk = 1, ExtGrpIsoImg = 2, ExtGrpExePkg = 3, ExtGrpDll = 4;
    private const byte ExtGrpArchive = 5, ExtGrpMediaVideo = 6, ExtGrpMediaAudio = 7, ExtGrpDesign = 8, ExtGrpDoc = 9;
    private const byte ExtGrpPhoto = 10, ExtGrpPartialDl = 11, ExtGrpLog = 12, ExtGrpBackup = 13, ExtGrpDb = 14, ExtGrpDmp = 15;
    private sealed class ExtInfo {
        public string Ext, UnknownType;
        public Evidence WeakEvidence, GroupMediumEvidence;
        public byte Group;
        public bool IsWeChatImg, IsChatVideo;
    }
    private static readonly ExtInfo EmptyExtInfo = new ExtInfo { Ext = "", UnknownType = "未知文件", Group = ExtGrpNone };
    private static readonly ExtInfo[] ExtBuckets = BuildExtBuckets();
    private static ExtInfo[] BuildExtBuckets() {
        ExtInfo[] buckets = new ExtInfo[512];
        RegisterExtGroup(buckets, ExtGrpVmDisk, ".vhdx,.vhd,.vmdk,.vdi,.qcow2", "扩展名为虚拟磁盘镜像格式（");
        RegisterExtGroup(buckets, ExtGrpIsoImg, ".iso,.img,.wim,.esd", "扩展名为标准光盘或系统映像格式（");
        RegisterExtGroup(buckets, ExtGrpExePkg, ".exe,.msi,.msix,.appx", "扩展名为可执行或安装包格式（");
        RegisterExtGroup(buckets, ExtGrpDll, ".dll", null);
        RegisterExtGroup(buckets, ExtGrpArchive, ".zip,.rar,.7z,.tar,.gz,.tgz,.bz2,.xz", "扩展名为常见压缩归档格式（");
        RegisterExtGroup(buckets, ExtGrpMediaVideo, ".mp4,.mkv,.mov,.avi,.wmv,.flv,.webm,.m4v,.ts", "扩展名为标准音视频媒体格式（");
        RegisterExtGroup(buckets, ExtGrpMediaAudio, ".mp3,.flac,.wav,.m4a,.aac,.ogg", "扩展名为标准音视频媒体格式（");
        RegisterExtGroup(buckets, ExtGrpDesign, ".psd,.psb,.ai,.prproj,.aep,.blend,.sketch,.fig,.dwg,.dxf", "扩展名为专业设计或剪辑工程源文件（");
        RegisterExtGroup(buckets, ExtGrpDoc, ".pdf,.docx,.doc,.xlsx,.xls,.pptx,.ppt,.csv,.rtf,.odt,.ods,.odp,.vsdx,.vsd,.md,.txt,.pages,.numbers,.key", "扩展名为常见办公或文本格式（");
        RegisterExtGroup(buckets, ExtGrpPhoto, ".jpg,.jpeg,.png,.webp,.heic,.gif,.bmp,.raw,.cr2,.nef,.arw", "扩展名为常见图片格式（");
        RegisterExtGroup(buckets, ExtGrpPartialDl, ".crdownload,.part,.download,.opdownload", null);
        RegisterExtGroup(buckets, ExtGrpLog, ".log,.etl,.evtx", "扩展名为标准诊断日志格式（");
        RegisterExtGroup(buckets, ExtGrpBackup, ".bak,.old,.orig", "扩展名为常见备份副本标记（");
        RegisterExtGroup(buckets, ExtGrpDb, ".db,.sqlite,.sqlite3,.mdb,.accdb,.mdf,.ldf", "扩展名为结构化数据库文件（");
        RegisterExtGroup(buckets, ExtGrpDmp, ".dmp", null);
        RegisterExtGroup(buckets, ExtGrpNone, ".js,.json,.dat,.lock,.lck,.tmp,.temp,.val,.idx,.bin,.pak,.cab,.msp,.mst,.wxapkg,.pf,.sys,.xml,.ini,.cfg,.config,.yaml,.yml,.toml,.ps1,.bat,.cmd,.py,.cs,.html,.css", null);
        return buckets;
    }
    private static ExtInfo MakeExtInfo(string e, byte group, string medPrefix) {
        return new ExtInfo {
            Ext = e, UnknownType = "未知文件（" + e + "）", Group = group,
            IsWeChatImg = e == ".jpg" || e == ".jpeg" || e == ".png" || e == ".webp" || e == ".heic",
            IsChatVideo = e == ".mp4" || e == ".mov" || e == ".avi" || e == ".mkv",
            WeakEvidence = new Evidence("y", "名称带有 " + e + " 扩展名；单凭它不能识别用途", "弱证据"),
            GroupMediumEvidence = medPrefix != null ? Med(medPrefix + e + "）") : null
        };
    }
    private static void RegisterExtGroup(ExtInfo[] buckets, byte group, string csv, string medPrefix) {
        string[] exts = csv.Split(',');
        for (int i = 0; i < exts.Length; i++) {
            string e = exts[i];
            int slot = AsciiFast.HashRangeLower(e, 0, e.Length) & 511;
            while (buckets[slot] != null && !string.Equals(buckets[slot].Ext, e, StringComparison.OrdinalIgnoreCase))
                slot = (slot + 1) & 511;
            if (buckets[slot] == null) buckets[slot] = MakeExtInfo(e, group, medPrefix);
        }
    }
    private static ExtInfo LookupExtInfo(string nameOrPath) {
        if (string.IsNullOrEmpty(nameOrPath)) return EmptyExtInfo;
        int len = nameOrPath.Length, dot = -1;
        for (int i = len - 1; i >= 0; i--) {
            char c = nameOrPath[i];
            if (c == '.') { dot = i; break; }
            if (c == '\\' || c == '/' || c == ':') return EmptyExtInfo;
        }
        if (dot < 0 || dot == len - 1) return EmptyExtInfo;
        int extLen = len - dot;
        if (extLen <= 14) {
            ExtInfo[] buckets = ExtBuckets;
            int slot = AsciiFast.HashRangeLower(nameOrPath, dot, extLen) & 511;
            while (buckets[slot] != null) {
                ExtInfo cand = buckets[slot];
                if (cand.Ext.Length == extLen && AsciiFast.EqualsRange(nameOrPath, dot, cand.Ext)) return cand;
                slot = (slot + 1) & 511;
            }
        }
        return MakeExtInfo(nameOrPath.Substring(dot).ToLowerInvariant(), ExtGrpNone, null);
    }

    private sealed class ExpDirMeta {
        public string DirKey, VerifiedRawRef;
        public int Epoch;
        public bool InInstallerCache, HasBrowserProfileDir, DirBrowserProtected, HasSdDownload, IsArchivePreview;
        public bool InWeChatMsgAttach, InChatDataDir, InChatReceivedDir, HasWslDockerInDir, InInstalledProgDir, InUserDlDesktop;
        public byte BrowserId, DesktopAppId, DesktopSubKind, PkgDirId, ShaderVendorId;
        public byte TempDirId, ChatCacheId, WinKbKind, EditorUserKind, ChatSubFlags;
    }
    private const byte ChatFlagWeChatPureSub = 1, ChatFlagSnsCache = 2, ChatFlagQqRecv = 4, ChatFlagWeChatFile = 8;
    private const byte ChatFlagWxWorkFile = 16, ChatFlagWeChatVideo = 32, ChatFlagWeChatImage = 64, ChatFlagMsgAttachAny = 128;
    private static readonly string[] BrowserPatterns = {
        @"Google[\\/]Chrome|[\\/]Chrome[\\/]User Data", @"Microsoft[\\/]Edge|[\\/]Edge[\\/]User Data", @"[\\/](Mozilla[\\/])?Firefox([\\/]|$)",
        @"Brave-Browser|[\\/]Brave[\\/]User Data", @"[\\/]Vivaldi([\\/]|$)", @"Opera GX|Opera Stable|[\\/]Opera( Software)?[\\/]"
    };
    private static readonly string[] DesktopAppPatterns = {
        @"[\\/]Code( - Insiders)?[\\/]", @"[\\/]Cursor[\\/]", @"[\\/](LarkShell|Feishu)[\\/]", @"[\\/]DingTalk[\\/]", @"[\\/]CloudMusic[\\/]",
        @"[\\/]Discord[\\/]", @"[\\/]Slack[\\/]", @"[\\/]Notion[\\/]", @"[\\/]Obsidian[\\/]", @"[\\/]Postman[\\/]", @"[\\/]Figma[\\/]",
        @"[\\/](Teams|MSTeams)[\\/]", @"[\\/]Steam[\\/]", @"[\\/](QQ|nt_qq)[\\/]", @"[\\/](WeMeet|wemeetapp)[\\/]", @"[\\/]WXWork[\\/]",
        @"[\\/]BaiduNetdisk[\\/]", @"[\\/]EBWebView[\\/]"
    };
    private static readonly string[] DesktopAppNames = { "", "VS Code", "Cursor", "飞书", "钉钉", "网易云音乐", "Discord", "Slack", "Notion", "Obsidian", "Postman", "Figma", "Microsoft Teams", "Steam", "QQ", "腾讯会议", "企业微信", "百度网盘", "WebView2 桌面组件" };
    private static readonly string[] DesktopShortNames = { "", " VS Code ", " Cursor ", "飞书", "钉钉", "网易云音乐", " Discord ", " Slack ", " Notion ", " Obsidian ", " Postman ", " Figma ", " Teams ", " Steam ", " QQ ", "腾讯会议", "企业微信", "百度网盘", "桌面组件" };
    private static readonly string[] PkgPatterns = { @"[\\/]go-build([\\/]|$)", @"[\\/]uv[\\/]cache([\\/]|$)", @"npm-cache|_cacache", @"[\\/]pip[\\/]", @"nuget|v3-cache" };
    private static readonly string[] ShaderPatterns = { @"[\\/]NVIDIA([\\/]| Corporation[\\/])", @"[\\/]AMD[\\/]", @"[\\/]Intel[\\/]" };
    private static readonly string[] WinKbPatterns = { @"[\\/]Windows[\\/]WinSxS[\\/]", @"[\\/]Windows[\\/](System32|SysWOW64|System)[\\/]", @"[\\/]Windows[\\/]SoftwareDistribution[\\/]Download([\\/]|$)", @"[\\/]Windows[\\/]Prefetch([\\/]|$)", @"^[a-z]:[\\/]Windows\.old[\\/]" };
    private static readonly string[] ChatCachePatterns = { @"[\\/]WXWork([\\/]|$)", @"Tencent[\\/]QQ|[\\/](nt_qq|Tencent Files)([\\/]|$)", @"[\\/]Sns[\\/]Cache([\\/]|$)", @"[\\/](Applet|WMPFRuntime)([\\/]|$)", @"[\\/](XPlugin|xweb|radium)([\\/]|$)" };
    private static readonly string[] ChatSubFlagPatterns = { @"[\\/](SNS[\\/]Cache|Cache[\\/]Sns|Applet|WMPF|WMPFRuntime|XPlugin|xweb|radium)([\\/]|$)", @"[\\/]Sns[\\/]Cache([\\/]|$)", @"[\\/](FileRecv|MobileFile)[\\/]", @"[\\/]FileStorage[\\/]File[\\/]", @"[\\/](Cache[\\/]File|msg[\\/]file)[\\/]", @"[\\/]FileStorage[\\/]Video[\\/]", @"[\\/]FileStorage[\\/]Image[\\/]", @"[\\/]FileStorage[\\/]MsgAttach[\\/]" };
    private static readonly string[] ChatTriggerWords = { "wechat", "wxwork", "tencent", "qq", "sns", "applet", "wmpf", "xplugin", "xweb", "radium", "filerecv", "mobilefile", "filestorage" };

    private static readonly ExpDirMeta EmptyDirMeta = new ExpDirMeta { DirKey = "" };
    [ThreadStatic] private static ExpDirMeta tlsLastDirMeta;
    [ThreadStatic] private static ExpDirMeta[] tlsDirMetaTable;
    private static ExpDirMeta GetDirMeta(string canonDir) {
        if (string.IsNullOrEmpty(canonDir)) return EmptyDirMeta;
        int epoch = CacheRuleRegistry.CurrentRefreshEpoch;
        ExpDirMeta last = tlsLastDirMeta;
        if (last != null && last.Epoch == epoch && object.ReferenceEquals(last.DirKey, canonDir)) return last;
        ExpDirMeta[] table = tlsDirMetaTable ?? (tlsDirMetaTable = new ExpDirMeta[2048]);
        int baseSlot = (AsciiFast.HashPrefix(canonDir, canonDir.Length, 48, 15) & 1023) << 1;
        for (int w = 0; w < 2; w++) {
            ExpDirMeta ex = table[baseSlot + w];
            if (ex != null && ex.Epoch == epoch && string.Equals(ex.DirKey, canonDir, StringComparison.OrdinalIgnoreCase))
                return tlsLastDirMeta = ex;
        }
        ExpDirMeta built = BuildDirMeta(canonDir, epoch);
        table[baseSlot + 1] = table[baseSlot];
        return tlsLastDirMeta = table[baseSlot] = built;
    }
    private static bool HasAnyWord(string s, string[] words) {
        for (int i = 0; i < words.Length; i++) if (AsciiFast.Contains(s, words[i])) return true;
        return false;
    }
    private static ExpDirMeta BuildDirMeta(string dir, int epoch) {
        ExpDirMeta m = new ExpDirMeta { DirKey = dir, Epoch = epoch };
        string ds = dir[dir.Length - 1] == '\\' ? dir : (dir + "\\");
        if (StaticInstallerCache.Length > 0 && (string.Equals(dir, StaticInstallerCache, StringComparison.OrdinalIgnoreCase)
            || PathGuard.IsInside(StaticInstallerCache, dir))) m.InInstallerCache = true;
        if ((AsciiFast.Contains(dir, "user data") || AsciiFast.Contains(dir, "opera") || AsciiFast.Contains(dir, "firefox"))
            && MatchRx(0, @"[\\/]((Microsoft[\\/])?Edge|(Google[\\/])?Chrome|(BraveSoftware[\\/])?Brave(-Browser)?|Vivaldi)[\\/]User Data[\\/]|[\\/](Opera Software[\\/])?Opera( GX)?( Stable)?[\\/]|[\\/](Mozilla[\\/])?Firefox[\\/]Profiles[\\/]", ds)) {
            m.HasBrowserProfileDir = true;
            m.DirBrowserProtected = CacheRoots.IsBrowserProtectedPath("", dir);
        }
        m.BrowserId = MatchFirstSlot(ds, 1, BrowserPatterns);
        m.DesktopAppId = MatchFirstSlot(ds, 10, DesktopAppPatterns);
        if (m.DesktopAppId != 0) {
            if (AsciiFast.Contains(dir, "cachedextensionvsixs") && MatchRx(28, @"[\\/]CachedExtensionVsiXs[\\/]", ds)) m.DesktopSubKind = 1;
            else if (AsciiFast.Contains(dir, "cacheddata") && MatchRx(29, @"[\\/]CachedData[\\/]", ds)) m.DesktopSubKind = 2;
        }
        if (AsciiFast.Contains(dir, "user") && MatchRx(30, @"[\\/](Code( - Insiders)?|Cursor|VSCodium|Windsurf)[\\/]User[\\/]", ds))
            m.EditorUserKind = MatchRx(31, @"[\\/]Cursor[\\/]User[\\/]", ds) ? (byte)2 : (byte)1;
        m.PkgDirId = MatchFirstSlot(ds, 32, PkgPatterns);
        if (m.PkgDirId == 0) m.PkgDirId = AsciiFast.Contains(dir, "yarn") ? (byte)6 : (AsciiFast.Contains(dir, "pnpm") ? (byte)7 : (byte)0);
        m.ShaderVendorId = MatchFirstSlot(ds, 37, ShaderPatterns);
        if (AsciiFast.Contains(dir, "temp") && MatchRx(40, @"[\\/]temp[\\/]", ds)) {
            m.TempDirId = MatchRx(41, @"[\\/]temp[\\/](is-|ns|squirreltemp|scoped_dir|msi|\{|chrome_installer|msedge_installer|(edge|chrome)_bits_|pip-|npm-[0-9]|pyinstaller-)", ds) ? (byte)2 : (byte)1;
            if (MatchRx(42, @"[\\/]temp[\\/](7z[a-z0-9]+|rar\$[a-z0-9._-]+|wz[0-9a-f]+)[\\/]", ds)) m.IsArchivePreview = true;
        }
        if (AsciiFast.Contains(dir, "softwaredistribution") && MatchRx(43, @"[\\/]SoftwareDistribution[\\/]Download([\\/]|$)", ds))
            m.HasSdDownload = true;
        if (AsciiFast.Contains(dir, "windows")) {
            m.WinKbKind = MatchFirstSlot(ds, 44, WinKbPatterns);
            if (m.WinKbKind == 2 && MatchRx(49, @"[\\/]WinSxS[\\/]", ds)) m.WinKbKind = 1;
        }
        if (HasAnyWord(dir, ChatTriggerWords) || ChatStorageLocator.HasMockChatRootsForTest) {
            m.ChatCacheId = MatchFirstSlot(ds, 50, ChatCachePatterns);
            if (AsciiFast.Contains(dir, "msgattach") && MatchRx(55, @"[\\/]WeChat Files[\\/][^\\/]+[\\/]FileStorage[\\/]MsgAttach[\\/]", ds))
                m.InWeChatMsgAttach = true;
            m.InChatDataDir = MatchRx(56, @"[\\/](WeChat Files|xwechat_files|WXWork|Tencent Files)[\\/]", ds);
            m.InChatReceivedDir = ChatStorageLocator.IsChatReceivedDirectoryOnly(dir);
            if (m.InChatDataDir || m.InChatReceivedDir) {
                for (int i = 0; i < ChatSubFlagPatterns.Length; i++)
                    if (MatchRx(57 + i, ChatSubFlagPatterns[i], ds)) m.ChatSubFlags |= (byte)(1 << i);
                if (m.ChatCacheId == 1 && MatchRx(65, @"[\\/]File[\\/]", ds)) m.ChatSubFlags |= ChatFlagWxWorkFile;
            }
        }
        if (AsciiFast.Contains(dir, "wsl") || AsciiFast.Contains(dir, "docker") || AsciiFast.Contains(dir, "canonical") || AsciiFast.Contains(dir, "distro"))
            m.HasWslDockerInDir = true;
        if ((AsciiFast.Contains(dir, "program files") || AsciiFast.Contains(dir, "windowsapps") || AsciiFast.Contains(dir, "programs"))
            && MatchRx(66, @"[\\/](Program Files|Program Files \(x86\)|WindowsApps)[\\/]|[\\/]AppData[\\/]Local[\\/]Programs[\\/]", ds))
            m.InInstalledProgDir = true;
        if ((AsciiFast.Contains(dir, "download") || AsciiFast.Contains(dir, "desktop") || HasStr(dir, "桌面") || HasStr(dir, "下载"))
            && MatchRx(67, @"[\\/](Downloads|Download|Desktop|桌面|下载)[\\/]", ds))
            m.InUserDlDesktop = true;
        return m;
    }

    private static bool HasStr(string s, string needle) {
        return !string.IsNullOrEmpty(s) && s.IndexOf(needle, StringComparison.OrdinalIgnoreCase) >= 0;
    }
    private static bool RowHas(ListRow r, string needle) {
        return HasStr(r.Reason, needle) || HasStr(r.DenyReason, needle) || HasStr(r.EvidenceDetail, needle);
    }
    private static string NormalizeExplanationPath(string rawPath) {
        if (string.IsNullOrEmpty(rawPath)) return "";
        string norm = PathGuard.NormalizeDevicePath(rawPath, true);
        if (PathGuard.IsLocalDrivePath(norm) && norm.IndexOf('/') < 0) return norm;
        try { return Path.GetFullPath(norm); } catch { return norm; }
    }
    private static bool AccumulateEv(Evidence e, ref int strong, ref int medium) {
        if (e.state == "n") return false;
        if (e.KindFlag == 1 || (e.state == "y" && e.strength == "强证据")) strong++;
        else if (e.KindFlag == 2 || (e.state == "y" && e.strength == "中证据")) medium++;
        return true;
    }
    public static string Confidence(IEnumerable<Evidence> evidence) {
        int strong = 0, medium = 0;
        List<Evidence> list = evidence as List<Evidence>;
        if (list != null) {
            for (int i = 0, n = list.Count; i < n; i++) if (!AccumulateEv(list[i], ref strong, ref medium)) return "无法确定";
        } else {
            foreach (Evidence e in evidence) if (!AccumulateEv(e, ref strong, ref medium)) return "无法确定";
        }
        return strong >= 2 ? "已确认" : (strong >= 1 || medium >= 2 ? "很可能" : "无法确定");
    }
    private static bool IsCleanLeaf(string name) {
        int len = name.Length;
        if (len == 0) return false;
        char last = name[len - 1];
        if (last == ' ' || last == '.' || last == '\\' || last == '/'
            || (len <= 2 && name[0] == '.' && (len == 1 || name[1] == '.'))) return false;
        for (int i = 0; i < len; i++) {
            char c = name[i];
            if (c < 32 || c == '\\' || c == '/' || c == ':'
                || (c == '~' && i + 1 < len && name[i + 1] >= '0' && name[i + 1] <= '9')) return false;
        }
        return true;
    }
    private static void SetCore(Detail d, string t, string p, string b, string s, string rk, string rt, string[] st) {
        d.type = t; d.purpose = p; d.basis = b; d.summary = s; d.risk = rk; d.riskText = rt; d.steps = st;
    }
    private static void SetDetail(Detail d, string type, string purp, string basis, string sum,
        string risk, string rText, string[] steps, Evidence ev1, Evidence ev2 = null) {
        SetCore(d, type, purp, basis, sum, risk, rText, steps);
        d.evidence.Clear();
        if (ev1 != null) d.evidence.Add(ev1);
        if (ev2 != null) d.evidence.Add(ev2);
    }
    private static void ApplyKbRow(Detail d, string[] row) {
        SetDetail(d, row[1], row[2], row[3], row[4], row[0], row[5], S(row[6], row[7]), Strong(row[8]));
    }
    private static void ApplyStaticKb(Detail d, int idx, string arg, Evidence ev1, Evidence ev2 = null, bool keepEv = false) {
        string[] r = StaticKbRows[idx];
        string type = arg == null ? r[1] : r[1].Replace("{0}", arg);
        string purp = arg == null ? r[2] : r[2].Replace("{0}", arg);
        string basis = arg == null ? r[3] : r[3].Replace("{0}", arg);
        string sum = arg == null ? r[4] : r[4].Replace("{0}", arg);
        if (keepEv) {
            SetCore(d, type, purp, basis, sum, r[0], r[5], S(r[6], r[7]));
            if (ev1 != null) d.evidence.Add(ev1);
        } else SetDetail(d, type, purp, basis, sum, r[0], r[5], S(r[6], r[7]), ev1, ev2);
    }
    private static void ApplyVerifiedFallback(Detail d, string detailText) {
        d.purpose = "内容符合已有格式检查；实际用途仍待核实。";
        d.basis = "已完成的内容检查";
        d.summary = "内容已检查 · 用途仍待核实";
        d.evidence.Add(Strong(detailText));
    }

    public static Detail For(ListRow r) {
        if (r == null) r = new ListRow();
        string dirName, fileName, lazyFull = null, rawDir = r.DirectoryPath, rawName = r.Name;
        ExpDirMeta meta, lastMeta = tlsLastDirMeta;
        if (lastMeta != null && lastMeta.Epoch == CacheRuleRegistry.CurrentRefreshEpoch && !string.IsNullOrEmpty(rawDir)
            && object.ReferenceEquals(lastMeta.VerifiedRawRef, rawDir)
            && !string.IsNullOrEmpty(rawName) && IsCleanLeaf(rawName)) {
            dirName = rawDir; fileName = rawName; meta = lastMeta;
        } else if (!string.IsNullOrEmpty(rawDir) && !string.IsNullOrEmpty(rawName) && IsCleanLeaf(rawName)
            && object.ReferenceEquals(PathGuard.CanonicalFast(rawDir), rawDir)) {
            dirName = rawDir; fileName = rawName; meta = GetDirMeta(dirName); meta.VerifiedRawRef = rawDir;
        } else {
            lazyFull = NormalizeExplanationPath(r.Path ?? "");
            try { fileName = !string.IsNullOrEmpty(rawName) ? rawName : (Path.GetFileName(lazyFull) ?? ""); } catch { fileName = ""; }
            try { dirName = PathGuard.CanonicalFast(Path.GetDirectoryName(lazyFull) ?? ""); } catch { dirName = ""; }
            meta = GetDirMeta(dirName);
        }
        ExtInfo extInfo = LookupExtInfo(fileName.Length > 0 ? fileName : (lazyFull ?? ""));
        string ext = extInfo.Ext;
        Detail d = new Detail {
            type = extInfo.UnknownType, purpose = "按平无法确定这个文件的用途。",
            basis = string.IsNullOrEmpty(r.RuleId) ? "没有匹配的规则" : "现有规则不能识别用途",
            summary = r.Risk == "保留" ? "系统或程序保留项 · 请勿删除" : "用途未明 · 不确定时建议保留"
        };
        if (extInfo.WeakEvidence != null) d.evidence.Add(extInfo.WeakEvidence);
        bool skipGenericUnknownProcess = false;
        if (!r.IsDirectory) {
            if ((dirName.Length > 0 || !string.IsNullOrEmpty(lazyFull)) && meta.InInstallerCache
                && (ext == ".msi" || ext == ".msp" || ext == ".mst")) {
                ApplyStaticKb(d, 0, null, Strong("位于 Windows 管理的 Installer 默认维护缓存目录"),
                    Med("扩展名为安装包或补丁（" + ext + "）；未验证实际文件格式"));
                d.source = "微软官方 · KB 2667628：缓存用于修复、更新、卸载，不应手动删除";
                d.sourceUrl = "https://learn.microsoft.com/en-us/troubleshoot/windows-client/application-management/missing-windows-installer-cache";
            } else if (meta.HasBrowserProfileDir && !string.IsNullOrEmpty(fileName)
                && (meta.DirBrowserProtected || CacheRoots.IsBrowserProtectedPath(fileName, ""))) {
                ApplyStaticKb(d, 1, null, Strong("位于浏览器用户数据目录且命中受保护数据名称"));
            } else if (IsProtectedChatDatabaseFast(r, dirName, fileName, ref lazyFull)) {
                ApplyStaticKb(d, 2, null, Strong("位于微信、企业微信或 QQ 的核心消息数据库目录（Msg / nt_msg）"), EvChatDbFmt);
            } else if (!string.IsNullOrEmpty(r.RuleId)
                && TryApplyCacheRuleExplanation(r, meta, fileName, ext, d, out skipGenericUnknownProcess)) {
            } else if (r.ContentVerified) ApplyVerifiedFallback(d, r.EvidenceDetail);
            else ApplyHumanKnowledgeBase(r, meta, dirName, fileName, extInfo, ref lazyFull, d);
        } else if (r.ContentVerified) ApplyVerifiedFallback(d, r.EvidenceDetail);
        if (!r.ContentVerified) d.evidence.Add(EvUncheckedFormat);
        d.evidence.Add(!skipGenericUnknownProcess ? EvUnreadProcess : EvRecheckAfterClose);
        d.evidence.Add(EvUncheckedCopy);
        if (string.IsNullOrEmpty(r.RuleId)) d.evidence.Add(EvNoRuleMatched);
        d.confidence = Confidence(d.evidence);
        return d;
    }
    private static string EnsureFullPath(ref string lazyFull, string dirName, string fileName) {
        if (lazyFull == null)
            lazyFull = string.IsNullOrEmpty(dirName) ? (fileName ?? "")
                : (dirName[dirName.Length - 1] == '\\' ? (dirName + fileName) : (dirName + "\\" + fileName));
        return lazyFull;
    }
    private static bool IsProtectedChatDatabaseFast(ListRow r, string dirName, string fileName, ref string lazyFull) {
        if (string.Equals(r.RuleId, "KEEP-CHATDB", StringComparison.Ordinal)) return true;
        if (!ChatStorageLocator.IsChatDbFileNameFast(fileName)) return false;
        string full = EnsureFullPath(ref lazyFull, dirName, fileName);
        return full.Length > 0 && ChatStorageLocator.IsChatDatabasePath(full);
    }
    private static void ApplyTableIdentity(AppIdentityRow[] rows, int id,
        ref string app, ref string sApp, ref string act, ref string lck, ref string purp) {
        AppIdentityRow row = rows[id >= 0 && id < rows.Length ? id : 0];
        app = row.App; sApp = row.Short;
        if (row.Active != null) act = row.Active;
        if (row.Locked != null) lck = row.Locked;
        if (!string.IsNullOrEmpty(row.Purpose)) purp = row.Purpose;
    }
    private static void ResolveCacheAppIdentity(ListRow r, CacheRuleSpec spec, ExpDirMeta meta, string fileName, string ext,
        out string app, out string sApp, out string act, out string lck, out string purp) {
        app = !string.IsNullOrEmpty(r.App) ? r.App : spec.RuleLabel;
        sApp = "程序"; act = spec.ExplainType; lck = spec.ExplainType + "（正在使用）"; purp = "";
        switch (r.RuleId) {
            case "TMP-BROWSERCACHE":
                ApplyTableIdentity(BrowserIdentities, meta.BrowserId, ref app, ref sApp, ref act, ref lck, ref purp);
                break;
            case "TMP-APPCACHE":
                app = "对应桌面软件"; sApp = "桌面软件";
                if (meta.DesktopAppId >= 1 && meta.DesktopAppId < DesktopAppNames.Length) {
                    string mApp = DesktopAppNames[meta.DesktopAppId];
                    app = mApp; sApp = DesktopShortNames[meta.DesktopAppId];
                    if (meta.DesktopSubKind == 1) { act = mApp + " 插件安装包缓存"; purp = mApp + " 下载安装扩展后留存的离线插件包副本。"; }
                    else if (meta.DesktopSubKind == 2) { act = mApp + " 编译字节码缓存"; purp = mApp + " 为加速界面启动生成的脚本编译缓存。"; }
                    else if (meta.DesktopAppId == 18) { act = "WebView2 桌面组件缓存"; purp = "桌面软件内置 WebView2 组件保存的网页与渲染缓存。"; }
                    else { act = mApp + " 缓存"; purp = mApp + " 保存的界面渲染、脚本或内置网页缓存。"; }
                    lck = (meta.DesktopAppId == 18 ? "WebView2 组件缓存" : (mApp + " 缓存")) + "（正在使用）";
                }
                break;
            case "TMP-THUMBCACHE": app = "Windows 资源管理器"; sApp = "资源管理器"; break;
            case "TMP-PKGCACHE":
                byte pkgId = meta.PkgDirId;
                if (pkgId == 0) {
                    if (AsciiFast.Contains(fileName, "npm-cache") || AsciiFast.Contains(fileName, "_cacache")) pkgId = 3;
                    else if (ext == ".whl") pkgId = 4;
                    else if (ext == ".nupkg" || AsciiFast.Contains(fileName, "nuget")) pkgId = 5;
                    else if (AsciiFast.Contains(fileName, "yarn")) pkgId = 6;
                    else if (AsciiFast.Contains(fileName, "pnpm")) pkgId = 7;
                }
                ApplyTableIdentity(PkgIdentities, pkgId, ref app, ref sApp, ref act, ref lck, ref purp);
                break;
            case "TMP-SHADERCACHE":
                ApplyTableIdentity(ShaderIdentities, meta.ShaderVendorId, ref app, ref sApp, ref act, ref lck, ref purp);
                break;
            case "TMP-SYSTEMP":
                app = "后台程序"; sApp = "程序"; lck = "系统临时文件（正在使用）";
                if (meta.TempDirId == 2) { act = "过期的安装或解压临时残留"; lck = "安装或解压临时文件（正在使用）"; purp = "软件安装、更新或解包完成后遗留的旧临时文件。"; }
                else if (meta.TempDirId >= 1 && (ext == ".log" || ext == ".etl")) { act = "过期的临时诊断日志"; lck = "临时诊断日志（正在使用）"; purp = "临时目录中超过冷却期未再写入的旧运行日志。"; }
                break;
            case "TMP-WER": app = "Windows 错误报告服务"; sApp = "错误报告服务"; lck = "Windows 错误报告（正在使用）"; break;
            case "TMP-CHATCACHE":
                int cid = meta.ChatCacheId == 0 && ext == ".wxapkg" ? 4 : meta.ChatCacheId;
                ApplyTableIdentity(ChatIdentities, cid, ref app, ref sApp, ref act, ref lck, ref purp);
                break;
            case "TMP-WINUPDATE": app = "Windows Update 服务"; sApp = "系统更新服务"; lck = "Windows 更新下载缓存（正在使用）"; break;
            case "TMP-CRASHDUMP": app = "调试或错误报告工具"; sApp = "程序"; break;
        }
    }
    private static bool TryApplyCacheRuleExplanation(ListRow r, ExpDirMeta meta, string fileName,
        string ext, Detail d, out bool skipUnknownProc) {
        skipUnknownProc = false;
        CacheRuleSpec spec = CacheRuleRegistry.Find(r.RuleId);
        if (spec == null) return false;
        string appName, shortApp, activeType, lockedType, customPurp;
        ResolveCacheAppIdentity(r, spec, meta, fileName, ext,
            out appName, out shortApp, out activeType, out lockedType, out customPurp);
        string effPurp = !string.IsNullOrEmpty(customPurp) ? customPurp : spec.ExplainPurpose;
        if (r.PolicyEligible) {
            bool hasEd = !string.IsNullOrEmpty(r.EvidenceDetail);
            Evidence ev1 = hasEd ? Strong(r.EvidenceDetail) : EvDedicatedCacheDir;
            SetDetail(d, activeType, effPurp, "专用缓存目录与内容结构校验", "可随主页「清理」一键清理",
                RiskLow, spec.ExplainRiskText, spec.ExplainSteps, ev1, hasEd ? EvDedicatedCacheDir : null);
            return true;
        }
        bool isOccupied = r.LockedCleanableCache || HasStr(r.Reason, "占用") || HasStr(r.DenyReason, "占用");
        bool isUnderCooldown = RowHas(r, "未满") && (RowHas(r, "小时") || HasStr(r.DenyReason, "24h")
            || HasStr(r.Reason, "24h") || HasStr(r.DenyReason, "48h") || HasStr(r.Reason, "48h"));
        bool outsideCacheRoot = HasStr(r.Reason, "不在其中") || HasStr(r.Reason, "不在指定的已知缓存根") || HasStr(r.Reason, "不在任何已知缓存根");
        if (isOccupied && !outsideCacheRoot) {
            skipUnknownProc = true;
            string[] steps;
            string summary = "正被运行中的" + shortApp + "占用 · 关闭后重扫可清";
            if (r.RuleId == "TMP-BROWSERCACHE") {
                string brLabel = (appName == "Google Chrome" || appName == "Microsoft Edge" || appName == "Mozilla Firefox")
                    ? (" " + appName + " 浏览器") : (appName == "对应浏览器" ? "对应浏览器" : (" " + appName));
                steps = S("关闭" + brLabel + "后点「重新扫描」，即可一并清理。", "浏览器运行期间自动跳过它是正常保护。");
            } else if (r.RuleId == "TMP-THUMBCACHE") steps = S("正被资源管理器使用，自动跳过不影响正常清理。", "无需手动强行删除。");
            else if (r.RuleId == "TMP-WINUPDATE") {
                summary = "正被系统更新服务使用 · 待更新完成后重扫";
                steps = S("系统更新服务正在使用此文件，待更新安装完成后再重新扫描。", "更新运行期间自动跳过它是正常保护。");
            } else steps = S("关闭正在运行的相关程序（" + appName + "）后点「重新扫描」，即可一并清理。", "程序运行期间自动跳过它是正常保护。");
            Evidence ev2 = (r.ContentVerified && !string.IsNullOrEmpty(r.EvidenceDetail))
                ? Strong(r.EvidenceDetail) : Med("路径与命名符合" + spec.RuleLabel + "规则");
            SetDetail(d, lockedType, effPurp, "缓存专用目录与运行占用状态", summary,
                RiskLow, "它是可再生的缓存，但所属软件正在运行并占用它。", steps, EvOccupiedCacheDir, ev2);
            return true;
        }
        if (isUnderCooldown) {
            bool isWu = r.RuleId == "TMP-WINUPDATE" || meta.HasSdDownload;
            ApplyStaticKb(d, isWu ? 3 : 4, null,
                Strong(isWu ? "位于系统更新下载目录，距最后修改未满 48 小时冷却保护期" : "位于用户临时目录，距最后修改时间尚处于冷却保护期内"));
            return true;
        }
        if (outsideCacheRoot) return false;
        if (HasStr(r.Reason, "文档或程序头") || HasStr(r.EvidenceDetail, "文档或程序头") || HasStr(r.Reason, "个人文档")
            || HasStr(r.EvidenceDetail, "个人文档") || HasStr(r.EvidenceDetail, "Office") || HasStr(r.EvidenceDetail, "PDF")) {
            ApplyStaticKb(d, 5, null, Strong(!string.IsNullOrEmpty(r.EvidenceDetail) ? r.EvidenceDetail : "文件头命中文档或程序保护特征"));
            return true;
        }
        bool verifiedEd = r.ContentVerified && !string.IsNullOrEmpty(r.EvidenceDetail);
        ApplyStaticKb(d, 6, activeType, verifiedEd ? Strong(r.EvidenceDetail) : EvPendingWhitelist);
        return true;
    }
    private static void ApplyHumanKnowledgeBase(ListRow r, ExpDirMeta meta, string dirName, string fileName,
        ExtInfo extInfo, ref string lazyFull, Detail d) {
        string ext = extInfo.Ext;
        byte grp = extInfo.Group;
        if (ext == ".sys" && AsciiFast.Equals(fileName, "hiberfil.sys"))
            ApplyStaticKb(d, 7, null, Strong("文件名为 Windows 休眠专用系统文件 hiberfil.sys"));
        else if (ext == ".sys" && (AsciiFast.Equals(fileName, "pagefile.sys") || AsciiFast.Equals(fileName, "swapfile.sys")))
            ApplyStaticKb(d, 8, null, Strong("文件名为 Windows 虚拟内存交换文件（" + fileName + "）"));
        else if (meta.WinKbKind >= 1 && meta.WinKbKind <= 5)
            ApplyKbRow(d, WinKbRows[meta.WinKbKind]);
        else if (meta.IsArchivePreview)
            ApplyStaticKb(d, 9, ext.Length > 0 ? " (" + ext + ")" : "", Strong("位于 7-Zip / WinRAR 等压缩软件临时预览目录"));
        else if (meta.EditorUserKind != 0 && ext == ".json") {
            string edName = meta.EditorUserKind == 2 ? "Cursor" : "VS Code";
            ApplyStaticKb(d, 17, edName, Strong("位于 " + edName + " 用户个人配置目录（User）"));
        } else if (meta.InWeChatMsgAttach && extInfo.IsWeChatImg)
            ApplyStaticKb(d, 18, null, Strong("路径符合微信接收附件目录（WeChat Files / FileStorage / MsgAttach）"), null, true);
        else if (meta.InChatDataDir || (meta.InChatReceivedDir && !ChatStorageLocator.IsChatDbFileNameFast(fileName))) {
            byte cf = meta.ChatSubFlags;
            int idx = (cf & ChatFlagWeChatPureSub) != 0 ? ((cf & ChatFlagSnsCache) != 0 ? 1 : 0)
                : (cf & ChatFlagQqRecv) != 0 ? 2 : (cf & ChatFlagWeChatFile) != 0 ? 3 : (cf & ChatFlagWxWorkFile) != 0 ? 4
                : (cf & ChatFlagWeChatVideo) != 0 ? 5
                : ((cf & ChatFlagWeChatImage) != 0 || ((cf & ChatFlagMsgAttachAny) != 0 && ext == ".dat")) ? 6
                : (extInfo.IsChatVideo || (AsciiFast.Contains(dirName, "video")
                    && MatchRx(68, @"[\\/](MsgVideo|Video)[\\/]", EnsureFullPath(ref lazyFull, dirName, fileName)))) ? 7 : 8;
            ApplyKbRow(d, ChatKbRows[idx]);
        } else if ((grp == ExtGrpNone || grp >= ExtGrpDoc)
            && ((fileName.Length >= 2 && fileName[0] == '~' && fileName[1] == '$') || r.RuleId == "REVIEW-OFFICEDRAFT"))
            ApplyStaticKb(d, 19, null, null, null, true);
        else if (grp == ExtGrpVmDisk) {
            bool isWsl = (meta.HasWslDockerInDir || AsciiFast.Contains(fileName, "wsl") || AsciiFast.Contains(fileName, "docker") || AsciiFast.Contains(fileName, "ext4"))
                && MatchRx(69, @"wsl|docker|ext4\.vhdx|canonical|distro", EnsureFullPath(ref lazyFull, dirName, fileName));
            ApplyStaticKb(d, isWsl ? 10 : 11, ext, isWsl ? Strong("扩展名为虚拟磁盘镜像格式（" + ext + "）") : extInfo.GroupMediumEvidence,
                isWsl ? Strong("路径命中 WSL 或 Docker 容器存储目录") : null);
        } else if (grp == ExtGrpExePkg) {
            if (meta.InInstalledProgDir) ApplyStaticKb(d, 12, ext, Strong("位于标准软件安装目录内"));
            else if (ext == ".msi" || ext == ".msix" || ext == ".appx" || meta.InUserDlDesktop
                || MatchRx(7, @"setup|install|installer|update|patch|_x64|_win64|安装包", fileName))
                ApplyStaticKb(d, 13, ext == ".msi" ? "软件安装程序包 (.msi)" : ("软件安装包或程序 (" + ext + ")"), EvInstallerMid, extInfo.GroupMediumEvidence);
            else ApplyStaticKb(d, 20, ext, null, null, true);
        } else if (grp == ExtGrpPartialDl || r.RuleId == "REVIEW-PARTIALDL") {
            ApplyStaticKb(d, 14, ext.Length > 0 ? ext : "分片", EvPartialDl);
        } else if (grp == ExtGrpLog) {
            ApplyStaticKb(d, ext == ".evtx" ? 15 : 16, ext, extInfo.GroupMediumEvidence);
        } else if (grp < ExtKbRows.Length && ExtKbRows[grp] != null) {
            string[] row = ExtKbRows[grp];
            string type = (grp == ExtGrpIsoImg && ext == ".iso") ? "光盘镜像 (.iso)"
                : ((grp == ExtGrpDoc && ext == ".pdf") ? "PDF 文档 (.pdf)" : row[2].Replace("{0}", ext));
            string basis = row[4].Replace("{0}", ext);
            char mode = row[0][0];
            if (mode == '0') SetCore(d, type, row[3], basis, row[5], row[1], row[6], S(row[7], row[8]));
            else {
                Evidence ev2 = mode == '2' ? (meta.InUserDlDesktop ? EvUserDlDesktop : null)
                    : (mode == '3' ? EvMediaIndep : (mode == '4' ? EvDesignIndep : null));
                SetDetail(d, type, row[3], basis, row[5], row[1], row[6], S(row[7], row[8]), extInfo.GroupMediumEvidence, ev2);
            }
        }
    }
}
