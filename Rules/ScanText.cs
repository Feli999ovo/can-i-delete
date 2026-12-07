using System;
using System.Collections.Generic;

public static class ScanText {
    public const string DeletionDisabled = "真实删除已禁用", CandidateOnly = "候选 ≠ 已授权删除";
    private static readonly Dictionary<string, string> StaticRuleNames = new Dictionary<string, string>(StringComparer.Ordinal) {
        { "KEEP-SYSTEM", "系统目录" }, { "KEEP-LOCK", "锁定文件" }, { "KEEP-MSICACHE", "Windows Installer 维护缓存" },
        { "KEEP-CHATDB", "微信 / QQ 聊天记录数据库" }, { "USER-DOC", "用户文档或压缩包" }, { "USER-CONFIG", "用户配置或数据文件" },
        { "USER-SCRIPT", "可执行脚本或程序" }, { "REVIEW-INSTALLERLOG", "安装或升级日志" }, { "REVIEW-OFFICEDRAFT", "Office 临时草稿" },
        { "REVIEW-CHATTEMP", "聊天软件临时文件" }, { "REVIEW-PARTIALDL", "未完成的下载" }, { "REVIEW-VSCODEUPD", "编辑器更新包" },
        { "FALLBACK-UNKNOWN", "未匹配已知规则" }
    };
    public static bool CanShowExactTotal(ScanProgress p) { return p != null && p.HasKnownTotal; }
    public static string Count(int n, bool exact) { return exact ? n.ToString("N0") : "≥ " + n.ToString("N0"); }
    public static string StatCount(int n, bool exact) { return Count(n, exact); }
    public static string StatSub(long bytes, bool exact) { return (exact ? "项 · " : "项 · ≥ ") + FormatSize(bytes); }
    public static bool HintCarriesCounts(ScanSessionState state, ScanProgress p) {
        return state == ScanSessionState.Paused || (p != null && p.Resumable);
    }
    public static string StopReason(ScanProgress p) {
        if (p == null) return "";
        switch (p.Stop) {
            case ScanStopReason.Completed: return "本次枚举结束";
            case ScanStopReason.TopLevelBudget: return "已达条目预算（已发现 " + p.Discovered.ToString("N0") + " 项）";
            case ScanStopReason.AnalysisBudget: return "已达条目预算（已分析 " + p.Analyzed.ToString("N0") + " 项）";
            case ScanStopReason.TimeBudget: return "已达时间预算，已停止";
            case ScanStopReason.Cancelled: return "已被用户取消";
            case ScanStopReason.EnumerationFailed: return "目录枚举中断";
            case ScanStopReason.ParkTimeout: return "暂停已超时，枚举资源已释放；只能重新开始分析";
            case ScanStopReason.FatalError: return "内部错误，扫描中止";
            default: return "分析中";
        }
    }
    public static string Remainder(ScanProgress p) {
        if (p == null) return "";
        return p.Remainder == RemainderState.Exists ? "仍有未枚举项（数量未知）"
            : (p.Remainder == RemainderState.Unknown ? "剩余部分未知" : "没有剩余项目");
    }
    public static string Selection(int checkedCount, long checkedBytes, bool executionAllowed) {
        string s = "已选 " + checkedCount.ToString("N0") + " 项 · " + FormatSize(checkedBytes);
        return executionAllowed ? s : s + "（仅统计，不可执行删除）";
    }
    public static string EvidenceConclusion(bool contentVerified) {
        return contentVerified ? "结论强度：内容证据已校验通过。" : "结论强度：不足以给出“可以安全清理”的结论（证据缺失或未校验）。";
    }
    public static string SizeNote(bool sizeComplete) {
        return sizeComplete ? "" : "（体积为部分统计：含链接点、超出统计上限或预算受限；列表中以 ≥ 显示，未当作精确值）";
    }
    public static string Hint(ScanSessionState state, ScanProgress p, int displayed, string error) {
        if (state == ScanSessionState.Cancelling) return "·  正在停止…等待系统调用返回";
        if (state == ScanSessionState.Paused || (p != null && p.Resumable)) return PausedHint(p, displayed);
        if (state == ScanSessionState.Scanning)
            return "·  正在分析…已分析 " + (p == null ? "0" : p.Analyzed.ToString("N0")) + " 项 · 已显示 " + displayed.ToString("N0") + " 行 · 点「取消」可停止";
        if (p == null || (p.Stop == ScanStopReason.None && String.IsNullOrEmpty(error)))
            return "·  " + DeletionDisabled + "（只读分析版）";
        bool hasError = !String.IsNullOrEmpty(error);
        if (p.IsScanExhaustive && !hasError && p.RowsDropped == 0) {
            string done = "·  本次枚举结束 · 已分析 " + p.Analyzed.ToString("N0") + " 项";
            if (p.Failed > 0) done += "，其中 " + p.Failed.ToString("N0") + " 项分析失败";
            if (!p.EvidenceComplete) done += "；" + p.ContentUnverified.ToString("N0") + " 项内容证据未校验";
            return done + "（扫描当时状态，目录此后可能已变化） ·  " + DeletionDisabled;
        }
        string text = p.RowsDropped > 0
            ? "·  结果不完整（已交付 " + p.RowsDelivered.ToString("N0") + " 行，丢弃 " + p.RowsDropped.ToString("N0") + " 行）：" : "·  结果不完整：";
        text += StopReason(p) + "；" + Remainder(p);
        if (p.Failed > 0) text += "；" + p.Failed.ToString("N0") + " 项分析失败";
        if (!String.IsNullOrEmpty(p.ResumeBlocked)) text += "；" + p.ResumeBlocked;
        if (hasError) text += "；后台异常：" + error;
        return text + " ·  " + DeletionDisabled;
    }
    public static string AuxNote(params string[] parts) {
        string t = "";
        foreach (string raw in parts) {
            if (String.IsNullOrEmpty(raw)) continue;
            string s = raw.Trim();
            if (s.StartsWith("·", StringComparison.Ordinal)) s = s.Substring(1).Trim();
            if (s.Length > 0) t = t.Length > 0 ? (t + "    ·    " + s) : s;
        }
        return t;
    }
    private static void AppendSemi(ref string t, string s) { t = t.Length > 0 ? (t + "；" + s) : s; }
    public static string BudgetExhaustedNote(ScanProgress p) {
        if (p == null) return "";
        string t = p.HashBudgetExhausted ? "内容证据预算已用尽：部分项的内容校验未完成" : "";
        if (p.FileStatsLimit > 0 && p.FileStats >= p.FileStatsLimit) AppendSemi(ref t, "文件属性读取预算已用尽：体积只能是已知下界");
        if (p.DirVisitsLimit > 0 && p.DirVisits >= p.DirVisitsLimit) AppendSemi(ref t, "目录访问预算已用尽：目录体积只能是已知下界");
        if (p.SessionRowsLimit > 0 && p.Discovered >= p.SessionRowsLimit) AppendSemi(ref t, "全会话结果上限已用尽：无法再继续分析");
        return t;
    }
    public static string PausedHint(ScanProgress p, int displayed) {
        string t = "已达单轮预算·第 " + (p == null ? 1 : p.Rounds) + " 轮";
        if (p != null) t += " · 交付/显示 " + p.RowsDelivered + "/" + displayed;
        return t + " · " + Remainder(p) + " · 点「继续分析」（" + (p == null ? 60 : p.ParkSeconds) + " 秒内有效） · " + DeletionDisabled;
    }
    public static string Accounting(ScanProgress p, int displayed) {
        if (p == null || (p.RowsDropped == 0 && p.Rounds <= 1)) return "";
        return "对账：发现 " + p.Discovered + "/分析 " + p.Analyzed + "/交付 " + p.RowsDelivered + "/显示 " + displayed + "/丢弃 " + p.RowsDropped + "（共 " + p.Rounds + " 轮）";
    }
    public static string DisplayedNote(int delivered, int displayed) {
        return delivered == displayed ? "·  已显示 " + displayed.ToString("N0") + " 行（均为已就绪结果）"
            : "·  已交付 " + delivered.ToString("N0") + " 行，已显示 " + displayed.ToString("N0") + " 行";
    }
    public static string FilterNote(bool filtering, int displayed, int fetched) {
        return filtering ? ("·  当前显示 " + displayed.ToString("N0") + " / 已获取 " + fetched.ToString("N0") + " 行") : "";
    }
    public static string SortNote(bool sizeSorted, bool desc, bool hasIncomplete) {
        if (!sizeSorted) return "";
        string dir = desc ? "大→小" : "小→大";
        return hasIncomplete ? ("·  按已知大小排序（" + dir + "，不完整项为下界）") : ("·  按大小排序（" + dir + "）");
    }
    public static string CandidateNote(ScanProgress p) {
        return (p != null && !p.EvidenceComplete) ? (CandidateOnly + "（部分项目证据未完成，未计入候选）") : CandidateOnly;
    }
    public static string RuleLabel(string id) {
        if (string.IsNullOrEmpty(id)) return "";
        CacheRuleSpec spec = CacheRuleRegistry.Find(id);
        if (spec != null && !string.IsNullOrEmpty(spec.RuleLabel)) return spec.RuleLabel + "（技术标识 " + id + "）";
        string name;
        return StaticRuleNames.TryGetValue(id, out name) ? (name + "（技术标识 " + id + "）") : id;
    }
    public static string FormatSize(long bytes) {
        if (bytes <= 0) return "0 B";
        if (bytes >= 10737418L) return (bytes / 1073741824.0).ToString("0.00") + " GB";
        if (bytes >= 1048576L) return (bytes / 1048576.0).ToString("0.#") + " MB";
        return bytes >= 1024L ? ((bytes / 1024.0).ToString("0.#") + " KB") : (bytes + " B");
    }
}
