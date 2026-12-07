using System;
using System.Collections;
using System.Collections.Generic;

public static class CleanSelection {
    public static string Validate(Dictionary<string, object> msg, long session, out string[] rules) {
        rules = null;
        if (msg == null) return "清理分组无效。";
        object sid, kinds, confirmedObj;
        if (session <= 0 || !msg.TryGetValue("scanSessionId", out sid)
            || !(sid is int || sid is long) || Convert.ToInt64(sid) != session)
            return "扫描已变化，请重新打开清理清单。";
        if (!msg.TryGetValue("rules", out kinds) || !(kinds is IList))
            return "请选择要清理的分组。";
        int maxRules = CacheRuleRegistry.All.Length;
        IList rawList = (IList)kinds;
        List<string> distinct = new List<string>(rawList.Count);
        HashSet<string> seen, confirmedSet = null;
        if (rawList.Count == 0 || !TryParseCleanableSet(rawList, maxRules, distinct, out seen))
            return "清理分组无效。";
        if (msg.TryGetValue("confirmedRules", out confirmedObj) && confirmedObj != null) {
            IList confList = confirmedObj as IList;
            if (confList == null || !TryParseCleanableSet(confList, maxRules, null, out confirmedSet))
                return "清理分组无效。";
        }
        for (int i = 0; i < distinct.Count; i++) {
            CacheRuleSpec spec = CacheRuleRegistry.Find(distinct[i]);
            if (spec == null || !spec.RequiresSeparateConfirm || HasSeparateConfirmation(msg, confirmedSet, spec.Id)) continue;
            return !string.IsNullOrEmpty(spec.SeparateConfirmError)
                ? spec.SeparateConfirmError : ("请单独确认删除「" + spec.RuleLabel + "」的后果。");
        }
        rules = distinct.ToArray();
        return null;
    }
    private static bool TryParseCleanableSet(IList list, int maxCount, List<string> ordered, out HashSet<string> set) {
        set = null;
        if (list.Count > maxCount) return false;
        set = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 0; i < list.Count; i++) {
            string id = list[i] as string;
            if (string.IsNullOrEmpty(id) || !CacheRuleRegistry.IsCleanableRule(id) || !set.Add(id)) return false;
            if (ordered != null) ordered.Add(id);
        }
        return true;
    }
    private static bool HasSeparateConfirmation(Dictionary<string, object> msg, HashSet<string> confirmedSet, string ruleId) {
        if (confirmedSet != null && confirmedSet.Contains(ruleId)) return true;
        object confirmDumps;
        return ruleId == "TMP-CRASHDUMP" && msg.TryGetValue("confirmDumps", out confirmDumps)
            && (confirmDumps is bool) && (bool)confirmDumps;
    }
}
