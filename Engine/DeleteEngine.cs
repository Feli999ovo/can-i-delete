using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Bin = IRecycleBin;
using ItemProg = System.Action<int, int, DeleteRequest, DeleteOutcome>;
using Kind = DeleteRefusalKind;
using Out = DeleteOutcome;
using Outs = System.Collections.Generic.List<DeleteOutcome>;
using Prog = System.Action<int, int>;
using Req = DeleteRequest;
using Reqs = System.Collections.Generic.IList<DeleteRequest>;
using SF = System.Environment.SpecialFolder;
using Stat = DeleteStatus;
public enum DeleteStatus {
    RecycledVerified, DeletedVerified, RefusedNotDispatched, FailedStillPresent,
    OutcomeUnknown, PendingReconciliation, NotExecutedDueToStop
}
public enum DeleteRefusalKind {
    None = 0, GateDisabled, NotEligibleAtScan, OutOfScope, ReparseAncestor, PathNotCanonical, Vanished, TypeChanged,
    ReparseTarget, NonEmptyDirectory, DirectoryRefused, IdentityUnreadable, IdentityChanged, WeakIdentityChanged,
    PolicyRecomputeDenied, RiskChanged, DirSizeIncomplete, VolumeNotSupported, NukeOnDelete, CapacityUnknown,
    CapacityInsufficient, LogUnwritable, SafetyStop
}
public enum DispatchState { NotDispatched, Unknown, Dispatched }
public sealed class DeleteRequest {
    public string Path = "", Risk = "";
    public bool WasDirectory, WasReadOnly, PolicyEligible;
    public long BytesAtScan;
    public DateTime LastWriteUtcAtScan;
    public FileIdentity IdAtScan;
}
public sealed class DeleteOutcome {
    public string Path = "", Detail = "", OpId = "";
    public DeleteStatus Status;
    public DeleteRefusalKind Kind = DeleteRefusalKind.None;
    public DispatchState Dispatch = DispatchState.NotDispatched;
    public bool WasDispatched { get { return Dispatch == DispatchState.Dispatched; } }
    public bool DispatchUncertain { get { return Dispatch == DispatchState.Unknown; } }
    public bool IsSuccess { get { return Status == Stat.RecycledVerified || Status == Stat.DeletedVerified; } }
    public bool NeedsUrgentReview { get { return Status == Stat.OutcomeUnknown || Status == Stat.PendingReconciliation; } }
}
public interface IRecycleBin {
    bool IsAvailable(string path, long bytes, bool sizeComplete, out string reason, out DeleteRefusalKind kind);
    RecycleEvidence SendFile(string path);
}
public static class DeleteEngine {
    public const bool BuildAllowsRealDeletion = false, BuildAllowsPermanentDelete = true;
    public static bool RealDeletionEnabled = BuildAllowsRealDeletion;
    public static bool ExecutionAllowed { get { return RealDeletionEnabled; } }
    public const string DisabledReason = "真实删除已在当前构建中被代码级禁用（P0 安全整改尚未通过验收）。";
    internal static void RequireGate() { if (!BuildAllowsRealDeletion) throw new InvalidOperationException(DisabledReason); }
    public static bool AllowsBackend(Bin b) { return b is PermanentDeleteBin ? BuildAllowsPermanentDelete : ExecutionAllowed; }
    private sealed class PreparedRoot { public string Norm, Canon; public bool IsReparse; }
    private sealed class ParentInfo { public string Root = "", LongDir = ""; public bool HasReparse; }
    private sealed class BatchCtx {
        public PreparedRoot[] Roots;
        public ConcurrentDictionary<string, ParentInfo> ParentCache;
        public bool IsPermBatch;
        public DateTime NowUtc;
        public Bin Bin;
        public string LogPath, BatchId;
        public DeleteLog.WriterSession Log;
    }
    public static Outs Execute(Reqs r, string root, Bin b, string l) { return Execute(r, root, b, l, null, null, null); }
    public static Outs Execute(Reqs r, string root, Bin b, string l, Prog p, Func<bool> s) {
        return Execute(r, root, b, l, p, null, s);
    }
    public static Outs Execute(Reqs r, string root, Bin b, string l, Prog p, ItemProg ip, Func<bool> s) {
        return Execute(r, root == null ? new string[0] : new string[] { root }, b, l, p, ip, s);
    }
    public static Outs Execute(Reqs r, IList<string> roots, Bin b, string l) { return Execute(r, roots, b, l, null, null, null); }
    public static Outs Execute(Reqs r, IList<string> roots, Bin b, string l, Prog p, Func<bool> s) {
        return Execute(r, roots, b, l, p, null, s);
    }
    public static Outs Execute(Reqs requests, IList<string> scanRoots, Bin bin,
        string logPath, Prog progress, ItemProg itemProg, Func<bool> stopReq) {
        if (requests == null || requests.Count == 0) return new List<Out>();
        int total = requests.Count;
        List<Out> results = new List<Out>(total);
        CacheRuleRegistry.EnsureHighConcurrencyThreadPool();
        CacheRuleRegistry.RefreshRootsCache();
        string batchId = DeleteLog.NewOpId(), logErr;
        using (DeleteLog.WriterSession logSession = DeleteLog.OpenSession(logPath, out logErr)) {
            if (logSession == null) {
                for (int i = 0; i < total; i++)
                    results.Add(NoDispatch(requests[i], Kind.LogUnwritable, "审计日志不可写，已拒绝派发任何删除操作（" + logErr + "）。未执行任何操作。"));
                string why;
                for (int i = 0; total <= 64 && i < results.Count; i++)
                    DeleteLog.WriteOutcome(logPath, results[i].OpId, batchId, results[i], out why);
                return results;
            }
            BatchCtx ctx = new BatchCtx {
                Roots = PrepareRoots(scanRoots, false),
                ParentCache = new ConcurrentDictionary<string, ParentInfo>(StringComparer.OrdinalIgnoreCase),
                IsPermBatch = (bin is PermanentDeleteBin) && BuildAllowsPermanentDelete, NowUtc = DateTime.UtcNow,
                Bin = bin, LogPath = logPath, BatchId = batchId, Log = logSession
            };
            if (ctx.IsPermBatch) PrewarmBatchDirectories(requests, ctx);
            if (ctx.IsPermBatch && total >= 8) return ExecuteParallelWaves(requests, ctx, progress, itemProg, stopReq);
            bool stopped = false; string stopWhy = "";
            for (int i = 0; i < total; i++) {
                Req r = requests[i];
                if (progress != null) progress(i, total);
                if (!stopped && stopReq != null && stopReq()) { stopped = true; stopWhy = "用户停止"; }
                if (stopped) { results.Add(StoppedOutcome(r, stopWhy, ctx)); continue; }
                if (itemProg != null) itemProg(i, total, r, null);
                string trig; Out o = ExecuteItemCore(r, ctx, out trig);
                results.Add(o);
                if (trig != null) { stopped = true; stopWhy = trig; }
                if (itemProg != null) itemProg(i + 1, total, r, o);
            }
        }
        return results;
    }
    private static Out StoppedOutcome(Req r, string stopWhy, BatchCtx ctx) {
        Out q = NoDispatch(r, Kind.SafetyStop,
            stopWhy == "用户停止" ? "已按要求停止，本项未执行。" : "上一项结果不明，已停止后续危险操作（" + stopWhy + "）。本项未执行。");
        q.Status = Stat.NotExecutedDueToStop; string w; ctx.Log.WriteOutcome(q.OpId, ctx.BatchId, q, out w); return q;
    }
    private static Out UnknownEx(Req r, string opId, bool intent, Exception ex, string pfx) {
        DispatchState ds = intent ? DispatchState.Unknown : DispatchState.NotDispatched;
        string det = pfx + "过程中出现未预期异常（" + ex.GetType().Name + "），无法确认目标状态，请立即检查回收站与原位置。";
        return new Out { Path = r == null ? "" : r.Path, OpId = opId, Status = Stat.OutcomeUnknown, Dispatch = ds, Detail = det };
    }
    private static Out ExecuteItemCore(Req r, BatchCtx ctx, out string stopTrigger) {
        stopTrigger = null; string opId = DeleteLog.NewOpId(), logWhy; bool intent = false; Out o;
        try { o = VerifyAndDeleteItem(r, ctx, opId, ref intent); }
        catch (Exception ex) { o = UnknownEx(r, opId, intent, ex, "执行"); }
        if (!ctx.Log.WriteOutcome(o.OpId, ctx.BatchId, o, out logWhy)) {
            stopTrigger = "审计日志写入失败（" + logWhy + "）";
            if (o.Detail.IndexOf("审计日志", StringComparison.Ordinal) < 0) o.Detail += "（注意：本项结果未能写入审计日志）";
        } else if (o.NeedsUrgentReview) stopTrigger = o.Detail;
        return o;
    }
    private static List<Out> ExecuteParallelWaves(IList<Req> requests, BatchCtx ctx,
        Prog progress, ItemProg itemProg, Func<bool> stopReq) {
        int total = requests.Count, warmGen, doneCounter = 0;
        Out[] outArr = new Out[total];
        CacheRuleRegistry.DiscoverExistingRootsCached(out warmGen);
        int maxDeg = Math.Min(32, Math.Max(Environment.ProcessorCount * 2, 24));
        ParallelOptions pOpts = new ParallelOptions { MaxDegreeOfParallelism = maxDeg };
        object abortLock = new object(); bool stopped = false; string stopWhy = "";
        for (int waveStart = 0; !stopped && waveStart < total; waveStart += 2048) {
            if (stopReq != null && stopReq()) { stopped = true; stopWhy = "用户停止"; break; }
            int waveEnd = Math.Min(total, waveStart + 2048), waveCursor = waveStart - 1;
            Parallel.For(0, Math.Min(maxDeg, waveEnd - waveStart), pOpts, delegate(int w) {
                for (int idx; (idx = Interlocked.Increment(ref waveCursor)) < waveEnd;) {
                    if (Volatile.Read(ref stopped) || (stopReq != null && stopReq())) {
                        lock (abortLock) { if (!stopped) { stopped = true; stopWhy = "用户停止"; } }
                        break;
                    }
                    Req r = requests[idx]; string trig;
                    Out o = outArr[idx] = ExecuteItemCore(r, ctx, out trig);
                    if (trig != null) lock (abortLock) { if (!stopped) { stopped = true; stopWhy = trig; } }
                    int cur = Interlocked.Increment(ref doneCounter);
                    if (cur < total && progress != null) progress(cur, total);
                    if (cur < total && itemProg != null) itemProg(cur, total, r, o);
                }
            });
        }
        for (int i = 0; i < total; i++) {
            if (outArr[i] != null) continue;
            if (progress != null) progress(i, total);
            outArr[i] = StoppedOutcome(requests[i], stopWhy, ctx);
        }
        int last = total - 1;
        if (progress != null) progress(last, total);
        if (itemProg != null && outArr[last].Status != Stat.NotExecutedDueToStop)
            itemProg(total, total, requests[last], outArr[last]);
        return new Outs(outArr);
    }
    private static PreparedRoot[] PrepareRoots(IList<string> rawRoots, bool skipReparseChain) {
        List<PreparedRoot> list = new List<PreparedRoot>();
        HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; rawRoots != null && i < rawRoots.Count; i++) {
            string norm = ScanSessionHost.NormalizeScanRoot(rawRoots[i]);
            string canon = norm.Length > 0 ? PathGuard.Canonical(norm) : "";
            if (canon.Length == 0 || !seen.Add(norm)) continue;
            if (skipReparseChain && (!PathGuard.IsLocalDrivePath(norm) || PathGuard.HasAnyReparseComponent(norm))) continue;
            list.Add(new PreparedRoot { Norm = norm, Canon = canon, IsReparse = PathGuard.IsReparsePoint(norm) });
        }
        list.Sort(delegate(PreparedRoot a, PreparedRoot b) { return b.Norm.Length.CompareTo(a.Norm.Length); });
        return list.ToArray();
    }
    private static PreparedRoot MatchRoot(PreparedRoot[] roots, string target, string canonTarget, bool forbidEquals) {
        for (int i = 0; roots != null && canonTarget.Length > 0 && i < roots.Length; i++)
            if (PathGuard.IsInside(roots[i].Norm, target)
                && (!forbidEquals || !String.Equals(roots[i].Canon, canonTarget, StringComparison.OrdinalIgnoreCase)))
                return roots[i];
        return null;
    }
    private static ParentInfo GetOrBuildParentInfo(BatchCtx ctx, string parentDir) {
        ParentInfo pInfo;
        if (!ctx.ParentCache.TryGetValue(parentDir, out pInfo)) {
            pInfo = new ParentInfo();
            PreparedRoot mr = MatchRoot(ctx.Roots, parentDir, parentDir, false);
            if (mr != null) {
                pInfo.Root = mr.Norm; string longDir;
                if (mr.IsReparse || PathGuard.HasReparseAncestor(mr.Norm, parentDir)
                    || PathGuard.HasAnyReparseComponent(parentDir)) pInfo.HasReparse = true;
                else if (PathGuard.TryGetLongCanonicalPath(parentDir, out longDir) && longDir.Length > 0)
                    pInfo.LongDir = longDir.TrimEnd('\\');
            }
            if (ctx.ParentCache.Count < 65536) ctx.ParentCache[parentDir] = pInfo;
        }
        return pInfo;
    }
    private static void PrewarmBatchDirectories(IList<Req> requests, BatchCtx ctx) {
        string lastDir = null;
        for (int i = 0; i < requests.Count; i++) {
            Req r = requests[i];
            if (r == null || r.WasDirectory || !r.PolicyEligible || string.IsNullOrEmpty(r.Path)) continue;
            string p = PathGuard.CanonicalFast(r.Path);
            int sep = p.Length > 3 ? p.LastIndexOf('\\') : -1;
            if (sep <= 2 || (lastDir != null && lastDir.Length == sep
                && string.Compare(p, 0, lastDir, 0, sep, StringComparison.OrdinalIgnoreCase) == 0)) continue;
            string dir = lastDir = p.Substring(0, sep);
            if (!ctx.ParentCache.ContainsKey(dir)) {
                ParentInfo pInfo = GetOrBuildParentInfo(ctx, dir);
                if (!pInfo.HasReparse && pInfo.Root.Length > 0) ContentVerifier.PrewarmPoolForBatchDir(dir);
            }
        }
    }
    private static Out VerifyAndDeleteItem(Req r, BatchCtx ctx, string opId, ref bool intentWritten) {
        if (ctx.IsPermBatch && r != null && r.PolicyEligible && !r.WasDirectory && !string.IsNullOrEmpty(r.Path)) {
            string target = PathGuard.CanonicalFast(r.Path);
            int sep = (target.Length > 3 && PathGuard.IsLocalDrivePath(target)) ? target.LastIndexOf('\\') : -1;
            if (sep > 2 && sep + 1 < target.Length) {
                string leaf = target.Substring(sep + 1);
                ParentInfo p = GetOrBuildParentInfo(ctx, target.Substring(0, sep));
                if (p.Root.Length > 0 && !p.HasReparse && p.LongDir.Length > 0 && leaf.IndexOf('~') < 0) {
                    string exp = (p.LongDir.Length == 3 && p.LongDir[2] == '\\')
                        ? (p.LongDir + leaf) : (p.LongDir + "\\" + leaf);
                    Out fast;
                    if (PermanentDeleteBin.TryFastVerifyAndDelete(r, target, leaf, exp, ctx.NowUtc,
                        ctx.BatchId, opId, ctx.Log, ref intentWritten, out fast)) return fast;
                }
            }
        }
        return VerifyAndDispatch(r, null, false, ctx, null, ctx.LogPath, ctx.BatchId, opId, ref intentWritten);
    }
    public static Out ExecuteSingleRecycle(Req req, IList<string> allowedRoots, Bin bin, string logPath) {
        string batchId = DeleteLog.NewOpId(), logWhy;
        if (!DeleteLog.EnsureWritable(logPath, out logWhy)) {
            Out refused = NoDispatch(req, Kind.LogUnwritable, "审计日志不可写，已拒绝派发单文件移入回收站操作（" + logWhy + "）。未执行任何操作。");
            string ignored; DeleteLog.WriteOutcome(logPath, refused.OpId, batchId, refused, out ignored); return refused;
        }
        string opId = DeleteLog.NewOpId(), w2; bool intent = false; Out o;
        try { o = VerifyAndDispatch(req, allowedRoots, true, null, bin, logPath, batchId, opId, ref intent); }
        catch (Exception ex) { o = UnknownEx(req, opId, intent, ex, "单文件移入回收站"); }
        if (!DeleteLog.WriteOutcome(logPath, o.OpId, batchId, o, out w2) && o.Detail.IndexOf("审计日志", StringComparison.Ordinal) < 0)
            o.Detail += "（注意：本项结果未能写入审计日志：" + w2 + "）";
        return o;
    }
    private static Out VerifyAndDispatch(Req r, IList<string> rawRoots, bool single,
        BatchCtx ctx, Bin customBin, string logPath, string batchId, string opId, ref bool intentWritten) {
        if (r == null) return NoDispatch(null, opId, Kind.NotEligibleAtScan, single ? "单文件回收请求为空，拒绝处理" : "删除请求为空，拒绝处理");
        if (single) {
            if (r.WasDirectory) return NoDispatch(r, opId, Kind.DirectoryRefused, "目录不允许移入回收站（仅支持单个普通文件）");
            if (r.Risk == EvidenceRules.RiskKeep) return NoDispatch(r, opId, Kind.NotEligibleAtScan, "受保护的系统或关键文件（保留类）不允许移入回收站");
            if (String.IsNullOrEmpty(r.Path)) return NoDispatch(r, opId, Kind.PathNotCanonical, "目标路径为空，拒绝处理");
            if (rawRoots == null || rawRoots.Count == 0) return NoDispatch(r, opId, Kind.OutOfScope, "未指定有效的扫描根目录范围，拒绝移入回收站");
        } else {
            if (!AllowsBackend(ctx.Bin)) return NoDispatch(r, opId, Kind.GateDisabled, DisabledReason);
            if (!r.PolicyEligible) return NoDispatch(r, opId, Kind.NotEligibleAtScan, "该项目未通过删除授权（分级：" + r.Risk + "）");
        }
        string target = PathGuard.Canonical(r.Path);
        if (target.Length == 0 || !Path.IsPathRooted(target) || !PathGuard.IsLocalDrivePath(target))
            return NoDispatch(r, opId, Kind.PathNotCanonical, "无法规范化目标路径或非本地磁盘路径，拒绝处理");
        if (single && IsDriveRoot(target)) return NoDispatch(r, opId, Kind.DirectoryRefused, "磁盘根目录不允许移入回收站");
        string sfx = single ? "，拒绝移入回收站" : "";
        PreparedRoot mr = MatchRoot(single ? PrepareRoots(rawRoots, false) : ctx.Roots, target, target, single);
        if (mr == null) return NoDispatch(r, opId, Kind.OutOfScope, single ? "目标位于本次扫描范围之外，拒绝移入回收站" : "目标位于扫描根目录之外");
        if (mr.IsReparse || PathGuard.IsReparsePoint(mr.Norm))
            return NoDispatch(r, opId, Kind.ReparseAncestor, "扫描根目录自身为符号链接或重解析点" + (single ? sfx : "，拒绝处理"));
        if (PathGuard.HasReparseAncestor(mr.Norm, target)) return NoDispatch(r, opId, Kind.ReparseAncestor, "目标的上级路径中含有符号链接 / 目录联接点 / 卷挂载点" + sfx);
        string parentDir = null; try { parentDir = Path.GetDirectoryName(target); } catch { }
        if (!String.IsNullOrEmpty(parentDir) && PathGuard.HasAnyReparseComponent(parentDir))
            return NoDispatch(r, opId, Kind.ReparseAncestor, "目标从卷根起的上级路径中含有符号链接 / 目录联接点 / 卷挂载点" + sfx);
        bool existsFile = File.Exists(target), existsDir = Directory.Exists(target);
        if (!existsFile && !existsDir) return NoDispatch(r, opId, Kind.Vanished, single ? "目标文件已不存在，未执行任何操作" : "目标已不存在，未执行任何删除");
        if (single ? (existsDir || !existsFile) : (existsDir != r.WasDirectory))
            return NoDispatch(r, opId, Kind.TypeChanged,
                single ? "目标当前不是普通文件，拒绝移入回收站" : ("目标类型已改变（扫描时是" + (r.WasDirectory ? "目录" : "文件") + "）"));
        if (PathGuard.IsReparsePoint(target)) return NoDispatch(r, opId, Kind.ReparseTarget, single ? "目标是符号链接或重解析点，拒绝移入回收站" : "目标是符号链接 / 目录联接点，拒绝处理");
        if (PathGuard.HasAnyReparseComponent(target)) return NoDispatch(r, opId, Kind.ReparseAncestor, single ? "目标路径链存在重解析点，拒绝移入回收站" : "目标路径链含有符号链接 / 目录联接点，拒绝处理");
        FileIdentity nowId; string expectedLong = "", why;
        if (single) {
            if (!PermanentDeleteBin.VerifySingleFileHandle(target, out nowId, out expectedLong, out why)) {
                bool link = why.IndexOf("硬链接", StringComparison.Ordinal) >= 0;
                bool rep = why.IndexOf("重解析点", StringComparison.Ordinal) >= 0 || why.IndexOf("路径不一致", StringComparison.Ordinal) >= 0;
                Kind hk = link ? Kind.PolicyRecomputeDenied : (rep ? Kind.ReparseAncestor : Kind.IdentityUnreadable);
                return NoDispatch(r, opId, hk, hk == Kind.IdentityUnreadable ? ("无法核验目标文件句柄身份（" + why + "），拒绝处理") : why);
            }
        } else {
            if (existsDir && !DirScan.IsEmptyDirectory(target)) return NoDispatch(r, opId, Kind.NonEmptyDirectory, "非空目录禁止递归删除（当前版本未逐项核验目录内容）");
            nowId = FileIdentityProbe.Capture(target);
            if (!nowId.Ok || !r.IdAtScan.Ok) return NoDispatch(r, opId, Kind.IdentityUnreadable, !nowId.Ok ? "无法取得目标的文件标识，拒绝处理" : "扫描时未记录目标的文件标识，拒绝处理");
        }
        if (r.IdAtScan.Ok && !nowId.SameAs(r.IdAtScan))
            return NoDispatch(r, opId, Kind.IdentityChanged, "目标已被替换（文件标识 " + r.IdAtScan + " → " + nowId + "），已中止");
        long liveBytes = 0, checkBytes; DateTime liveWrite = DateTime.MinValue;
        string weak = (single && (r.BytesAtScan < 0 || r.LastWriteUtcAtScan == DateTime.MinValue))
            ? "扫描快照无效" : WeakIdentityChanged(r, target, existsDir, existsFile, out liveBytes, out liveWrite);
        if (weak.Length > 0)
            return NoDispatch(r, opId, Kind.WeakIdentityChanged, single ? ("扫描后目标文件" + weak + "已发生变化，已中止") : ("扫描后目标已发生变化（" + weak + "），已中止"));
        Bin bin; Req intentReq; string ruleId = ""; bool sizeComplete = true;
        int days = existsFile ? Math.Max(0, (int)(DateTime.UtcNow - liveWrite).TotalDays) : 0;
        if (single) {
            Evidence liveRule = EvidenceRules.Evaluate(Path.GetFileName(target), target, days);
            string rid = liveRule == null ? "" : (liveRule.RuleId ?? "");
            bool isKeep = liveRule != null && (liveRule.Risk == EvidenceRules.RiskKeep
                || rid.StartsWith("KEEP-", StringComparison.OrdinalIgnoreCase));
            if (isKeep)
                return NoDispatch(r, opId, Kind.PolicyRecomputeDenied, "受保护的系统或关键文件（" + liveRule.RuleId + "：" + liveRule.Reason + "）不允许移入回收站");
            LockState ls = LockProbe.Probe(target);
            if (ls != LockState.Free)
                return NoDispatch(r, opId, Kind.PolicyRecomputeDenied, ls == LockState.Occupied ? "该文件正被其他程序占用，无法移入回收站" : "无法确认该文件是否正被使用，拒绝移入回收站");
            if (customBin is PermanentDeleteBin) return NoDispatch(r, opId, Kind.GateDisabled, "单文件回收入口严禁使用永久删除后端");
            bin = customBin ?? WindowsRecycleBin.CreateForSingleFile(expectedLong, nowId);
            intentReq = r.IdAtScan.Ok ? r : new Req {
                Path = r.Path, BytesAtScan = r.BytesAtScan, LastWriteUtcAtScan = r.LastWriteUtcAtScan,
                WasReadOnly = r.WasReadOnly, PolicyEligible = r.PolicyEligible, Risk = r.Risk, IdAtScan = nowId
            };
            checkBytes = liveBytes;
        } else {
            ScanItem live = new ScanItem { Path = target, Name = Path.GetFileName(target), IsDirectory = existsDir };
            if (existsDir) {
                bool comp; live.Bytes = DirScan.SizeBounded(target, out comp);
                live.SizeComplete = comp; live.HasChildren = !DirScan.IsEmptyDirectory(target);
            } else if (existsFile) { live.Bytes = liveBytes; live.LastWriteUtc = liveWrite; live.Days = days; }
            if (!live.SizeComplete) return NoDispatch(r, opId, Kind.DirSizeIncomplete, "目标体积不完整（只得到已知下界），无法可靠判断回收站容量，已中止");
            Evidence fresh = SafetyPolicy.Decide(live, existsDir ? LockState.Free : LockProbe.Probe(target));
            if (!fresh.PolicyEligible)
                return NoDispatch(r, opId, existsDir ? Kind.DirectoryRefused : Kind.PolicyRecomputeDenied, "执行层重新判定未通过授权：" + fresh.DenyReason);
            if (fresh.Risk != r.Risk) return NoDispatch(r, opId, Kind.RiskChanged, "执行层重新判定的类别与扫描时不一致（" + r.Risk + " → " + fresh.Risk + "），已中止");
            bin = ctx.Bin; intentReq = r; checkBytes = live.Bytes; sizeComplete = live.SizeComplete; ruleId = fresh.RuleId;
        }
        string availWhy, intentWhy; DeleteRefusalKind ck;
        if (!bin.IsAvailable(target, checkBytes, sizeComplete, out availWhy, out ck))
            return NoDispatch(r, opId, ck == Kind.None ? Kind.CapacityUnknown : ck,
                (single ? "系统回收站预检未通过（为避免直接永久删除已拒绝操作）：" : "回收站预检未通过（容量判断是必要条件，不等于保证能回收）：") + availWhy);
        bool ok = (ctx != null && ctx.Log != null)
            ? ctx.Log.WriteIntent(opId, batchId, intentReq, target, out intentWhy)
            : DeleteLog.WriteIntent(logPath, opId, batchId, intentReq, target, out intentWhy);
        if (!ok) return NoDispatch(r, opId, Kind.LogUnwritable, "审计日志写入 intent 失败，已拒绝派发操作（" + intentWhy + "）。未执行任何操作。");
        intentWritten = true;
        if (bin is PermanentDeleteBin) {
            Func<Stream, string> vf = delegate(Stream st) { return ContentVerifier.VerifyOpenStream(ruleId, target, st); };
            string refused = existsDir ? "目录不做永久删除" : PermanentDeleteBin.DeleteVerified(
                target, nowId, r.BytesAtScan, r.LastWriteUtcAtScan, vf);
            return PermanentDeleteBin.BuildPermanentOutcome(r.Path, opId, target, nowId, refused, true);
        }
        RecycleEvidence rev = null; string err = "";
        try { rev = bin.SendFile(target); } catch (Exception ex) { err = ex.GetType().Name + "：" + ex.Message; }
        bool still = File.Exists(target) || Directory.Exists(target), same = false;
        if (still) { FileIdentity after = FileIdentityProbe.Capture(target); same = after.Ok && nowId.Ok && after.SameAs(nowId); }
        return new Out {
            Path = r.Path, OpId = opId, Dispatch = DispatchState.Dispatched,
            Status = WindowsRecycleBin.Classify(rev, still, same),
            Detail = (err.Length > 0 ? ("派发时抛出异常（" + err + "）。") : "") + WindowsRecycleBin.Describe(rev, still, same)
        };
    }
    private static Out NoDispatch(Req r, Kind k, string d) { return NoDispatch(r, DeleteLog.NewOpId(), k, d); }
    internal static Out NoDispatch(Req r, string opId, Kind k, string det) {
        string id = String.IsNullOrEmpty(opId) ? DeleteLog.NewOpId() : opId;
        return new Out { Path = r == null ? "" : r.Path, OpId = id, Status = Stat.RefusedNotDispatched, Kind = k, Detail = det };
    }
    private static Out PendingRow(string opId, string path, string detail) {
        return new Out {
            OpId = opId, Path = path, Status = Stat.PendingReconciliation, Dispatch = DispatchState.Unknown, Detail = detail
        };
    }
    public static List<Out> Reconcile(string logPath) {
        List<Out> list = new List<Out>();
        List<KeyValuePair<string, string>> pending; string err;
        if (!DeleteLog.TryPendingOps(logPath, out pending, out err)) {
            string msg = "审计日志不可读：" + (String.IsNullOrEmpty(err) ? "未知错误" : err);
            list.Add(PendingRow("audit-log-unreadable", logPath ?? "", msg)); return list;
        }
        for (int i = 0; pending != null && i < pending.Count; i++)
            list.Add(PendingRow(pending[i].Key, pending[i].Value,
                "上次运行留下了未完成记录（有 intent 无 outcome）：**无法确定该操作是否真的派发过**，也无法确定目标是否已被回收站收走 —— 请人工核实。本程序不会自动重试。"));
        return list;
    }
    private static string WeakIdentityChanged(Req r, string path, bool isDir, bool isFile, out long bytes, out DateTime wt) {
        bytes = 0; wt = DateTime.MinValue;
        try {
            if (isDir) {
                wt = new DirectoryInfo(path).LastWriteTimeUtc;
                return Math.Abs((wt - r.LastWriteUtcAtScan).TotalSeconds) > 2 ? "目录修改时间" : "";
            }
            if (!isFile) return "";
            FileInfo fi = new FileInfo(path);
            if (!fi.Exists || (fi.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) return "属性状态";
            bytes = fi.Length; wt = fi.LastWriteTimeUtc;
            if (bytes != r.BytesAtScan) return "文件大小";
            if (Math.Abs((wt - r.LastWriteUtcAtScan).TotalSeconds) > 2) return "修改时间";
            return (((fi.Attributes & FileAttributes.ReadOnly) != 0) != r.WasReadOnly) ? "只读属性" : "";
        } catch { return "无法读取目标身份"; }
    }
    public static int PruneEmptyParentDirs(IEnumerable<string> deletedFilePaths, string[] stopRoots) {
        if (deletedFilePaths == null || stopRoots == null || stopRoots.Length == 0) return 0;
        PreparedRoot[] cleanRoots = PrepareRoots(stopRoots, true);
        if (cleanRoots.Length == 0) return 0;
        HashSet<string> never = BuildNeverPruneDirSet(cleanRoots);
        Dictionary<string, string> candRoot = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string lastParent = null;
        foreach (string rawFile in deletedFilePaths) {
            if (String.IsNullOrEmpty(rawFile)) continue;
            string cf = PathGuard.CanonicalFast(rawFile);
            if (cf.Length == 0) cf = ScanSessionHost.NormalizeScanRoot(rawFile);
            if (cf.Length == 0 || IsDriveRoot(cf) || !PathGuard.IsLocalDrivePath(cf)) continue;
            string cur = SafeGetParentDir(cf);
            if (cur.Length == 0 || (lastParent != null && String.Equals(cur, lastParent, StringComparison.OrdinalIgnoreCase)))
                continue;
            lastParent = cur;
            PreparedRoot mr = MatchRoot(cleanRoots, cf, PathGuard.Canonical(cf), true);
            while (mr != null && cur.Length > 0 && !IsDriveRoot(cur) && !never.Contains(cur)
                   && !String.Equals(cur, mr.Norm, StringComparison.OrdinalIgnoreCase)
                   && PathGuard.IsInside(mr.Norm, cur) && !candRoot.ContainsKey(cur)) {
                candRoot[cur] = mr.Norm; cur = SafeGetParentDir(cur);
            }
        }
        if (candRoot.Count == 0) return 0;
        List<string> cands = new List<string>(candRoot.Keys);
        cands.Sort(delegate(string a, string b) {
            int c = b.Length.CompareTo(a.Length); return c != 0 ? c : String.Compare(a, b, StringComparison.OrdinalIgnoreCase);
        });
        int pruned = 0;
        for (int i = 0; i < cands.Count; i++) {
            string d = cands[i], root = candRoot[d];
            if (Directory.Exists(d) && !PathGuard.IsReparsePoint(d) && !PathGuard.HasReparseAncestor(root, d)
                && !PathGuard.HasAnyReparseComponent(d) && PermanentDeleteBin.TryDeleteEmptyDirVerified(d)) pruned++;
        }
        return pruned;
    }
    private static string TryFolder(SF f) { try { return Environment.GetFolderPath(f); } catch { return ""; } }
    private static void AddProtected(HashSet<string> s, params string[] raws) {
        for (int i = 0; raws != null && i < raws.Length; i++) {
            string n = ScanSessionHost.NormalizeScanRoot(raws[i]);
            if (n.Length > 0) s.Add(n);
        }
    }
    private static HashSet<string> BuildNeverPruneDirSet(PreparedRoot[] stopRoots) {
        HashSet<string> set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < stopRoots.Length; i++) set.Add(stopRoots[i].Norm);
        try { AddProtected(set, Path.GetTempPath()); } catch { }
        SF[] sf = { SF.LocalApplicationData, SF.Windows, SF.ProgramFiles, SF.ProgramFilesX86, SF.System,
            SF.ApplicationData, SF.UserProfile, SF.CommonApplicationData, SF.MyDocuments, SF.Desktop };
        for (int i = 0; i < sf.Length; i++) AddProtected(set, TryFolder(sf[i]));
        string loc = TryFolder(SF.LocalApplicationData), win = TryFolder(SF.Windows);
        if (loc.Length > 0) AddProtected(set, Path.Combine(loc, "Temp"));
        if (win.Length > 0) {
            AddProtected(set, Path.Combine(win, "Temp"), Path.Combine(win, "SoftwareDistribution"),
                Path.Combine(win, "SoftwareDistribution", "Download"));
            string drv = Path.GetPathRoot(win); if (!String.IsNullOrEmpty(drv)) AddProtected(set, Path.Combine(drv, "Users"));
        }
        try { AddProtected(set, Environment.SystemDirectory); } catch { }
        try { AddProtected(set, AppDataPaths.Root); } catch { }
        try { AddProtected(set, CacheRoots.ScanDirectories()); } catch { }
        return set;
    }
    private static bool IsDriveRoot(string p) {
        if (String.IsNullOrEmpty(p) || (p.Length <= 3 && p.Length >= 2 && p[1] == ':')) return true;
        try {
            string r = Path.GetPathRoot(p);
            return String.IsNullOrEmpty(r) || String.Equals(p.TrimEnd('\\', '/') + "\\", r, StringComparison.OrdinalIgnoreCase);
        } catch { return true; }
    }
    private static string SafeGetParentDir(string normPath) {
        if (String.IsNullOrEmpty(normPath) || IsDriveRoot(normPath)) return "";
        try { return ScanSessionHost.NormalizeScanRoot(Path.GetDirectoryName(normPath)); } catch { return ""; }
    }
    public static string DefaultLogPath() { return AppDataPaths.DeleteLog; }
}
