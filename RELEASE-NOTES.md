# 按平（can-i-delete）`v1.1.0` 极速精简版发布说明

- **版本号**：`v1.1.0`（PE 文件版本 / 程序集版本：`1.1.0.0`）
- **开源仓库**：[https://github.com/Feli999ovo/can-i-delete](https://github.com/Feli999ovo/can-i-delete)
- **安全审计报告**：[`docs/security-audit-report.md`](https://github.com/Feli999ovo/can-i-delete/blob/main/docs/security-audit-report.md)
- **适用系统**：Windows 10 / Windows 11 x64（需系统自带 `.NET Framework 4.8` 及 `Microsoft Edge WebView2 Runtime`）
- **发行形态**：纯净绿色免安装便携包 `anping-v1.1.0-win-x64-portable.zip`

---

## 一、`v1.1.0` 核心升级亮点（全链路百倍级提速 · 生产代码精简 51.6% · 零安全退化）

本次 `v1.1.0` 在 **100% 保留 `v1.0.1` 四层 50 项安全加固与全部防误删不变量** 的前提下，对规则引擎、磁盘枚举、目录聚合、前后端桥接与句柄级删除流水线进行了彻底重构与结构去重：

### 1. 规则与人话解释引擎（提速最高 **1,077 倍**）
- **64 位规则位掩码 + 256 槽位扩展名表 + 父目录预判缓存**：将逐文件 30+ 条线性正则匹配升级为 O(1) 扩展名分类、De Bruijn 位掩码遍历及线程本地 `[ThreadStatic]` 父目录槽位缓存（`DirEvalSlot` / `EvalMemoSlot`），10 万次规则判定从 `20,061 ms` 降至 **`18.6 ms`（`536 万次/秒`）**。
- **缓存根并行 Win32 探测与无锁快照**：改用原生 `FindFirstFileExW`（`FIND_FIRST_EX_LARGE_FETCH`）并行发现本机缓存根，冷启动耗时降至 **`~40 ms`**，热缓存快照查询降至 **`< 0.001 ms`**。
- **零分配「按平人话解释」**：512 桶静态扩展名表 + 驻留目录引用快速通道，2 万文件人话解释从 `1,119 ms` 降至 **`48.5 ms`**。

### 2. 多核波次磁盘扫描与单次打开预读（直达 Windows NTFS 内核吞吐上限）
- **原生 Win32 大块波次目录枚举**：最高 64 路目录并发预取 + 工作窃取分块并行分析 + 惰性进度快照，2 万真实文件递归扫描 + 魔数头校验从 `7,791 ms` 降至 **`889 ms`（`22,495 文件/秒`）**。
- **单句柄合并探测（`ProbeLockAndPrefetch`）**：一次最小只读独占打开同时完成运行占用探测、`VolumeSerial + FileIndex` 强身份抓取与前 64 字节魔数头预读；无占用文件查看详情时直接短路跳过 120 ms 的 Windows Restart Manager RPC。

### 3. 单句柄闭环 TOCTOU 安全删除与缓冲审计日志（删除提速 **23.4 倍**，日志提速 **830+ 倍**）
- **单句柄 POSIX 语义快速摘除（`TryFastVerifyAndDelete`）**：打开唯一无重解析点独占句柄（`FILE_FLAG_OPEN_REPARSE_POINT`, `ShareMode = 0`），在同一句柄上依次核验卷号+文件索引、大小、修改时间、`GetFinalPathNameByHandleW` 真实路径及流式内容魔数头，全部通过后直接以 `FILE_DISPOSITION_POSIX_SEMANTICS` 摘除，5,000 个真实缓存文件安全删除从 `44.6 秒` 降至 **`1.91 秒`**。
- **高吞吐崩溃可恢复审计会话（`WriterSession`）**：严格遵守「先刷 `Intent` 至内核页缓存、再派发删除、异常与收尾强制 `Flush(true)` 落盘」铁律，1,000 对 `Intent + Outcome` 审计写入降至 **`18 ms`**。

### 4. 目录树聚合、零反射 JSON 桥接与全仓 51.6% 结构瘦身
- **`LeafRowTable` 与 `FastJson`**：自定义开放寻址目录表 + 批量祖先累加使 10 万行目录树构建+50 次查询从 `882 ms` 降至 **`29.6 ms`**；专用 `FastJson`（完整转义 HTML 敏感字符、行分隔符与孤立 UTF-16 代理项）+ 有界 Top-K 堆使 60 次复合 UI 查询从 `3,643 ms` 降至 **`48.3 ms`**。
- **全仓代码精简过半**：通过统一跨层 Win32 P/Invoke、合并文件/流双轨魔数校验与表驱动规则定义，生产代码从 `24,471` 行精简至 **`11,835` 行（净减 51.6%）**，`can-i-delete.exe` 缩减至 **`469.5 KB`**。

---

## 二、首次使用与 SHA-256 校验指引

1. **请先完整解压再运行**：将 `anping-v1.1.0-win-x64-portable.zip` 完整解压到普通文件夹，再双击 `anping-v1.1.0-win-x64-portable\can-i-delete.exe`（切勿直接在压缩包预览窗口内双击）。
2. **校验 SHA-256**：
   ```powershell
   Get-FileHash .\anping-v1.1.0-win-x64-portable.zip -Algorithm SHA256
   ```
   对照本页附带的 `SHA256SUMS.txt` 核验一致后运行；若首次遇到 Windows Defender SmartScreen 提示，点击「更多信息」→「仍要运行」即可。

---

## 三、自动化验证矩阵

- **编译与二进制加固**：`build.bat` 0 错误 0 警告（`-langversion:5 -warnaserror -platform:x64 -highentropyva+ -optimize+`，WebView2 DLL 构建期 SHA-256 校验通过）。
- **C# 安全与功能回归**：`LegacyRepro` **17/17 PASS**、`SelfTest`（Groups A–F，含新增 `F8a–F8d` 快速通道防篡改与转义回归）**295/295 PASS**、`AnPingExplanationTest` **PASS**。
- **前端与实机 WebView2 测试**：**10/10** `tests/anping-*.cjs` **PASS**（含真实 WebView2 + `.NET DirectorySecurity` 便携目录隔离契约测试）。
