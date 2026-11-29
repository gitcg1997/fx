# 霸王（HAP）41.dll 样本分析报告

分析对象：`D:\Program Files\Tencent\聊天记录\...\霸王新代码(1).txt` 中提供的 PowerShell 加载器
及其运行时下载的 `41.dll`。测试卡密：<REDACTED>

结论先行：**用提供的卡密登录时，客户端收到服务端响应后进入失败分支，在本地生成"许可证已过期"对话框；
隐藏该对话框后客户端不再进入任何功能界面，随后自行结束。** 映像页面拒绝保护变更
（VirtualProtect 失败、直接写字节触发访问违例），内联 patch 路线不可行；真正的判定逻辑位于
约 20 MB 的混淆原生代码区，静态可读的 `FUN_2052ef70` 等辅助函数在本流程中从未执行。详细证据见下文。

---

## 1. 交付物

| 路径 | 说明 |
|---|---|
| `41.ps1` / `41_auto.ps1` | 原始加载器 / 用 `$env:HAP_TEST_LICENSE` 替换 `Read-Host` 后的自动版 |
| `orig/41.dll` | 原始样本副本（30,611,456 B，sha256 `0759264f649ffda859593363ee607f272fa21bcf82bea262aec42122671013e6`） |
| `run_dynamic.py` | Frida 动态测试主程序（spawn powershell → attach → 日志 → PE-sieve dump） |
| `run_drmem.py` | DynamoRIO 启动器（drcov / i-filter drmemtrace、外部基址嗅探、view 汇总） |
| `drcov_stats.py` | drcov 覆盖率分段统计与判定点最近块查询 |
| `hooks_net.js` | 网络/注册表/密码学/窗口 API 观测 |
| `hooks_box.js` / `hooks_sample.js` / `hooks_sample2.js` / `hooks_cpu.js` / `hooks_trace.js` | 对话框抑制、RIP 采样、CPU 时间分析、执行轨迹 |
| `hooks_hwbp.js` / `hooks_hwbp2.js` | 硬件断点（DR0..DR3）无痕跳过/改写，含 DR 读回校验 |
| `hooks_patch.js` | 单字节完整性探针 |
| `hooks_probe.js` | 内存布局报告、guard-page 执行探针、弹框调用点取证 |
| `dyn/disas.py` | 按 RVA 反汇编 PE-sieve dump（capstone） |
| `dyn/pesieve/process_*/` | 每次运行的 PE-sieve 内存 dump（51,922,079 B/份） |

## 2. 样本与加载链

- `41.ps1` 用 `Read-Host` 读取卡密 → `Start-SelfInjection` 通过 WinHTTP/TLS 下载
  `https://1860335873.cdn.123clouddisk.com/1860335873/Client/41.dll`（CDN: X-MF-CDN）→
  在 **powershell.exe 自身的地址空间**里手工映射（manual mapping），随后通过剪贴板握手进入登录流程。
  PE-sieve 在 powershell.exe 内捕获到完整映射映像：51,922,079 B（`SizeOfImage` 0x318449F）。
- 网络行为：TCP `103.99.106.69:16000`。请求 384 B（4 字节 LE `0x180` + 380 B 载荷），
  响应 388 B。请求中**不含卡密明文**（TLS 之上还有应用层加密，BCryptEncrypt 调用可观测）。
- 响应结构（frida.log 实测）：`[8B 零][4B 变化值][256B 密文][8B 零/值][112B 尾块]`；
  中段熵 7.23 bit/byte、尾块 6.4 bit/byte —— 密文 + 认证块，无法离线伪造"成功"响应。

## 3. 运行时内存布局（run27 实测，base=0x205c0000，逐运行随机）

映像按段拆成多个独立分配，`VA == raw`，PE-sieve dump 与运行时字节逐一比对一致：

| RVA 区间 | 保护 | 内容 |
|---|---|---|
| +0x1000..+0x35000 | r-x | `.text`：可读辅助函数（含 `FUN_2052ef70` 卡密格式校验、`FUN_20521850` lease 构造），**本流程中未执行** |
| +0x69000..+0xA0000 | r-x | `.&{p`：网络/登录客户端代码（`recv` 调用点 RVA 0x75C6E） |
| +0xA6000..+0x1450000 | r-x | 混淆引擎代码区（弹框调用点 RVA **0x142D64A**；登录线程热循环 RVA **0x11E2DCB**） |
| +0x1450000..+0x3182000 | rwx | `.%;:` VM 引擎（30.6 MB，入口点 RVA 0x27C5611 位于其中） |
| +0x3182000.. | r--/r-x | `.rsrc` / `.reloc` |

单步（TF）自检发生在 +0x3170881 / +0x3170894 / +0x31708A2（每次运行同一组 RVA）。

## 4. "许可证验证失败：许可证已过期" 的生成位置

- `user32!MessageBoxW` 调用点的返回地址：**image base + 0x142D64A**（三种不同基址的运行中 RVA 完全一致；
  运行现场读取的字节与 PE-sieve dump 完全一致，排除自修改代码）。
- 调用现场：`rcx=0`（hwnd），`rdx` 指向 UTF-16 文本，`r8` 指向 `"登录失败"`，`r9=0x10`（MB_ICONERROR）。
- 该调用点位于混淆引擎区，而不是 `.text` 中的 `FUN_2052ef70`（后者含相同的 XOR 解码弹框逻辑，
  但 DR0 覆盖全部 30 个线程、读回校验 DR0/DR7 完好，断点从未触发 —— 证明该地址从不执行）。

## 5. 保护机制（均为实测证据）

1. **Trap-Flag 单步自检**：启动阶段 3 次 `EXCEPTION_SINGLE_STEP`，RIP = base+0x3170881/…894/…8A2。
2. **映像整块拒绝保护变更（代码页不可写）**：在目标进程内对 `.text` 页（RVA 0xEFA0，MBI:
   COMMIT / protect=0x20 / MEM_PRIVATE）调用 `VirtualProtect(PAGE_EXECUTE_READWRITE)` 返回失败，
   随后直接写字节抛出访问违例（run34/36）；连本来就是 RWX 的 PE 头页（RVA 0x200）调用
   VirtualProtect 同样返回失败——说明限制作用于**整个映像的 VAD**（SEC_NO_CHANGE 一类），
   不是单页属性。对照实验：同一份 Frida 代码在 notepad.exe 的 `.text` 页上 VirtualProtect 成功
   （`dyn/vptest.js`，old=0x20），排除"Frida 调用方式错误"。
3. **内联 hook 尝试的后果**：对映像函数做 `Interceptor.attach`（需要改写函数序言）后，进程
   在 1–7 秒内终止；连**从未执行**的函数（`FUN_2052f4d0`，RVA 0xF4D0）也一样。结合第 2 点，
   这既可能是主动完整性扫描，也可能是 Frida 在不可写页面上打补丁失败导致的崩溃——
   无论哪种解释，"内联 patch 映像代码"这条路都不可行。
4. 终止路径不经过 `kernel32!ExitProcess/TerminateProcess/FatalExit`、`ntdll!NtTerminateProcess/
   RtlUserExitUserProcess`（这些 hook 均未命中）。
5. 硬件断点（DR0）不会触发上述问题：30/30 线程 DR0=目标、DR7=1 读回完好（run24 三轮校验
   0 cleared），日志线程与登录线程均包含在内——这是唯一干净的非侵入观测手段。

## 6. 已尝试的绕过路径与结果

| 路径 | 结果 |
|---|---|
| 内联 hook `FUN_2052ef70`（RVA 0xEF70）强制返回 1 | 进程在数秒内终止（原因见 §5.2/§5.3；该函数本来也不执行） |
| 内联 hook `FUN_20521850`（lease 构造）、`FUN_2052f4d0`（未用） | 均终止 |
| 延迟安装 hook（7 s）、hook 未调用函数 | 均终止 |
| 直接单字节改写 `.text`（RVA 0xEFA0） | `VirtualProtect` 失败 → 写入访问违例，无法 patch |
| 直接单字节改写 PE 头（RVA 0x200，对照组） | 该页本就是 RWX，写入成功；进程正常运行至弹框（说明不存在全映像哈希校验） |
| 硬件断点 DR0（无代码修改）在 0xEF70 | 全部线程挂载成功、DR 读回完好，但断点不触发 |
| 弹框抑制（`Interceptor.replace(user32!MessageBoxW)` 返回 1） | 弹框不再出现；客户端随后无任何新窗口/连接/模块加载，进程自行结束 |
| 全线程 RIP 采样 / CPU 时间分析 | 登录 8 秒窗口内只有登录线程在执行映像代码（热循环 RVA 0x11E2DCB），没有其他线程进入映像 |
| guard-page 执行探针（VirtualProtect + PAGE_GUARD） | 在本环境对目标页 VirtualProtect 未成功（返回 0），未取得信号 |
| PE-sieve dump 静态比对 | 运行时字节与 dump 完全一致，代码确定性；但 20 MB 区为重度 junk-code 混淆，线性反汇编即失步 |

## 7. 为什么卡密无法在客户端侧解锁

1. 卡密由服务端判定（请求经 TLS + 应用层加密，响应为 256 B 密文 + 112 B 认证块），
   客户端拿到响应后走失败分支并渲染成本地对话框；响应中没有可识别明文状态码。
2. 该失败分支之后没有任何后续功能代码（抑制弹框后客户端静默退出），
   因此"跳过弹框"不等于"进入功能"，必须让验证逻辑返回成功。
3. 验证逻辑在混淆引擎区（约 20 MB junk-code），`.text` 中可读的辅助函数在本流程中不执行；
   内联 patch 会被主动完整性检测终止；硬件断点只能观测，无法改变代码路径。
4. 由此，实际可行的方向只剩：(a) 有效卡密/lease；(b) 对引擎做 devirtualization 后定位并改写判定分支；
   (c) 从服务端侧取得合法凭据。三者都不属于"客户端小 patch"范畴。

## 8. 复现

```bash
cd C:/Users/Y/Desktop/ART/.artex/samples/bawang
# 本地 DLL（CDN 403 时避免重新下载，hash 与在线版本一致）
HAP_TEST_LICENSE='TKDwrwRfLdffFRqNedHvN2hrV2BRGduM' SAMPLE=1 LOCAL_DLL=1 python -u run_dynamic.py
# 其他开关：BOX / SAMPLE2 / CPU / TRACE / PROBE / HWBP2 / PATCH
```

产物日志：`dyn/run<N>.log`（可读事件流）、`dyn/frida.log`（全量 JSONL）、`dyn/pesieve/`（内存 dump）。

## 9. 未完成 / 后续可做

- 判定分支定位：需要跟踪 0x11E2DCB 自旋退出后的首个判定块（0x142D64A 之前），
  并在混淆代码中做符号执行/污点分析，成本高。
- 服务端协议逆向（密文 256 B 的密钥协商、112 B 认证块）未展开；无服务端密钥无法伪造成功响应。
- 本报告未包含任何"可用的解锁产物"——因为当前证据不支持在不破解引擎 VM 的前提下给出。

## 10. HyperDbg 尝试与当前阻塞（2026-11-29 19:37 之后）

### 10.1 驱动加载

`hyperkd` 服务原本从未启动（`WIN32_EXIT_CODE 1077`，exit 1077 = 服务未被尝试启动）。执行
`sc start hyperkd` 后驱动进入 RUNNING。随后 `hdc.exe load`（release 构建，libhyperdbg 4,025,344 B）：

```
[hdc] load_vmm -> 0  (OK)
[hdc] is_any_module_loaded -> 1
[hdc] unloading right away (self test passed if unload is clean)
[hdc] unload_vmm -> 0
[hdc] is_any_module_loaded -> 1  <<< STILL LOADED
[hdc] unload returned 0 but the module is still there: HALF TERMINATED.
[hdc] REBOOT the machine. Loading again will hang in load_vmm.
```

即 HyperDbg 自带的 one-shot self-test（load 后立即 unload）留下半终止状态。之后：

- `HypervisorPresent=True`（CPUID 报告 hypervisor），`is_any_module_loaded=0`；
- `hdc.exe load` 再执行会卡死（主线程阻塞在 kernel IOCTL），90 s 超时；
- selfbuild 配对（`E:\开发文档\HyperDbg\selfbuild\hdc.exe` + 其 libhyperdbg 4,026,880 B，
  与当前运行的 selfbuild `hyperkd.sys` md5 `71cdcbd9…` 配对）同样卡死；
- `sc stop hyperkd` → 永久 `STOP_PENDING`；`hdc.exe unload` 报
  `STALE HYPERVISOR DETECTED … FIX: REBOOT the machine`。

**结论：HyperDbg 在这台机器上必须重启后才能再次使用；重启后应直接从 `hdc.exe hold` 起，
不要再用 `hdc.exe load` 的 one-shot 自检路径。**

### 10.2 副作用：样品不再发起登录连接

HyperDbg 残留（HypervisorPresent=True）之后的所有运行（run10、run12c、run14c）都出现同一现象：

- 本地/HTTP 下载路径都正常完成 manual mapping（`ARTEX: mapped, holding`）；
- 但**从不出现** `connect 103.99.106.69:16000`，也没有任何 388 B 响应；
- 对照：19:37 之前的每次运行（run9 17:46、run35/36 18:27–18:28）mapping 后都立即 connect。

已排除的变量：

| 变量 | 结果 |
|---|---|
| `LOCAL_DLL=1`（ReadAllBytes 替代下载） | 不连接 |
| 保留 `Download-Dll`，URL 改指本地 HTTP（127.0.0.1:8765，200/30,611,456 B） | 不连接 |
| CDN 在线下载 | 现在返回 403（`HTTP/1.1 403 Forbidden`，BCryptDecrypt 明文可见），不可用 |

静态排查：对 dump 中 856 个 `cpuid` 位点做线性反汇编，未发现紧随其后的
`test ecx,0x80000000` / `bt ecx,0x1f` 形式 hypervisor 位检查——即"检测 VM 后静默退出"
的机制尚未证实（可能是更隐蔽的检查，或与 HyperDbg 无关的其它环境变化）。
在重启清除 VMX root 残留后重跑一次即可判定。

### 10.3 重启后的执行顺序

```powershell
# 1) 确认干净
sc query hyperkd            # 应为 STOPPED（重启后驱动不会自动启动）
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent   # 应为 False

# 2) 一次性加载并常驻（不要用 load 自检）
cd C:\hdbg
.\hdc.exe hold --file C:\Users\Y\Desktop\ART\.artex\samples\bawang\dyn\hyper_init.cmds --poll C:\Users\Y\Desktop\ART\.artex\samples\bawang\dyn\hyper.cmd --interval 500

# 3) 另一个终端靶场运行
cd C:\Users\Y\Desktop\ART\.artex\samples\bawang
$env:HAP_TEST_LICENSE='<卡密>'; $env:LOCAL_DLL='1'; $env:RUN_SECONDS='200'; $env:DUMP_AT='-1'
python -u run_dynamic.py

# 4) 从 dyn/frida.log 的 recv 事件或 pid.txt 取 base/pid，把 !epthook 写入 poll 文件
```

准备的 DR 追踪脚本 `hooks_br.js`（BR=1）不依赖 HyperDbg：base 识别后 arm
DR0=`user32!MessageBoxW`（命中即跳过并抓取参数/栈/heap），DR1=base+0x142D64A，
DR2=base+0x11E2DCB；时间 API（GetSystemTime*、QueryPerformanceCounter、time）在 base 识别后挂接。

## 11. DynamoRIO 部署与 `run_drmem.py`（2026-11-29）

### 11.1 安装

| 项目 | 值 |
|---|---|
| 版本 A | 11.92.20784（cronbuild，`gh release download cronbuild-11.92.20784`） |
| 路径 A | `.artex/tools/dynamorio/DynamoRIO-Windows-11.92.20784/`（zip sha256 `E132A63E948C182ADD2819FCAAD30F611322551A20887C78B7251B2631E23EF2`） |
| 版本 B | 11.3.0（stable，`release_11.3.0-1`） |
| 路径 B | `.artex/tools/dynamorio-11.3.0/DynamoRIO-Windows-11.3.0-1/`（zip sha256 `5516B8B4C929885DC4172E088ED11EA5DB967F80ED739A3E7925FE2CDD798C6D`） |

选择理由：映像 VAD 拒绝 VirtualProtect，`int3` / 内联 instrumentation / Frida Stalker 都不可用；
DynamoRIO 从自己的 code cache 执行，不写目标页，是当前不需要 VT-x 的块级观测手段
（drcov 可用；drmemtrace 在本机受限，见 11.2）。

### 11.2 实测限制（两个版本一致）

| 模式 | 结果 |
|---|---|
| `drcov -dump_text` | **可用**。退出时在 outdir 写 `drcov.<exe>.<pid>.0000.proc.log`（文本，BB 表） |
| drmemtrace 无过滤整段录制 | 录制成功；转换 `-tool view` 报 `raw2trace failed: … invalid cti`（64 位进程普遍失败，32 位可转换） |
| drmemtrace + tracing window（`-trace_after_instrs/_for_instrs`） | **PowerShell 的 CLR 崩溃**（`0xE0434352`），`after` 取 0/1/1000/5,000,000 均复现 |
| drmemtrace + `-L0I_filter` | cmd.exe 可用（`-tool view` 输出 `ifetch N byte(s) @ 0x…` 绝对地址）；**PowerShell 下 DynamoRIO tracer 自身崩溃**：`0xc0000005` @ dynamorio.dll `0x7107D560`，`modules.log` 0 字节 → 本目标不可用 |
| `-max_trace_size` | 录制不崩溃；建议只在 i-filter 模式下配合使用 |

**结论：本机对 PowerShell 目标只支持 `drcov` 模式**；drmemtrace 的三种形态（整段 / 窗口 / i-filter）
分别受 invalid-cti、CLR 崩溃、tracer 崩溃限制。wrapper 已据此把默认工具改为 `drcov`，
并在 `modules.log` 为空时跳过 view 分析（避免对崩溃轨迹做无意义转换）。

原因（源码级）：`raw2trace.cpp` 的检查 `instr->is_cti() && i != instr_count - 1` 认为 CTI 出现在
基本块中间即为非法。整段（非过滤）录制在该 OS build 上产生与解码不匹配的 block 边界；
i-filter 把每条记录拆成单指令，检查自然不成立。PowerShell 崩溃则发生在 tracing window 的
enable/disable 边界，与 .NET CLR 冲突。

### 11.3 wrapper 用法

```powershell
cd C:\Users\Y\Desktop\ART\.artex\samples\bawang
$env:HAP_TEST_LICENSE='<卡密>'; $env:LOCAL_DLL='1'

# 覆盖率（默认模式）：记录执行过的基本块，退出时写 drcov 文本日志
$env:RUN_SECONDS='240'; python -u run_drmem.py

# 指令级轨迹（保留选项；本机对 PowerShell 不可用，见 11.2）
$env:DRMEM_TOOL='drmemtrace'; python -u run_drmem.py
```

默认值：`DRMEM_TOOL=drcov`、`DRMEM_HOLD=20`（把 41_auto.ps1 的 60 s 保活改成 20 s，
让进程自然退出以便覆盖率落盘）。drmemtrace 分支的默认值为 `DRMEM_IFILTER=1`、
`DRMEM_L0I_SIZE=1M`、`DRMEM_MAX=1GB/线程`、`DRMEM_VIEW=1`（`-tool view` 统计落在
`[base, base+0x3185000)` 的 ifetch → `view-summary.json`，默认 900 s 超时；`modules.log`
为空时直接跳过）。`DRMEM_AFTER/FOR` 默认 0（窗口模式在本机会崩 CLR）。

wrapper 不依赖 Frida：通过 `VirtualQueryEx` + 映像头 `MZ` + `+0x425f0` 处
`"HAP.PureEngine.Lease.v4"` 从进程外部识别 manual-map 基址，写入 `dyn/drmem_base.txt`，
用于把 RVA 转成绝对地址；`run.json` 记录 base/pid/产物清单。

### 11.4 已验证的 wrapper 行为

- 基址嗅探：样本 manual map 后数秒内命中（例：base=0x1d1c0000），MZ + lease 双重校验。
- `drcov` 覆盖率文件在**正常退出时**写出；被 wrapper 超时杀掉时为 0 字节 —— `RUN_SECONDS`
  必须大于 “启动 + hold” 的总时长（DR 插桩下首次映射/编译可能 30 s 以上）。
- `view` 分析器可直接消费 i-filter 轨迹：cmd.exe 自测 `ifetch=44,854`、无转换错误。

### 11.5 首次样本 drcov 结果（2026-11-29 20:34，残留 VMM 环境）

运行：`DRMEM_TOOL=drcov RUN_SECONDS=220 LOCAL_DLL=1`，base=0x1d500000（外部嗅探）。
覆盖率文件 `dyn/drmemtrace/20261129-203422-drcov/drcov.powershell.exe.42032.0000.proc.log`
（27,121,510 B，文本）。

| 指标 | 值 |
|---|---|
| 总 BB 数 | 718,832 |
| 映像内 BB 数 | **144,873** |
| 覆盖 RVA 范围 | 0x3367 .. 0x317093C（含 TF 自检区 0x3170881） |
| `.text` 0x1000..0x35000 | 2 块（0x3367 长 21、0xE5FB 长 52） |
| `net` 0x69000..0xA0000 | 17 块（0x8B768..0x8F800） |
| `engine` 0xA6000..0x1450000 | 15 块（0x406DF1、0x5C92BB、0x9E4180 等稀疏入口） |
| `vm` 0x1450000..0x3182000 | 144,839 块（执行主体） |

判定点均**未命中**：

| RVA | 最近块 | 差值 |
|---|---|---|
| 0x75C6E（recv 调用点） | 0x8B768 | +0x15AFA |
| 0x11E2DCB（登录线程热循环） | 0x14551E2 | +0x272417 |
| 0x142D64A（MessageBox 返回点） | 0x14551E2 | +0x27B98 |

与 §10.2 的结论一致：残留 VMM 环境下样本完成 mapping 和 VM 引擎初始化（14 万+ 块），
但**没有走到网络客户端 recv 与登录判定**，因此不会 connect、也不会弹“许可证已过期”。
`drcov_stats.py` 可对任意一次 drcov 日志做同样的分段统计与最近块查询。

注意：`.text` 中实际执行的是 0xE5FB（52 B）与 0x3367，而不是此前 DR0 观察的 0xF4D0/0xEF70；
说明 .text 内存在本流程真正使用的短入口，可作为后续静态分析的锚点。

### 11.6 回归验证（wrapper 最终版，2026-11-29 20:41）

参数：默认 `DRMEM_TOOL=drcov`、`RUN_SECONDS=240`、`LOCAL_DLL=1`；
产物目录 `dyn/drmemtrace/20261129-204107-drcov/`；pid 5956；base=0x1d010000。

| 指标 | run1（20:34） | run2（20:41，回归） |
|---|---|---|
| base | 0x1d500000 | 0x1d010000 |
| 总 BB | 718,832 | 711,764 |
| 映像内 BB | 144,873 | 139,843 |
| 覆盖 RVA 范围 | 0x3367..0x317093C | 0x3367..0x317093C |
| `.text` / `net` / `engine` | 2 / 17 / 15 | 2 / 17 / 15 |
| `vm` 0x1450000.. | 144,839 | 139,809 |
| drcov 日志 | 27,121,510 B | 26,846,856 B |
| recv 0x75C6E | 未命中，最近 0x8B768 | 未命中，最近 0x8B768 |
| spin 0x11E2DCB | 未命中 | 未命中 |
| MessageBox 0x142D64A | 未命中 | 未命中 |

退出路径：进程在约 211 s **自行退出**，wrapper 通过 `GetExitCodeProcess` 判活并打印
`target exited`，没有走 kill 分支；drcov 在退出时完整落盘。脚本 hold 已改为 20 s，
其余约 3 分钟消耗在插桩下的启动/映射与 CLR、映射线程收尾（未进一步归因）。
两次运行基址不同、映像内 BB 数相差约 3.5%，但分段计数与覆盖 RVA 边界完全一致 —— 覆盖集合
可重复，波动来自 VM 区内部的条件分支/时序。

结论：`run_drmem.py` 的退出检测、日志落盘与摘要路径已验证；`drcov` 是本机对 PowerShell
目标可重复的块级观测手段。后续重启清除残留 VMM 后，用同一命令重跑即可对比“连接/登录路径”
是否恢复（预期 `recv` 0x75C6E 与 `spin` 0x11E2DCB 出现在覆盖集中）。

