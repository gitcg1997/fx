# 当前进度与已验证事实（2026-11-29）

完整证据与日志见 [`analysis/bawang/REPORT.md`](analysis/bawang/REPORT.md)。

## 样本链

- `41.ps1` 读取卡密 → 下载 `https://1860335873.cdn.123clouddisk.com/1860335873/Client/41.dll`
  → 在 `powershell.exe` 内 manual map → 剪贴板握手 → TCP 登录 `103.99.106.69:16000`。
- `41.dll`：30,611,456 B，sha256
  `0759264f649ffda859593363ee607f272fa21bcf82bea262aec42122671013e6`（本地 `orig/41.dll`，CDN 现 403）。
  样本快照可随时从 Release 下载：<https://github.com/gitcg1997/fx/releases/tag/sample-20261129>
  （`41.dll` / `41.ps1` / `SHA256SUMS.txt`，已回下载校验哈希一致）。
- 请求 384 B（4 B LE `0x180` + 380 B 载荷），响应 388 B（`[12B 零][376B 高熵]`）；
  应用层加密，响应无可读状态码。

## 运行时映像（base 逐次随机）

| RVA | 保护 | 内容 |
|---|---|---|
| +0x1000..+0x35000 | r-x | `.text`（可读辅助函数；本流程仅 0x3367、0xE5FB 两块执行） |
| +0x69000..+0xA0000 | r-x | 网络/登录客户端（`recv` 调用点 RVA 0x75C6E） |
| +0xA6000..+0x1450000 | r-x | 混淆引擎区（弹框调用点 RVA 0x142D64A） |
| +0x1450000..+0x3182000 | rwx | VM 引擎（30.6 MB，入口 RVA 0x27C5611） |

## 已验证的判定与保护

- “许可证验证失败：许可证已过期” 由 `user32!MessageBoxW` 调用产生，返回地址
  RVA **0x142D64A**（多次运行一致）；`rcx=0, rdx=文本, r8="登录失败", r9=0x10`。
- 登录线程热循环 RVA **0x11E2DCB**。
- TF 单步自检：+0x3170881 / +0x3170894 / +0x31708A2。
- 映像整体拒绝 `VirtualProtect`（SEC_NO_CHANGE 类）→ `int3`、内联 hook、Frida Stalker 不可用。
- 内联 hook 任意映像函数（含从未执行的）都会导致进程数秒内终止。
- 硬件断点（DR0）可挂载且读回完好，但 0xEF70 从不触发。

## DynamoRIO 观测（无需 VT-x，当前唯一可用的块级手段）

- 安装：11.92.20784（cronbuild）与 11.3.0（stable），路径与 sha256 见 REPORT §11.1。
- **对 PowerShell 目标只有 `drcov` 可用**：
  - 非过滤 drmemtrace：转换报 `raw2trace: invalid cti`（64 位进程普遍）。
  - tracing window：PowerShell CLR 崩溃 `0xE0434352`。
  - `-L0I_filter`：cmd.exe 正常，PowerShell 下 DynamoRIO tracer 自身崩溃
    `0xc0000005 @ dynamorio.dll 0x7107D560`。
- 两次 drcov 实测（残留 VMM 环境）：

| 指标 | run1 | run2 |
|---|---|---|
| base | 0x1d500000 | 0x1d010000 |
| 总 BB / 映像内 BB | 718,832 / 144,873 | 711,764 / 139,843 |
| 覆盖 RVA | 0x3367..0x317093C | 0x3367..0x317093C |
| `.text` / `net` / `engine` / `vm` | 2 / 17 / 15 / 144,839 | 2 / 17 / 15 / 139,809 |
| recv 0x75C6E / spin 0x11E2DCB / MessageBox 0x142D64A | 均未命中 | 均未命中 |

结论：残留 VMM 下样本只完成 VM 引擎初始化，不进入网络/登录路径。

## HyperDbg

- 首次 `hdc load` 成功但 one-shot self-test 把 VMM 卸成半终止；之后 `load` 卡死，
  `hyperkd` 永久 `STOP_PENDING`，`unload` 报 STALE HYPERVISOR。
- **重启后只用 `hdc.exe hold`，不要用 `hdc.exe load`**；命令模板见
  `analysis/bawang/hyper_init.cmds`。

## 下一步（决定性测试）

1. 重启，确认 `HypervisorPresent=False`、`hyperkd` STOPPED。
2. 用**有效卡密**运行 `run_clean.py`（零注入），观察是否 `ESTABLISHED 103.99.106.69:16000`、
   是否出现成功界面、是否仍弹“许可证已过期/虚拟机调试”。
3. 判读：
   - 能 connect 且无失败弹窗 → 卡密有效、环境通过；后续仅做外部观测，不再进进程调试。
   - 仍不 connect / 仍报错 → 客户端或服务端侧不接受，停止投入。
4. 若干净环境下恢复 connect，再跑 `run_drmem.py` + `drcov_stats.py`，对比
   `recv`/`spin`/`MessageBox` 是否进入覆盖集。

## 待验证的假设

- “残留 VMM 导致样本不 connect”目前是强时间相关 + 覆盖证据，尚未在干净环境复现验证。
- 客户端是否显式检查 hypervisor/debugger，静态未找到明文串；8 个 CPUID 叶子附近未见
  简单 hypervisor-bit 测试，机制未证实。
