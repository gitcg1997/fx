# 霸王 / HAP `41.dll` 动态分析进度

状态日期：2026-11-29。工作台：ARTEX（`https://github.com/gitcg1997/ART`）。
本仓库的 git 内容只保存**分析产物**（报告、脚本、证据日志），不包含样本二进制、内存 dump 或卡密。
样本快照（`41.dll` / `41.ps1` / `SHA256SUMS.txt`）单独放在 Release：
<https://github.com/gitcg1997/fx/releases/tag/sample-20261129>。

## 一句话结论

样本由 `41.ps1` 下载并 manual-map `41.dll`，登录走 TCP `103.99.106.69:16000`。
当前机器因 HyperDbg 自检残留处于 `HypervisorPresent=True`，样本在 VM 引擎初始化后停止，
**从未发出登录包**，因此任何卡密（包括有效卡密）都无法在当前环境验证。
下一步是一次“重启 + 有效卡密 + 零注入”的纯净运行，见 [`RECOVER.md`](RECOVER.md)。

## 目录

```
analysis/bawang/
  REPORT.md              完整分析报告（卡密已脱敏）
  run_clean.py           纯净运行：不注入，只从外部观察 TCP/窗口
  run_drmem.py           DynamoRIO drcov / drmemtrace 启动器
  run_dynamic.py         Frida 动态测试主程序
  drcov_stats.py         drcov 覆盖率分段统计
  hooks_*.js             Frida 观测脚本（网络、DR、弹框、时间 API 等）
  disas.py               按 RVA 反汇编 PE-sieve dump
  hyper_init.cmds        HyperDbg 重启后的初始化命令模板
  evidence/              关键日志与证据（部分 gzip）
```

## 当前阻塞（重要）

1. 本机 `HypervisorPresent=True`、`hyperkd` 为 `STOP_PENDING` —— 由 2026-11-29 19:37 的
   HyperDbg one-shot 自检造成，**只能重启清除**。
2. 该残留出现后，样本每次都能 manual-map，但不再 connect；19:37 之前的运行均立即 connect。
3. 纯净运行前不要加载 HyperDbg / Frida / DynamoRIO，否则结果不可信。

## 复现入口

见 [`RECOVER.md`](RECOVER.md) 与 [`STATE.md`](STATE.md)。
