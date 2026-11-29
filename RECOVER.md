# 重启后的工作区重建与测试步骤

本机开启了还原模式，重启后 `C:\Users\Y\Desktop\ART` 可能回到基线。按下面步骤恢复。

## 1. 拉取本仓库

```powershell
git clone https://github.com/gitcg1997/fx C:\Users\Y\Desktop\fx
cd C:\Users\Y\Desktop\fx
```

## 2. 恢复工作目录

```powershell
$b = 'C:\Users\Y\Desktop\ART\.artex\samples\bawang'
New-Item -ItemType Directory -Force $b, "$b\orig", "$b\dyn" | Out-Null
Copy-Item .\analysis\bawang\* $b -Recurse -Force
```

脚本按“与 hooks_*.js 同目录、dyn/ 在旁”的布局读取文件，保持上面的层级即可。

## 3. 恢复样本（GitHub Release）

样本快照：[`sample-20261129`](https://github.com/gitcg1997/fx/releases/tag/sample-20261129)
（公开仓库；`gh` 已登录即可下载，不依赖 CDN）。

```powershell
gh release download sample-20261129 --repo gitcg1997/fx `
  --pattern '41.dll' --dir "$b\orig"
gh release download sample-20261129 --repo gitcg1997/fx `
  --pattern '41.ps1' --dir "$b"
gh release download sample-20261129 --repo gitcg1997/fx `
  --pattern 'SHA256SUMS.txt' --dir "$b"
```

校验（必须一致，否则不使用）：

```powershell
Get-FileHash "$b\orig\41.dll", "$b\41.ps1" -Algorithm SHA256 | Format-List
# 41.dll  0759264f649ffda859593363ee607f272fa21bcf82bea262aec42122671013e6  30,611,456 B
# 41.ps1  98b697573c17e7f984553119716c98d42d83a22577abd5445cfcddb272de98a4  33,108 B
```

`run_dynamic.py` / `run_clean.py` 会基于 `41.ps1` 生成 `41_auto.ps1`（把 `Read-Host` 换成
`$env:HAP_TEST_LICENSE`）。

原始来源仍在微信文件 `霸王新代码(1).txt`（本机路径含个人 ID，不记录）；CDN
`https://1860335873.cdn.123clouddisk.com/1860335873/Client/41.dll` 当前返回 403，不再依赖。
不要改用来源不明的同名文件。

## 4. 恢复工具链

```powershell
python -m pip install frida capstone
```

- PE-sieve（`run_dynamic.py` 的 dump 步骤需要）：
  `https://github.com/hasherezade/pe-sieve/releases` → 解压到
  `C:\Users\Y\Desktop\ART\.artex\tools\pesieve\pe-sieve64.exe`。
- DynamoRIO（`run_drmem.py` 需要）：

```powershell
$tools = 'C:\Users\Y\Desktop\ART\.artex\tools'
New-Item -ItemType Directory -Force "$tools\dynamorio-dl" | Out-Null
gh release download cronbuild-11.92.20784 --repo DynamoRIO/dynamorio `
  --pattern 'DynamoRIO-Windows-*.zip' --dir "$tools\dynamorio-dl"
# zip sha256: E132A63E948C182ADD2819FCAAD30F611322551A20887C78B7251B2631E23EF2
Expand-Archive "$tools\dynamorio-dl\DynamoRIO-Windows-11.92.20784.zip" "$tools\dynamorio"
```

`run_drmem.py` 会自动在 `$tools\dynamorio` 下找 `bin64\drrun.exe`；也可用 `DRMEM_HOME` 指定。

## 5. 重启后的环境确认

```powershell
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent   # 必须 False
sc.exe query hyperkd                                        # 必须 STOPPED
```

若仍为 `True` / `STOP_PENDING`，不要再加载 HyperDbg，先确认是否完成重启。

## 6. 决定性测试：有效卡密 + 零注入

```powershell
cd $b
$env:HAP_TEST_LICENSE = '<有效卡密>'    # 只在进程环境里，不写入仓库
$env:LOCAL_DLL = '1'                    # CDN 403 时使用 orig\41.dll
python -u run_clean.py
```

`run_clean.py` 不注入任何代码，只从外部观察：

- `dyn\clean_run\<时间>\run.log` 与 `summary.json`
- `connected=true` 表示与 `103.99.106.69:16000` 建立过 `ESTABLISHED`
- `windows` 记录进程的可见窗口标题（如“登录失败”）

判读：

| 结果 | 结论 |
|---|---|
| `connected=true`，无“许可证已过期”弹窗 | 卡密有效、环境通过；后续只用外部观测 |
| 无 connect 或仍有失败弹窗 | 客户端/服务端不接受；停止分析 |

## 7. 成功后的对照观测（可选）

```powershell
python -u run_drmem.py
# 从输出取 base 与 drcov 日志路径，然后：
python -u drcov_stats.py <drcov...proc.log> --base <base>
```

对照 `STATE.md` 的两次基线：预期 `recv 0x75C6E`、`spin 0x11E2DCB` 进入覆盖集。
若需要非侵入断点，重启后可改用 HyperDbg `hdc.exe hold`（模板：
`analysis/bawang/hyper_init.cmds`），但仅在确认客户端不因调试器存在而拒绝之后。
