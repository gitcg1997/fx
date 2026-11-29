"""Run the 41.ps1 loader under DynamoRIO (drmemtrace / drcov).

Same inputs as run_dynamic.py:
  HAP_TEST_LICENSE   (required)   card key passed to the loader
  LOCAL_DLL=1                    use orig/41.dll instead of downloading
  DLL_URL=...                    override the download URL
  RUN_SECONDS=90                 wall-clock budget for the traced process

DynamoRIO knobs:
  DRMEM_HOME      install dir (default <ART>/.artex/tools/dynamorio)
  DRMEM_TOOL      drmemtrace | drcov      (default drmemtrace)
  DRMEM_AFTER     instructions to skip before tracing (default 100000000)
  DRMEM_FOR       instructions to record (default 50000000, 0 = until exit)
  DRMEM_OUT       output root (default dyn/drmemtrace)

Why this exists: the mapped image rejects VirtualProtect, so int3 / inline
instrumentation cannot be used. DynamoRIO executes code from its own cache and
never writes to the target pages, which makes it the only tracer that works on
this sample without a hypervisor.

The launcher also discovers the manual-mapped image base from outside the
process (VirtualQueryEx + MZ + "HAP.PureEngine.Lease.v4" at +0x425f0) and writes
dyn/drmem_base.txt, so trace analysis can turn RVAs into absolute addresses.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import run_dynamic as rd

BASE = rd.BASE
DYN = rd.DYN
PS = rd.PS
IMAGE_SPAN = 0x3185000
TARGET_RVAS = (0x142D64A, 0x11E2DCB, 0x75C6E)


# ---------------------------------------------------------------- DynamoRIO ---
def find_drrun() -> Path | None:
    home = os.environ.get("DRMEM_HOME")
    roots = [Path(home)] if home else [BASE.parents[1] / "tools" / "dynamorio"]
    for root in roots:
        if not root.exists():
            continue
        direct = root / "bin64" / "drrun.exe"
        if direct.exists():
            return direct
        hits = [h for h in root.rglob("drrun.exe") if h.parent.name == "bin64"]
        # the extraction contains a nested copy under dynamorio/; take the
        # shallowest bin64, which is the canonical install tree
        if hits:
            return min(hits, key=lambda p: len(p.parts))
    return None


def dr_env() -> dict:
    env = dict(os.environ)
    # Keep the loader's own behaviour identical to run_dynamic.py.
    return env


# ------------------------------------------------------------- base sniffing --
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.CloseHandle.restype = wintypes.BOOL
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]
k32.ReadProcessMemory.restype = wintypes.BOOL
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                  ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
EXEC_MASK = 0x00F0          # PAGE_EXECUTE / _READ / _READWRITE / _WRITECOPY
LEASE_RVA = 0x425F0
LEASE = "HAP.PureEngine.Lease.v4"


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD),
        ("__a1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__a2", wintypes.DWORD),
    ]


def _read(h, addr: int, size: int) -> bytes | None:
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size,
                               ctypes.byref(got))
    if not ok or got.value != size:
        return None
    return buf.raw


def _is_image(h, base: int) -> bool:
    hdr = _read(h, base, 2)
    if hdr != b"MZ":
        return False
    raw = _read(h, base + LEASE_RVA, 64)
    if raw is None:
        return False
    try:
        return raw.decode("utf-16-le").startswith(LEASE)
    except UnicodeDecodeError:
        return False


PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
k32.GetExitCodeProcess.restype = wintypes.BOOL
k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE,
                                   ctypes.POINTER(wintypes.DWORD)]
STILL_ACTIVE = 259


def pid_alive(pid: int) -> bool:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return False
        return code.value == STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def find_image_base(pid: int) -> int | None:
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return None
    try:
        addr = 0
        while addr < 0x7FFFFFFF0000:
            mbi = MBI()
            n = k32.VirtualQueryEx(h, ctypes.c_void_p(addr),
                                   ctypes.byref(mbi), ctypes.sizeof(mbi))
            if not n:
                break
            size = mbi.RegionSize or 0x1000
            if (mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE
                    and mbi.Protect & EXEC_MASK
                    and (mbi.BaseAddress & 0xFFF) == 0
                    and _is_image(h, mbi.BaseAddress)):
                return int(mbi.BaseAddress)
            addr += size
    finally:
        k32.CloseHandle(h)
    return None


# ------------------------------------------------------------- process find --
def find_powershell(marker: str, timeout: float = 30.0) -> int | None:
    """Return the powershell.exe whose command line carries our unique marker."""
    ps = ["powershell.exe", "-NoProfile", "-NonInteractive",
          "-Command",
          "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | "
          "Where-Object { $_.CommandLine -like '*%s*' } | "
          "Sort-Object CreationDate -Descending | "
          "Select-Object -First 1 -ExpandProperty ProcessId" % marker]
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = subprocess.run(ps, capture_output=True, text=True, timeout=15)
            out = (r.stdout or "").strip().splitlines()
            if out and out[-1].strip().isdigit():
                pid = int(out[-1].strip())
                if pid > 0:
                    return pid
        except Exception:
            pass
        time.sleep(0.5)
    return None


def kill_tree(pid: int) -> None:
    try:
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)],
                       capture_output=True, timeout=30)
    except Exception:
        pass


# ------------------------------------------------------------------ drcov ----
_MOD_RE = None


def parse_drcov(path: Path, base: int | None) -> dict:
    """Parse drcov -dump_text output (DRCOV VERSION 3 layout).

    Text layout:
        Module Table: version 5, count N
        Columns: id, containing_id, start, end, entry, offset, ...
          <id>, <containing_id>, 0x<start>, 0x<end>, ...
        BB Table: N bbs
        module id, start, size:
        module[ <id>]: 0x<offset>,  <size>
    The offset is relative to the module's base; code that was not registered
    as a module gets a synthetic entry whose base is 0, so its offset is the
    absolute address.
    """
    global _MOD_RE
    import re
    if _MOD_RE is None:
        _MOD_RE = re.compile(r"^module\[\s*(\d+)\]:\s*0x([0-9a-fA-F]+),\s*(\d+)")
    try:
        text = path.read_text("utf-8", errors="replace")
    except OSError as exc:
        return {"file": str(path), "error": str(exc)}
    out = {"file": str(path), "size": path.stat().st_size, "bbs": 0,
           "in_image": 0, "targets": {}, "note": None, "modules": 0}
    lines = text.splitlines()
    mod_base: dict[int, int] = {}
    bbs = 0
    hits = {rva: 0 for rva in TARGET_RVAS}
    starts: list[int] = []
    in_table = False
    for ln in lines:
        if ln.startswith("Module Table:"):
            in_table = True
            continue
        if ln.startswith("Columns:"):
            continue
        if ln.startswith("BB Table:"):
            in_table = False
            try:
                out["bbs"] = int(ln.split(":")[1].split()[0])
            except (ValueError, IndexError):
                out["note"] = "unreadable BB count"
            continue
        if in_table and ln.strip() and ln.lstrip()[0].isdigit():
            parts = [p.strip() for p in ln.split(",")]
            try:
                mid = int(parts[0])
                mod_base[mid] = int(parts[2], 16)
            except (ValueError, IndexError):
                pass
            continue
        m = _MOD_RE.match(ln)
        if m:
            mid = int(m.group(1))
            off = int(m.group(2), 16)
            absaddr = mod_base.get(mid, 0) + off
            bbs += 1
            if len(starts) < 200000:
                starts.append(absaddr)
            if base is not None and base <= absaddr < base + IMAGE_SPAN:
                out["in_image"] += 1
                rva = absaddr - base
                for t in TARGET_RVAS:
                    if t <= rva < t + 0x40:
                        hits[t] += 1
    out["modules"] = len(mod_base)
    if not bbs and out["bbs"]:
        out["note"] = "text BB lines not matched"
    out["targets"] = {"0x%x" % k: v for k, v in hits.items() if v}
    if base is not None:
        out["first_abs"] = "0x%x" % min(starts) if starts else None
        out["last_abs"] = "0x%x" % max(starts) if starts else None
    return out


_IFETCH_RE = None


def analyze_view(drrun: Path, tracedir: Path, base: int | None,
                 outdir: Path, timeout: int = 900) -> dict:
    """Run `-tool view` over the recorded trace and summarize instruction PCs.

    The view tool prints one line per trace record, e.g.
        ifetch  4 byte(s) @ 0x00007ffb26adee20 48 83 ec 48  sub $0x48, %rsp
    We stream it and keep counters instead of the whole listing.
    """
    global _IFETCH_RE
    import re
    if _IFETCH_RE is None:
        _IFETCH_RE = re.compile(r"ifetch\s+\d+ byte\(s\) @ 0x([0-9a-fA-F]+)")
    cmd = [str(drrun), "-t", "drmemtrace", "-indir", str(tracedir),
           "-tool", "view"]
    res = {"tracedir": str(tracedir), "total_ifetch": 0, "in_image": 0,
           "distinct_in_image": 0, "targets": {}, "error": None,
           "samples": []}
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True,
                                errors="replace", bufsize=1)
    except OSError as exc:
        res["error"] = str(exc)
        return res
    import threading
    timed_out = {"v": False}

    def _kill():
        timed_out["v"] = True
        try:
            proc.kill()
        except Exception:
            pass

    timer = threading.Timer(timeout, _kill)
    timer.daemon = True
    timer.start()
    hits = {rva: 0 for rva in TARGET_RVAS}
    distinct = set()
    try:
        for line in proc.stdout:
            m = _IFETCH_RE.search(line)
            if not m:
                if line.startswith("ERROR:") and res["error"] is None:
                    res["error"] = line.strip()
                continue
            res["total_ifetch"] += 1
            pc = int(m.group(1), 16)
            if base is not None and base <= pc < base + IMAGE_SPAN:
                res["in_image"] += 1
                rva = pc - base
                distinct.add(rva)
                near = False
                for t in TARGET_RVAS:
                    if t - 0x40 <= rva <= t + 0x40:
                        hits[t] += 1
                        near = True
                if near and len(res["samples"]) < 60:
                    res["samples"].append({"rva": "0x%x" % rva,
                                           "pc": "0x%x" % pc,
                                           "line": line.rstrip()[:220]})
    finally:
        timer.cancel()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
    if timed_out["v"]:
        res["error"] = (res["error"] or "") + \
            f" [view timed out after {timeout}s]"
    res["distinct_in_image"] = len(distinct)
    res["targets"] = {"0x%x" % k: v for k, v in hits.items() if v}
    (outdir / "view-summary.json").write_text(
        json.dumps(res, indent=2, ensure_ascii=False), "utf-8")
    return res


def summarize(outdir: Path, tool: str, base: int | None) -> dict:
    files = []
    total = 0
    for p in sorted(outdir.rglob("*")):
        if p.is_file():
            sz = p.stat().st_size
            total += sz
            files.append({"path": str(p.relative_to(outdir)), "size": sz})
    summary = {"files": files, "bytes": total, "tool": tool, "base": None if base is None else "0x%x" % base}
    if tool == "drcov":
        cov = []
        for p in outdir.rglob("*"):
            if p.is_file() and p.suffix in (".log", ".txt"):
                try:
                    head = p.open("rb").read(64)
                except OSError:
                    continue
                if b"DRCOV VERSION" in head:
                    cov.append(parse_drcov(p, base))
        summary["coverage"] = cov
    return summary


# -------------------------------------------------------------------- main ---
def main() -> int:
    license_value = os.environ.get("HAP_TEST_LICENSE", "")
    if not license_value:
        print("HAP_TEST_LICENSE is not set", file=sys.stderr)
        return 2

    drrun = find_drrun()
    if drrun is None:
        print("drrun.exe not found. Put DynamoRIO under "
              r"C:\Users\Y\Desktop\ART\.artex\tools\dynamorio "
              "or set DRMEM_HOME.", file=sys.stderr)
        return 3

    tool = os.environ.get("DRMEM_TOOL", "drcov").strip().lower()
    # Full (non-filtered) drmemtrace + a tracing window crashes PowerShell's
    # CLR on this OS build, and non-filtered traces fail raw2trace conversion
    # ("invalid cti"). The i-filtered trace records one instruction per PC
    # entry, converts cleanly, and is small enough for a full run.
    ifilter = os.environ.get("DRMEM_IFILTER", "1") == "1"
    after = int(os.environ.get("DRMEM_AFTER", "0"))
    for_n = int(os.environ.get("DRMEM_FOR", "0"))
    max_trace = int(os.environ.get("DRMEM_MAX", "1073741824"))
    hold = int(os.environ.get("DRMEM_HOLD", "20"))
    do_view = os.environ.get("DRMEM_VIEW", "1") == "1"
    run_seconds = int(os.environ.get("RUN_SECONDS", "90"))
    out_root = Path(os.environ.get("DRMEM_OUT", str(DYN / "drmemtrace")))

    DYN.mkdir(exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    outdir = out_root / f"{ts}-{tool}"
    outdir.mkdir(parents=True, exist_ok=True)

    auto = rd.make_auto_script()
    unique = BASE / f"41_auto_drmem_{ts}.ps1"
    if hold > 0:
        # shorten the 60 s keep-alive so the traced process exits on its own
        src = auto.read_text("utf-8-sig", errors="replace")
        src2, n = re.subn(r"Start-Sleep -Seconds 60", f"Start-Sleep -Seconds {hold}", src)
        if n != 1:
            print(f"warning: hold patch matched {n} times; using original", file=sys.stderr)
            shutil.copyfile(auto, unique)
        else:
            unique.write_text(src2, "utf-8-sig")
    else:
        shutil.copyfile(auto, unique)

    cmd = [str(drrun), "-t", tool]
    if tool == "drmemtrace":
        cmd += ["-offline", "-outdir", str(outdir)]
        if ifilter:
            cmd += ["-L0I_filter", "-L0I_size",
                    os.environ.get("DRMEM_L0I_SIZE", "1M")]
        if max_trace > 0:
            cmd += ["-max_trace_size", str(max_trace)]
        if after > 0:
            cmd += ["-trace_after_instrs", str(after)]
        if for_n > 0:
            cmd += ["-trace_for_instrs", str(for_n)]
    elif tool == "drcov":
        cmd += ["-dump_text"]
    else:
        print(f"unsupported DRMEM_TOOL={tool}", file=sys.stderr)
        return 4

    cmd += ["--", str(PS), "-NoProfile", "-ExecutionPolicy", "Bypass",
            "-File", str(unique)]

    print("drrun:", " ".join(cmd))
    print("outdir:", outdir)
    meta = {
        "tool": tool, "after": after, "for": for_n, "run_seconds": run_seconds,
        "ifilter": ifilter, "max_trace": max_trace, "hold": hold,
        "cmd": cmd, "started": ts, "drrun": str(drrun),
        "license_present": bool(license_value),
        "local_dll": os.environ.get("LOCAL_DLL") == "1",
        "dll_url": os.environ.get("DLL_URL"),
    }

    out_log = (outdir / "drrun.stdout.txt").open("w", encoding="utf-8")
    err_log = (outdir / "drrun.stderr.txt").open("w", encoding="utf-8")
    proc = subprocess.Popen(cmd, cwd=str(outdir), env=dr_env(),
                            stdout=out_log, stderr=err_log, text=True)

    pid = find_powershell(unique.name, timeout=30.0)
    if pid is None:
        print("powershell child not found (drrun failed?)", file=sys.stderr)
    else:
        print(f"powershell pid={pid}")
        (DYN / "drmem_pid.txt").write_text(str(pid), "utf-8")

    base = None
    base_path = DYN / "drmem_base.txt"
    if pid is not None:
        base_path.write_text("", "utf-8")

    deadline = time.time() + run_seconds
    with base_path.open("a", encoding="utf-8") as bf:
        bf.write(f"pid={pid} tool={tool} ts={ts}\n")
        last_note = 0.0
        while time.time() < deadline:
            if pid is not None and base is None:
                try:
                    cand = find_image_base(pid)
                except Exception:
                    cand = None
                if cand is not None:
                    base = cand
                    bf.write(f"base=0x{base:x} found_at={time.strftime('%H:%M:%S')}\n")
                    bf.flush()
                    print(f"image base=0x{base:x}")
            if pid is not None and not pid_alive(pid):
                print("target exited", flush=True)
                break
            if time.time() - last_note > 10:
                last_note = time.time()
                print(f"  ... {int(deadline - time.time())}s left, "
                      f"base={'0x%x' % base if base else 'not found'}", flush=True)
            time.sleep(0.5)

    if pid is not None and pid_alive(pid):
        print(f"deadline reached; killing {pid}", flush=True)
        kill_tree(pid)
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()
    out_log.close()
    err_log.close()

    summary = summarize(outdir, tool, base)
    if tool == "drmemtrace" and do_view and base is not None and pid is not None:
        tdirs = [p for p in outdir.iterdir()
                 if p.is_dir() and p.name.startswith("drmemtrace")]
        if tdirs:
            mlog = tdirs[0] / "raw" / "modules.log"
            if not mlog.exists() or mlog.stat().st_size == 0:
                summary["view"] = {
                    "error": "modules.log missing/empty "
                             "(tracer aborted or run incomplete; no view analysis)"}
            else:
                print("view: analyzing trace (this can take a while) ...", flush=True)
                summary["view"] = analyze_view(
                    drrun, tdirs[0], base, outdir,
                    timeout=int(os.environ.get("DRMEM_VIEW_TIMEOUT", "900")))
    meta["pid"] = pid
    meta["base"] = None if base is None else "0x%x" % base
    meta["finished"] = time.strftime("%Y%m%d-%H%M%S")
    meta["summary"] = summary
    (outdir / "run.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False),
                                     "utf-8")

    print("\n=== artifacts ===")
    for f in summary["files"]:
        print(f"  {f['size']:>14,}  {f['path']}")
    print(f"  total {summary['bytes']:,} bytes")
    for cov in summary.get("coverage", []):
        print(f"\n[cov] {cov['file']}: bbs={cov.get('bbs')} "
              f"in_image={cov.get('in_image')} targets={cov.get('targets')}")
        if cov.get("note"):
            print(f"      note: {cov['note']}")
    view = summary.get("view")
    if view and "total_ifetch" not in view:
        print(f"\n[view] {view.get('error')}")
    elif view:
        print(f"\n[view] ifetch={view['total_ifetch']:,} "
              f"in_image={view['in_image']:,} "
              f"distinct_in_image={view['distinct_in_image']:,} "
              f"targets={view['targets']}")
        for s in view.get("samples", [])[:12]:
            print(f"       {s['rva']}: {s['line']}")
        if view.get("error"):
            print(f"       error: {view['error']}")
    print("\nrun.json:", outdir / "run.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
