"""Clean run of the 41.ps1 loader: no Frida, no DynamoRIO, no hypervisor.

Answers one question only: with a given card key and a clean machine, does the
client actually reach the login server and complete the handshake?

Observation is external (no code injection, no debugger):
  - process liveness via GetExitCodeProcess
  - manual-mapped image base via VirtualQueryEx + MZ + lease string
  - TCP state for 103.99.106.69:16000 via netstat
  - visible top-level windows of the target pid via EnumWindows

Usage:
    $env:HAP_TEST_LICENSE='<valid key>'
    python -u run_clean.py

Env: LOCAL_DLL=1 / DLL_URL=..., RUN_SECONDS=90, SERVER_PORT=16000.
Writes dyn/clean_run/<timestamp>/run.log and summary.json.
"""
from __future__ import annotations

import ctypes
import json
import os
import re
import subprocess
import sys
import time
from ctypes import wintypes
from pathlib import Path

import run_dynamic as rd

BASE = rd.BASE
DYN = rd.DYN
PS = rd.PS

# ---- external observation ----------------------------------------------------
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = wintypes.HANDLE
k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
k32.CloseHandle.argtypes = [wintypes.HANDLE]
k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
k32.GetExitCodeProcess.restype = wintypes.BOOL
k32.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                               ctypes.c_void_p, ctypes.c_size_t]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
                                  ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
k32.ReadProcessMemory.restype = wintypes.BOOL

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.EnumWindows.argtypes = [ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND,
                                                  wintypes.LPARAM),
                               wintypes.LPARAM]
user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND,
                                            ctypes.POINTER(wintypes.DWORD)]
user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
user32.IsWindowVisible.argtypes = [wintypes.HWND]

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
STILL_ACTIVE = 259
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
EXEC_MASK = 0x00F0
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


def pid_alive(pid: int) -> bool:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return False
    try:
        code = wintypes.DWORD(0)
        return bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and \
            code.value == STILL_ACTIVE
    finally:
        k32.CloseHandle(h)


def exit_code(pid: int) -> int | None:
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        code = wintypes.DWORD(0)
        if k32.GetExitCodeProcess(h, ctypes.byref(code)):
            return code.value
        return None
    finally:
        k32.CloseHandle(h)


def _read(h, addr: int, size: int) -> bytes | None:
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size,
                                 ctypes.byref(got)) or got.value != size:
        return None
    return buf.raw


def _is_image(h, base: int) -> bool:
    if _read(h, base, 2) != b"MZ":
        return False
    raw = _read(h, base + LEASE_RVA, 64)
    if raw is None:
        return False
    try:
        return raw.decode("utf-16-le").startswith(LEASE)
    except UnicodeDecodeError:
        return False


def find_image_base(pid: int) -> int | None:
    h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return None
    try:
        addr = 0
        while addr < 0x7FFFFFFF0000:
            mbi = MBI()
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr),
                                      ctypes.byref(mbi), ctypes.sizeof(mbi)):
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


def windows_of(pid: int) -> list[dict]:
    out = []

    def cb(hwnd, _):
        try:
            if not user32.IsWindowVisible(hwnd):
                return True
            wpid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
            if wpid.value != pid:
                return True
            title = ctypes.create_unicode_buffer(512)
            cls = ctypes.create_unicode_buffer(256)
            user32.GetWindowTextW(hwnd, title, 512)
            user32.GetClassNameW(hwnd, cls, 256)
            if title.value.strip():
                out.append({"title": title.value, "class": cls.value,
                            "hwnd": hex(hwnd)})
        except Exception:
            pass
        return True

    user32.EnumWindows(ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND,
                                          wintypes.LPARAM)(cb), 0)
    return out


def tcp_states(pid: int, port: int) -> list[dict]:
    try:
        r = subprocess.run(["netstat", "-ano", "-p", "tcp"],
                           capture_output=True, text=True, timeout=15)
    except Exception as exc:
        return [{"error": str(exc)}]
    out = []
    for ln in (r.stdout or "").splitlines():
        if f":{port}" not in ln:
            continue
        parts = ln.split()
        if len(parts) < 5:
            continue
        if parts[-1] != str(pid):
            continue
        out.append({"local": parts[1], "remote": parts[2], "state": parts[3]})
    return out


def main() -> int:
    key = os.environ.get("HAP_TEST_LICENSE", "")
    if not key:
        print("HAP_TEST_LICENSE is not set", file=sys.stderr)
        return 2
    run_seconds = int(os.environ.get("RUN_SECONDS", "90"))
    port = int(os.environ.get("SERVER_PORT", "16000"))

    ts = time.strftime("%Y%m%d-%H%M%S")
    outdir = DYN / "clean_run" / ts
    outdir.mkdir(parents=True, exist_ok=True)
    log_path = outdir / "run.log"

    auto = rd.make_auto_script()
    cmd = [str(PS), "-NoProfile", "-ExecutionPolicy", "Bypass",
           "-File", str(auto)]
    env = dict(os.environ)

    lines: list[str] = []
    events: list[dict] = []

    def log(msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        lines.append(line)
        print(line, flush=True)
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    log(f"cmd={' '.join(cmd)}")
    log(f"hold={os.environ.get('RUN_SECONDS', '90')}s port={port} "
        f"local_dll={os.environ.get('LOCAL_DLL') == '1'}")
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)
    pid = proc.pid
    log(f"pid={pid}")

    base = None
    seen_tcp: set[str] = set()
    seen_win: set[str] = set()
    exit_at = None
    deadline = time.time() + run_seconds
    last_net = 0.0
    last_win = 0.0
    last_probe = 0.0

    while time.time() < deadline:
        if not pid_alive(pid):
            exit_at = time.strftime("%H:%M:%S")
            log("target exited")
            break
        now = time.time()
        if base is None and now - last_probe >= 0.5:
            last_probe = now
            cand = find_image_base(pid)
            if cand is not None:
                base = cand
                ev = {"t": time.strftime("%H:%M:%S"), "event": "image_base",
                      "base": "0x%x" % cand}
                events.append(ev)
                log(f"image base=0x{cand:x}")
        if now - last_net >= 1.0:
            last_net = now
            for c in tcp_states(pid, port):
                key_s = json.dumps(c, sort_keys=True)
                if key_s not in seen_tcp:
                    seen_tcp.add(key_s)
                    events.append({"t": time.strftime("%H:%M:%S"),
                                   "event": "tcp", **c})
                    log(f"tcp {c}")
        if now - last_win >= 0.7:
            last_win = now
            for w in windows_of(pid):
                key_s = w["title"] + "|" + w["class"]
                if key_s not in seen_win:
                    seen_win.add(key_s)
                    events.append({"t": time.strftime("%H:%M:%S"),
                                   "event": "window", **w})
                    log(f"window class={w['class']!r} title={w['title']!r}")
        time.sleep(0.3)

    if pid_alive(pid):
        log("deadline reached; terminating target")
        try:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(pid)],
                           capture_output=True, timeout=30)
        except Exception:
            pass
    code = exit_code(pid)
    summary = {
        "pid": pid, "base": None if base is None else "0x%x" % base,
        "exit_code": None if code is None else "%08x" % (code & 0xFFFFFFFF),
        "exited_at": exit_at, "events": events,
        "connected": any(e.get("state") == "ESTABLISHED" for e in events),
        "windows": [e for e in events if e.get("event") == "window"],
    }
    (outdir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), "utf-8")
    log(f"exit_code={summary['exit_code']} base={summary['base']} "
        f"connected={summary['connected']}")
    log(f"summary: {outdir / 'summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
