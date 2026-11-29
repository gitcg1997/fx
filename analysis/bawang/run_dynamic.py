"""Dynamic run of the 41.ps1 loader under Frida, with network/registry hooks.

- generates 41_auto.ps1 (Read-Host replaced by $env:HAP_TEST_LICENSE)
- spawns 64-bit powershell.exe suspended, attaches Frida, resumes
- logs API calls to dyn/frida.log (JSONL)
- runs PE-sieve on the pid to dump manually-mapped images
- kills the process at the end

Usage: set HAP_TEST_LICENSE, then: python run_dynamic.py
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import frida

BASE = Path(__file__).resolve().parent
DYN = BASE / "dyn"
PS = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
PESIEVE = Path(r"C:\Users\Y\Desktop\ART\.artex\tools\pesieve\pe-sieve64.exe")
RUN_SECONDS = int(os.environ.get("RUN_SECONDS", "75"))
DUMP_AT = int(os.environ.get("DUMP_AT", "55"))


def make_auto_script() -> Path:
    src = (BASE / "41.ps1").read_text("utf-8", errors="replace")
    patched, n1 = re.subn(
        r"(?m)^\$License = \(Read-Host \(ConvertFrom-HapUnicodeText '[^']*'\)\)\.Trim\(\)\s*$",
        '$License = ([string]$env:HAP_TEST_LICENSE).Trim()',
        src,
    )
    if n1 != 1:
        raise SystemExit(f"Read-Host replacement failed (matches={n1})")
    patched, n2 = re.subn(
        r"(?m)^\$License = \$null\s*$",
        "$License = $null\nif ($MapResult) { Write-Host 'ARTEX: mapped, holding'; Start-Sleep -Seconds 60 }",
        patched,
    )
    if n2 != 1:
        raise SystemExit(f"hold insertion failed (matches={n2})")
    if os.environ.get("DLL_URL"):
        url = os.environ["DLL_URL"]
        patched, n3 = re.subn(
            r'(Start-SelfInjection -DllUrl ")https://[^"]+(")',
            lambda m: m.group(1) + url + m.group(2),
            patched,
        )
        if n3 != 1:
            raise SystemExit(f"dll url override failed (matches={n3})")
    if os.environ.get("LOCAL_DLL") == "1":
        local = BASE / "orig" / "41.dll"
        if not local.exists():
            raise SystemExit(f"LOCAL_DLL requested but missing: {local}")
        repl = "$dllData = [System.IO.File]::ReadAllBytes('%s')" % str(local)
        patched, n3 = re.subn(
            r"(?m)^(\s*)\$dllData = Download-Dll -Url \$DllUrl\s*$",
            lambda m: m.group(1) + repl,
            patched,
        )
        if n3 != 1:
            raise SystemExit(f"local dll override failed (matches={n3})")
    out = BASE / "41_auto.ps1"
    out.write_text(patched, "utf-8-sig")
    return out


def main() -> int:
    license_value = os.environ.get("HAP_TEST_LICENSE", "")
    if not license_value:
        print("HAP_TEST_LICENSE is not set", file=sys.stderr)
        return 2

    DYN.mkdir(exist_ok=True)
    for old in DYN.iterdir():
        # keep PE-sieve dumps from earlier runs; only reset our own logs
        if old.name in ("frida.log", "pid.txt", "pesieve.stdout.txt", "pesieve.stderr.txt"):
            old.unlink()

    auto = make_auto_script()
    log_path = DYN / "frida.log"
    log = log_path.open("w", encoding="utf-8", buffering=1)

    argv = [str(PS), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(auto)]
    env = dict(os.environ)
    pid = frida.spawn(argv, env=env)
    (DYN / "pid.txt").write_text(str(pid), "utf-8")
    print(f"spawned pid={pid}")

    session = frida.attach(pid)
    script = session.create_script((BASE / "hooks_net.js").read_text("utf-8"))

    dumpdir = DYN / "frida_dumps"
    dumpdir.mkdir(exist_ok=True)
    ext_script = None
    if os.environ.get("RUN_EXT") == "1":
        ext_src = (BASE / "hooks_ext.js").read_text("utf-8")
        ext_src = ext_src.replace("__LICENSE__", json.dumps(license_value))
        ext_script = session.create_script(ext_src)

    login_script = None
    if os.environ.get("LOGIN_HOOKS") == "1":
        login_src = (BASE / "hooks_login.js").read_text("utf-8")
        force = "true" if os.environ.get("FORCE_LOGIN") == "1" else "false"
        forceall = "true" if os.environ.get("FORCE_ALL") == "1" else "false"
        forceexp = "true" if os.environ.get("FORCE_EXPIRY") == "1" else "false"
        mode = os.environ.get("HOOK_MODE", "full")
        delay = os.environ.get("HOOK_DELAY_MS", "0")
        login_src = (login_src.replace("__FORCE_EXPIRY__", forceexp)
                     .replace("__FORCEALL__", forceall)
                     .replace("__FORCE__", force)
                     .replace("__MODE__", json.dumps(mode))
                     .replace("__DELAY_MS__", delay))
        login_script = session.create_script(login_src)

    exit_script = None
    if os.environ.get("EXIT_HOOKS") == "1":
        exit_script = session.create_script((BASE / "hooks_exit.js").read_text("utf-8"))

    hwbp_script = None
    if os.environ.get("HWBP") == "1":
        hw_src = (BASE / "hooks_hwbp.js").read_text("utf-8")
        hw_src = hw_src.replace("__HW_TARGET__", json.dumps(os.environ.get("HW_TARGET", "result")))
        hwbp_script = session.create_script(hw_src)
    elif os.environ.get("HWBP2") == "1":
        hw_src = (BASE / "hooks_hwbp2.js").read_text("utf-8")
        targets = [t.strip() for t in os.environ.get("HW_TARGETS", "result").split(",") if t.strip()]
        hw_src = hw_src.replace("__HW_TARGETS__", json.dumps(targets))
        hwbp_script = session.create_script(hw_src)
    elif os.environ.get("BR") == "1":
        hwbp_script = session.create_script((BASE / "hooks_br.js").read_text("utf-8"))
    elif os.environ.get("PROBE") == "1":
        pr_src = (BASE / "hooks_probe.js").read_text("utf-8")
        pr_src = pr_src.replace("__TARGET_RVA__", os.environ.get("TARGET_RVA", "0x0EF70"))
        pr_src = pr_src.replace("__ARM_DELAY_MS__", os.environ.get("ARM_DELAY_MS", "3000"))
        hwbp_script = session.create_script(pr_src)
    elif os.environ.get("BOX") == "1":
        hwbp_script = session.create_script((BASE / "hooks_box.js").read_text("utf-8"))
    elif os.environ.get("SAMPLE") == "1":
        hwbp_script = session.create_script((BASE / "hooks_sample.js").read_text("utf-8"))
    elif os.environ.get("SAMPLE2") == "1":
        hwbp_script = session.create_script((BASE / "hooks_sample2.js").read_text("utf-8"))
    elif os.environ.get("CPU") == "1":
        hwbp_script = session.create_script((BASE / "hooks_cpu.js").read_text("utf-8"))
    elif os.environ.get("TRACE") == "1":
        hwbp_script = session.create_script((BASE / "hooks_trace.js").read_text("utf-8"))
    elif os.environ.get("PATCH") == "1":
        pa_src = (BASE / "hooks_patch.js").read_text("utf-8")
        pa_src = pa_src.replace("__PATCH_RVA__", os.environ.get("PATCH_RVA", "0xF4D5"))
        pa_src = pa_src.replace("__CTRL_RVA__", os.environ.get("CTRL_RVA", "0x200"))
        pa_src = pa_src.replace("__QUERY_RVA__", os.environ.get("QUERY_RVA", "-1"))
        hwbp_script = session.create_script(pa_src)

    def write_dump(payload, data):
        if not data:
            return
        label = payload.get("label", "dump")
        base = payload.get("base", "0")
        out = dumpdir / f"{label}_{base}.bin"
        out.write_bytes(bytes(data))
        print("  dumped", out.name, len(data), payload.get("size"))

    def on_message(message, data):
        if message.get("type") == "send":
            payload = message.get("payload", {})
            if payload.get("tag") == "dump":
                write_dump(payload, data)
                return
            log.write(json.dumps(payload, ensure_ascii=False) + "\n")
            tag = payload.get("tag")
            if tag not in (None, "ready", "hook", "miss"):
                print("  ", tag, {k: v for k, v in payload.items() if k not in ("tag", "ts")})
        elif message.get("type") == "error":
            log.write(json.dumps({"tag": "frida-error", "err": message.get("stack") or message}) + "\n")

    def on_message_ext(message, data):
        if message.get("type") == "send":
            payload = message.get("payload", {})
            if payload.get("tag") == "dump":
                write_dump(payload, data)
                return
            log.write(json.dumps(payload, ensure_ascii=False) + "\n")
            tag = payload.get("tag")
            if tag not in (None, "ext-ready"):
                print("  [ext]", tag, {k: v for k, v in payload.items() if k not in ("tag", "ts")})
        elif message.get("type") == "error":
            log.write(json.dumps({"tag": "frida-ext-error", "err": message.get("stack") or message}) + "\n")

    script.on("message", on_message)
    if ext_script is not None:
        ext_script.on("message", on_message_ext)
    if login_script is not None:
        login_script.on("message", on_message_ext)
    if exit_script is not None:
        exit_script.on("message", on_message_ext)
    if hwbp_script is not None:
        hwbp_script.on("message", on_message_ext)
    state = {"alive": True}

    def on_detached(*args):
        state.update(alive=False)
        info = {"tag": "detached", "args": [str(a) for a in args]}
        try:
            log.write(json.dumps(info) + "\n")
        except Exception:
            pass
        print("detached:", info["args"])

    session.on("detached", on_detached)
    script.load()
    if ext_script is not None:
        ext_script.load()
    if login_script is not None:
        login_script.load()
    if exit_script is not None:
        exit_script.load()
    if hwbp_script is not None:
        hwbp_script.load()
    frida.resume(pid)
    print("resumed; hooks active")

    dumped = False
    for second in range(RUN_SECONDS):
        time.sleep(1)
        if not state["alive"]:
            alive = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"],
                                   capture_output=True, text=True).stdout.strip()
            print(f"process {pid} detached after {second + 1}s; still alive: {str(pid) in alive}")
            break
        if second == DUMP_AT and not dumped:
            if PESIEVE.exists():
                outdir = DYN / "pesieve"
                outdir.mkdir(exist_ok=True)
                cmd = [str(PESIEVE), "/pid", str(pid), "/dmode", "3", "/imp", "3",
                       "/dir", str(outdir), "/quiet"]
                print("pe-sieve:", " ".join(cmd))
                try:
                    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                    (DYN / "pesieve.stdout.txt").write_text(r.stdout or "", "utf-8")
                    (DYN / "pesieve.stderr.txt").write_text(r.stderr or "", "utf-8")
                    print(r.stdout.strip()[-800:])
                except Exception as exc:
                    print("pe-sieve failed:", exc)
            else:
                print("pe-sieve missing:", PESIEVE)
            dumped = True

    log.close()
    try:
        frida.kill(pid)
        print(f"killed {pid}")
    except Exception as exc:
        print("kill:", exc)
    print("logs:", DYN)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
