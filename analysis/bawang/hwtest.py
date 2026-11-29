"""Minimal DR-arming test on notepad to debug GetThreadContext/SetThreadContext."""
import time
from pathlib import Path

import frida

BASE = Path(__file__).resolve().parent
NOTEPAD = r"C:\Windows\System32\notepad.exe"


def main() -> int:
    pid = frida.spawn([NOTEPAD])
    print("pid", pid)
    session = frida.attach(pid)
    script = session.create_script((BASE / "hwtest.js").read_text("utf-8"))
    script.on("message", lambda m, d: print(m.get("payload") if m.get("type") == "send" else m))
    script.load()
    frida.resume(pid)
    time.sleep(3)
    try:
        frida.kill(pid)
    except Exception as exc:
        print("kill", exc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
