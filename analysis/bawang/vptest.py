"""Check VirtualProtect semantics inside a Frida agent (notepad)."""
import time
from pathlib import Path

import frida

BASE = Path(__file__).resolve().parent


def main() -> int:
    pid = frida.spawn([r"C:\Windows\System32\notepad.exe"])
    session = frida.attach(pid)
    script = session.create_script((BASE / "vptest.js").read_text("utf-8"))
    script.on("message", lambda m, d: print(m.get("payload") if m.get("type") == "send" else m))
    script.load()
    frida.resume(pid)
    time.sleep(3)
    frida.kill(pid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
