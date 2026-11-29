"""Disassemble a region of the PE-sieve dump by image RVA.

Usage: python disas.py <dump.dll> <hex_rva> [count] [--back bytes]
"""
import sys

import capstone

DUMP = "dyn/pesieve/process_40704/205d0000.dll"
BASE = 0x205d0000


def main() -> int:
    dump = sys.argv[1] if len(sys.argv) > 1 else DUMP
    rva = int(sys.argv[2], 16) if len(sys.argv) > 2 else 0x142D64A
    count = int(sys.argv[3]) if len(sys.argv) > 3 else 80
    back = 0
    if "--back" in sys.argv:
        back = int(sys.argv[sys.argv.index("--back") + 1])
    data = open(dump, "rb").read()
    start = rva - back
    code = data[start:start + 4096]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    shown = 0
    for ins in md.disasm(code, BASE + start):
        off = ins.address - BASE
        mark = " <== HERE" if rva <= off < rva + ins.size or off <= rva < off + ins.size else ""
        print(f"{off:08x}  {ins.bytes.hex():<20} {ins.mnemonic:<8} {ins.op_str}{mark}")
        shown += 1
        if shown >= count:
            break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
