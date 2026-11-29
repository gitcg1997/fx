"use strict";
function log(t, o) { send(Object.assign({ tag: t, ts: new Date().toISOString() }, o)); }
const k32 = Process.getModuleByName("kernel32.dll");
const VirtualProtect = new NativeFunction(k32.getExportByName("VirtualProtect"), "int",
    ["pointer", "ulong", "uint32", "pointer"]);
const GetLastError = new NativeFunction(k32.getExportByName("GetLastError"), "uint32", []);

function call(addr, prot, label) {
    const old = Memory.alloc(4);
    const ret = VirtualProtect(addr, 0x1000, prot, old);
    const err = GetLastError();
    log("vp", { label: label, addr: addr.toString(), ret: ret, err: err, old: old.readU32() });
}

const buf = Memory.alloc(0x2000);
call(buf, 0x40, "frida-alloc-rwx");
call(buf, 0x20, "frida-alloc-rx");
call(buf, 0x04, "frida-alloc-rw");

const main = Process.getModuleByName("notepad.exe");
call(main.base.add(0x1000), 0x40, "notepad-text-page");
call(main.base.add(0x1000), 0x20, "notepad-text-page-rx");

log("done", {});
