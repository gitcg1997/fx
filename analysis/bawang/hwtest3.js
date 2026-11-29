"use strict";
function log(t, o) { send(Object.assign({ tag: t }, o)); }
const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32","int","uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer","pointer"]);
const SetThreadContext = new NativeFunction(exp("SetThreadContext"), "int", ["pointer","pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);
const target = exp("GetCurrentThreadId");
log("target", { t: target.toString() });

Process.setExceptionHandler(function (d) {
    if (d.type === "single-step") {
        if (d.context.pc.equals(target)) {
            log("hit", { rip: d.context.pc.toString() });
            d.context.rax = ptr(0xdead);
            const sp = d.context.sp, ret = sp.readPointer();
            d.context.sp = sp.add(8); d.context.pc = ret;
            return true;
        }
        return false;
    }
    return false;
});

const CTX = 0x4D0, OFF_CF = 0x30, OFF_DR0 = 0x48, OFF_DR7 = 0x70;
function arm(tid) {
    const h = OpenThread(0x1A, 0, tid);
    if (h.isNull()) { log("open-null", { tid: tid }); return; }
    SuspendThread(h);
    const buf = Memory.alloc(CTX);
    buf.writeByteArray(new Uint8Array(CTX));
    buf.add(OFF_CF).writeU32(0x00100013);
    let ok = false;
    if (GetThreadContext(h, buf) !== 0) {
        buf.add(OFF_DR0).writePointer(target);
        buf.add(OFF_DR7).writeU32(buf.add(OFF_DR7).readU32() | 1);
        ok = SetThreadContext(h, buf) !== 0;
        log("arm", { tid: tid, ok: ok, dr7: buf.add(OFF_DR7).readU32() });
    } else { log("getctx-fail", { tid: tid }); }
    ResumeThread(h); CloseHandle(h);
}
Process.enumerateThreads().forEach(function (t) { arm(t.id); });

setTimeout(function () {
    try {
        const fn = new NativeFunction(target, "uint32", []);
        const r = fn();
        log("call-result", { r: r });
    } catch (e) { log("call-err", { e: String(e) }); }
    log("done", {});
}, 300);
