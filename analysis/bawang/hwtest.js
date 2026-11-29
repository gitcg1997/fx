"use strict";
function log(t, o) { send(Object.assign({ tag: t }, o)); }
const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const SetThreadContext = new NativeFunction(exp("SetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);

const CTX = 0x4D0;
const tids = Process.enumerateThreads();
log("threads", { ids: tids.map(function (t) { return t.id; }) });
tids.forEach(function (t) {
    let h = null;
    try { h = OpenThread(0x001A, 0, t.id); } catch (e) { log("open-err", { tid: t.id, err: String(e) }); return; }
    if (h.isNull()) { log("open-null", { tid: t.id }); return; }
    let r;
    try { r = SuspendThread(h); log("suspend", { tid: t.id, r: r }); } catch (e) { log("susp-err", { tid: t.id, err: String(e) }); }
    const buf = Memory.alloc(CTX);
    buf.writeByteArray(new Uint8Array(CTX));
    buf.writeU32(0x30, 0x00100013);
    try { r = GetThreadContext(h, buf); log("getctx", { tid: t.id, r: r }); } catch (e) { log("getctx-err", { tid: t.id, err: String(e) }); }
    try {
        buf.add(0x48).writePointer(ptr("0x1000"));
        const lo = buf.add(0x70).readU32() | 1;
        buf.add(0x70).writeU32(lo);
        r = SetThreadContext(h, buf); log("setctx", { tid: t.id, r: r });
    } catch (e) { log("setctx-err", { tid: t.id, err: String(e) }); }
    try { r = ResumeThread(h); log("resume", { tid: t.id, r: r }); } catch (e) { log("res-err", { tid: t.id, err: String(e) }); }
    try { CloseHandle(h); } catch (e) {}
});
log("done", {});
