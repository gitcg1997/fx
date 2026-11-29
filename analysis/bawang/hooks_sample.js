// Sampler: suppress MessageBox, and sample the login thread's RIP while the
// 388-byte response is being processed. No code memory is modified.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_RSP = 0x98, OFF_RIP = 0xF8;
const CTX_CONTROL = 0x00100001;
const THREAD_ACCESS = 0x000A;   // SUSPEND_RESUME | GET_CONTEXT

const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);

// ---- dialog suppression ----------------------------------------------------
function wide(p, max) {
    try { return p.isNull() ? null : p.readUtf16String(max || 300); } catch (e) { return null; }
}
let boxes = 0;
const cbW = new NativeCallback(function (hwnd, text, cap, type) {
    boxes++;
    try {
        log("box-suppressed", { n: boxes, fn: "MessageBoxW", text: wide(text), cap: wide(cap), type: type });
    } catch (e) {}
    return 1;
}, "int", ["pointer", "pointer", "pointer", "uint32"]);
function install(mod, name, cb) {
    let p = null;
    try { p = Process.getModuleByName(mod).getExportByName(name); } catch (e) {}
    if (p === null) { log("box-miss", { mod: mod, fn: name }); return; }
    try {
        Interceptor.replace(p, cb);
        log("box-replaced", { mod: mod, fn: name });
    } catch (e) { log("box-replace-err", { mod: mod, fn: name, err: String(e) }); }
}
install("user32.dll", "MessageBoxW", cbW);
install("kernel32.dll", "MessageBoxW", cbW);

// ---- base detection --------------------------------------------------------
function looksLikeImage(b) {
    try {
        if (!b.and(0xfff).equals(0)) return false;
        if (b.readU16() !== 0x5a4d) return false;
        const pe = b.add(b.add(0x3c).readU32()).readU32();
        if (pe !== 0x00004550) return false;
        return b.add(0x425f0).readUtf16String(23) === "HAP.PureEngine.Lease.v4";
    } catch (e) { return false; }
}

let base = null, baseAt = 0, recvTid = 0;
const hist = {};
let samples = 0, inImage = 0, lastFlush = 0, stop = false;

function sampleOnce() {
    if (recvTid === 0) return;
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, recvTid);
        if (h.isNull()) return;
        if (SuspendThread(h) === 0xFFFFFFFF) { CloseHandle(h); return; }
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_CONTROL);
        if (GetThreadContext(h, buf) !== 0) {
            const rip = buf.add(OFF_RIP).readPointer();
            const rsp = buf.add(OFF_RSP).readPointer();
            samples++;
            if (base !== null && rip.compare(base) >= 0 && rip.compare(base.add(0x318449f)) < 0) {
                inImage++;
                const rva = "0x" + rip.sub(base).toString(16);
                if (!hist[rva]) hist[rva] = { n: 0, rsp: rsp.toString() };
                hist[rva].n++;
            }
        }
        ResumeThread(h);
        CloseHandle(h);
    } catch (e) {
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
    }
}

setInterval(sampleOnce, 5);

setInterval(function () {
    const t = baseAt === 0 ? 0 : Date.now() - baseAt;
    if (t > 30000) stop = true;
    if (stop || t - lastFlush < 2000) return;
    lastFlush = t;
    const top = Object.keys(hist).map(function (k) { return [k, hist[k].n]; })
        .sort(function (a, b) { return b[1] - a[1]; }).slice(0, 25);
    log("sample-flush", { t_ms: t, samples: samples, in_image: inImage, boxes: boxes, top: top });
}, 500);

let pending = null, pendingTid = 0;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b; baseAt = Date.now(); recvTid = pendingTid;
        log("sample-base", { base: b.toString(), recv_tid: recvTid });
    }
}, 25);

Interceptor.attach(Module.getGlobalExportByName("recv"), {
    onLeave(ret) {
        try {
            if (ret.toInt32() <= 0) return;
            if (base !== null) return;
            const ra = this.returnAddress;
            if (!ra.toString().endsWith("c6e")) return;
            const cand = ra.sub(0x75C6E);
            if (looksLikeImage(cand)) { pending = cand; pendingTid = this.threadId; }
        } catch (e) {}
    }
});

log("sample-ready", {});
