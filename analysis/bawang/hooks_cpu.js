// CPU-time profiler per thread + dialog suppression.
// Finds which threads actually do the work during the login window, then samples
// the busiest thread's RIP once per tick.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);
const GetThreadTimes = new NativeFunction(exp("GetThreadTimes"), "int",
    ["pointer", "pointer", "pointer", "pointer", "pointer"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);

const THREAD_QUERY_INFORMATION = 0x0040;
const THREAD_ACCESS = 0x000A;
const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_RIP = 0xF8;
const CTX_CONTROL = 0x00100001;

// ---- dialog suppression ----------------------------------------------------
function wide(p, max) {
    try { return p.isNull() ? null : p.readUtf16String(max || 300); } catch (e) { return null; }
}
let boxes = 0;
const cbW = new NativeCallback(function (hwnd, text, cap, type) {
    boxes++;
    try { log("box-suppressed", { n: boxes, text: wide(text), cap: wide(cap), type: type }); } catch (e) {}
    return 1;
}, "int", ["pointer", "pointer", "pointer", "uint32"]);
try {
    Interceptor.replace(Process.getModuleByName("user32.dll").getExportByName("MessageBoxW"), cbW);
    log("box-replaced", {});
} catch (e) { log("box-replace-err", { err: String(e) }); }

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

let base = null, baseAt = 0;

function threadTimes(tid) {
    let h = null;
    try {
        h = OpenThread(THREAD_QUERY_INFORMATION, 0, tid);
        if (h.isNull()) return null;
        const buf = Memory.alloc(40);
        if (GetThreadTimes(h, buf, buf.add(8), buf.add(16), buf.add(24)) === 0) return null;
        const kernel = buf.add(16).readU64().valueOf();
        const user = buf.add(24).readU64().valueOf();
        return kernel + user;   // 100ns units
    } catch (e) { return null; }
    finally { if (h !== null) try { CloseHandle(h); } catch (e2) {} }
}

function sampleRip(tid) {
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, tid);
        if (h.isNull()) return null;
        if (SuspendThread(h) === 0xFFFFFFFF) { CloseHandle(h); return null; }
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_CONTROL);
        let rip = null;
        if (GetThreadContext(h, buf) !== 0) {
            const p = buf.add(OFF_RIP).readPointer();
            rip = p.toString();
            if (base !== null && p.compare(base) >= 0 && p.compare(base.add(0x318449f)) < 0) {
                rip += "(rva 0x" + p.sub(base).toString(16) + ")";
            }
        }
        ResumeThread(h);
        CloseHandle(h);
        return rip;
    } catch (e) {
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
        return null;
    }
}

let prev = {};
setInterval(function () {
    if (base === null) return;
    const t = Date.now() - baseAt;
    if (t > 30000) return;
    const rows = [];
    Process.enumerateThreads().forEach(function (th) {
        if (th.id === Process.getCurrentThreadId()) return;
        const v = threadTimes(th.id);
        if (v === null) return;
        const p = prev[th.id];
        prev[th.id] = v;
        if (p === undefined) return;
        const d = (v - p) / 10000;   // ms of CPU in this second
        if (d > 0) rows.push({ tid: th.id, cpu_ms: Math.round(d) });
    });
    rows.sort(function (a, b) { return b.cpu_ms - a.cpu_ms; });
    const top = rows.slice(0, 6);
    top.forEach(function (r) { r.rip = sampleRip(r.tid); });
    log("cpu", { t_ms: t, top: top, boxes: boxes });
}, 1000);

let pending = null;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b; baseAt = Date.now();
        log("cpu-base", { base: b.toString() });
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
            if (looksLikeImage(cand)) pending = cand;
        } catch (e) {}
    }
});

log("cpu-ready", {});
