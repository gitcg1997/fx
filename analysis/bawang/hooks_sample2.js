// All-thread RIP sampler (round-robin) for the login window.
// Dialogs are suppressed so the login thread keeps running.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_RIP = 0xF8;
const CTX_CONTROL = 0x00100001;
const THREAD_ACCESS = 0x000A;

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
const perThread = {};      // tid -> { rva: count }
let samples = 0, failed = 0;

function sampleThread(t) {
    if (t.id === Process.getCurrentThreadId()) return;
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, t.id);
        if (h.isNull()) return;
        if (SuspendThread(h) === 0xFFFFFFFF) { CloseHandle(h); return; }
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_CONTROL);
        if (GetThreadContext(h, buf) !== 0) {
            const rip = buf.add(OFF_RIP).readPointer();
            samples++;
            if (base !== null && rip.compare(base) >= 0 && rip.compare(base.add(0x318449f)) < 0) {
                const rva = "0x" + rip.sub(base).toString(16);
                const pt = perThread[t.id] || (perThread[t.id] = {});
                pt[rva] = (pt[rva] || 0) + 1;
            }
        } else {
            failed++;
        }
        ResumeThread(h);
        CloseHandle(h);
    } catch (e) {
        failed++;
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
    }
}

let cursor = 0;
setInterval(function () {
    if (base === null) return;
    const t = Date.now() - baseAt;
    if (t > 30000) return;
    const threads = Process.enumerateThreads();
    // round-robin: sample up to 6 threads per tick (~50ms cadence per thread at 12/s)
    for (let i = 0; i < Math.min(6, threads.length); i++) {
        sampleThread(threads[(cursor + i) % threads.length]);
    }
    cursor = (cursor + 6) % Math.max(threads.length, 1);
}, 12);

let lastFlush = 0;
setInterval(function () {
    if (base === null) return;
    const t = Date.now() - baseAt;
    if (t - lastFlush < 3000 || t > 32000) return;
    lastFlush = t;
    const out = [];
    Object.keys(perThread).forEach(function (tid) {
        const h = perThread[tid];
        let total = 0;
        Object.keys(h).forEach(function (k) { total += h[k]; });
        if (total < 8) return;
        const top = Object.keys(h).map(function (k) { return [k, h[k]]; })
            .sort(function (a, b) { return b[1] - a[1]; }).slice(0, 6);
        out.push({ tid: parseInt(tid, 10), n: total, top: top });
    });
    out.sort(function (a, b) { return b.n - a.n; });
    log("sample-flush", { t_ms: t, samples: samples, failed: failed, boxes: boxes, threads: out.slice(0, 10) });
}, 1000);

let pending = null;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b; baseAt = Date.now();
        log("sample-base", { base: b.toString() });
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

log("sample2-ready", {});
