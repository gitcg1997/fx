// Fast RIP trace of the login thread + context dump at the spin loop.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);

const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_RIP = 0xF8, OFF_RSP = 0x98;
const CTX_CONTROL = 0x00100001;
const CTX_FULL = 0x00100003;   // CONTROL | INTEGER
const THREAD_ACCESS = 0x000A;

const SPIN_RVA = 0x11E2DCB;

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

let base = null, baseAt = 0, loginTid = 0;
let seq = 0, dumped = false, samples = 0;
const seen = {};
const order = [];

const REGS = [
    ["rax", 0x78], ["rcx", 0x80], ["rdx", 0x88], ["rbx", 0x90], ["rsp", 0x98], ["rbp", 0xA0],
    ["rsi", 0xA8], ["rdi", 0xB0], ["r8", 0xB8], ["r9", 0xC0], ["r10", 0xC8], ["r11", 0xD0],
    ["r12", 0xD8], ["r13", 0xE0], ["r14", 0xE8], ["r15", 0xF0], ["rip", 0xF8]
];

function dumpContext(tid, spinRip) {
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, tid);
        if (h.isNull()) return;
        if (SuspendThread(h) === 0xFFFFFFFF) { CloseHandle(h); return; }
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_FULL);
        if (GetThreadContext(h, buf) !== 0) {
            const regs = {};
            REGS.forEach(function (r) { regs[r[0]] = buf.add(r[1]).readPointer().toString(); });
            const sp = buf.add(OFF_RSP).readPointer();
            const stack = [];
            try {
                for (let i = 0; i < 24; i++) stack.push(sp.add(i * 8).readPointer().toString());
            } catch (e) {}
            log("spin-context", { tid: tid, rip: spinRip, regs: regs, stack: stack });
        }
        ResumeThread(h);
        CloseHandle(h);
    } catch (e) {
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
    }
}

function sample() {
    if (loginTid === 0) return;
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, loginTid);
        if (h.isNull()) return;
        if (SuspendThread(h) === 0xFFFFFFFF) { CloseHandle(h); return; }
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_FULL);
        if (GetThreadContext(h, buf) !== 0) {
            samples++;
            const rip = buf.add(OFF_RIP).readPointer();
            if (base !== null && rip.compare(base) >= 0 && rip.compare(base.add(0x318449f)) < 0) {
                const rva = rip.sub(base);
                const key = rva.toString();
                if (!seen[key]) {
                    seen[key] = 1;
                    seq++;
                    order.push(key);
                    if (order.length <= 300) {
                        log("trace-new", { seq: seq, rva: "0x" + rva.toString(16), t: Date.now() - baseAt });
                    }
                }
                if (!dumped && rva.equals(ptr(SPIN_RVA))) {
                    dumped = true;
                    dumpContext(loginTid, rip.toString());
                }
            }
        }
        ResumeThread(h);
        CloseHandle(h);
    } catch (e) {
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
    }
}

setInterval(sample, 2);

setInterval(function () {
    if (base === null) return;
    log("trace-stats", { t: Date.now() - baseAt, samples: samples, distinct: order.length, boxes: boxes });
}, 4000);

let pending = null, pendingTid = 0;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b; baseAt = Date.now(); loginTid = pendingTid;
        log("trace-base", { base: b.toString(), tid: loginTid });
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

log("trace-ready", {});
