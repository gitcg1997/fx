// DR-based decision trace: break on the real MessageBoxW (skip it), on the
// continuation point after the obfuscated dispatcher returns (base+0x142D64A),
// and on the login spin RVA. No code memory is modified.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_DR7 = 0x70;
const CTX_FLAGS = 0x00100013;
const THREAD_ACCESS = 0x001A;

const RVA_RET = 0x142D64A;   // executed right after the MessageBox dispatch returns
const RVA_SPIN = 0x11E2DCB;  // login-thread hot loop
const IMAGE_SPAN = 0x3185000;

let base = null;
const targetAddrs = [];      // DR0..DR3 absolute addresses
const roleAt = {};           // "0x..." -> role
const armedThreads = {};
let pending = null, pendingTid = 0;

const boxAddr = Process.getModuleByName("user32.dll").getExportByName("MessageBoxW");

function refreshTargets() {
    targetAddrs.length = 0;
    for (const k in roleAt) delete roleAt[k];
    if (base === null) return;           // stay out of the loader's way until login
    const add = function (addr, role) {
        if (addr === null) return;
        roleAt[addr.toString()] = role;
        targetAddrs.push(addr);
    };
    add(boxAddr, "box");
    add(base.add(RVA_RET), "ret");
    add(base.add(RVA_SPIN), "spin");
}

function rvaOf(p) {
    if (base === null) return null;
    try {
        const d = p.sub(base);
        if (d.compare(0) < 0 || d.compare(IMAGE_SPAN) >= 0) return null;
        return "0x" + d.toString(16);
    } catch (e) { return null; }
}

function hexdumpPtr(p, n) {
    try { return hex(p.readByteArray(n)); } catch (e) { return null; }
}
function hex(buf) {
    if (buf === null) return null;
    const a = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < a.length; i++) s += (a[i] < 16 ? "0" : "") + a[i].toString(16);
    return s;
}

function regsOf(c) {
    const out = {};
    ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9",
     "r10", "r11", "r12", "r13", "r14", "r15"].forEach(function (k) {
        try { out[k] = c[k].toString(); } catch (e) { out[k] = null; }
    });
    return out;
}

function stackDump(sp, n) {
    const out = [];
    for (let i = 0; i < n; i++) {
        try {
            const p = sp.add(i * 8).readPointer();
            out.push({ i: i, v: p.toString(), rva: rvaOf(p) });
        } catch (e) { out.push({ i: i, v: null }); break; }
    }
    return out;
}

let spinHits = 0, unknownSteps = 0, boxSeen = 0;

Process.setExceptionHandler(function (d) {
    try {
        if (d.type !== "single-step") return false;
        const rip = d.context.pc;
        const role = roleAt[rip.toString()];
        if (role === undefined) {
            unknownSteps++;
            if (unknownSteps <= 20) log("br-unknown-step", { rip: rip.toString(), rva: rvaOf(rip) });
            return false;
        }
        const c = d.context;
        if (role === "box") {
            boxSeen++;
            let text = null, caption = null;
            try { text = c.rdx.readUtf16String(300); } catch (e) {}
            try { caption = c.r8.readUtf16String(300); } catch (e) {}
            const ra = c.sp.readPointer();
            let bt = null, btf = null;
            try { bt = Thread.backtrace(c, Backtracer.DEFAULT).slice(0, 12).map(function (p) { return p.toString() + (rvaOf(p) ? "(" + rvaOf(p) + ")" : ""); }); } catch (e) {}
            try { btf = Thread.backtrace(c, Backtracer.FUZZY).slice(0, 12).map(function (p) { return p.toString() + (rvaOf(p) ? "(" + rvaOf(p) + ")" : ""); }); } catch (e) {}
            let heapCtx = null;
            try {
                const r0 = Process.findRangeByAddress(c.rdx);
                const baseW = c.rdx.sub(0x200);
                heapCtx = {
                    range: r0 === null ? null : { base: r0.base.toString(), size: r0.size, prot: r0.protection },
                    from: baseW.toString(),
                    hex: hexdumpPtr(baseW, 0x600)          // 0x200 before .. 0x400 after the text
                };
            } catch (e) { heapCtx = { err: String(e) }; }
            log("br-box", {
                n: boxSeen, tid: Process.getCurrentThreadId(),
                text: text, caption: caption, uType: c.r9.toString(),
                hwnd: c.rcx.toString(), str_text: c.rdx.toString(), str_cap: c.r8.toString(),
                ret: ra.toString(), ret_rva: rvaOf(ra),
                bt: bt, btf: btf,
                regs: regsOf(c), stack: stackDump(c.sp, 40),
                text_hex: hexdumpPtr(c.rdx, 96), cap_hex: hexdumpPtr(c.r8, 48),
                heap_ctx: heapCtx
            });
            // emulate a MessageBoxW return of 1 so execution continues past the call
            c.rax = ptr(1);
            c.sp = c.sp.add(8);
            c.pc = ra;
            return true;
        }
        if (role === "ret") {
            log("br-ret", {
                tid: Process.getCurrentThreadId(),
                regs: regsOf(c), stack: stackDump(c.sp, 24),
                code: hexdumpPtr(c.pc, 32),
                code_before: hexdumpPtr(c.pc.sub(24), 24)
            });
            return true;   // continue normally
        }
        if (role === "spin") {
            if (spinHits < 6) {
                spinHits++;
                log("br-spin", { n: spinHits, tid: Process.getCurrentThreadId(), regs: regsOf(c) });
            }
            return true;
        }
        return false;
    } catch (e) {
        log("br-exc-err", { err: String(e) });
        return false;
    }
});

// ---- arming ---------------------------------------------------------------
const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const SetThreadContext = new NativeFunction(exp("SetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);
const GetLastError = new NativeFunction(exp("GetLastError"), "uint32", []);

const loggedFail = {};
function logFail(kind, tid, extra) {
    const k = kind + ":" + tid;
    if (loggedFail[k]) return;
    loggedFail[k] = 1;
    log("br-arm-fail", Object.assign({ kind: kind, tid: tid }, extra || {}));
}

function armThread(tid, readback) {
    if (tid === Process.getCurrentThreadId()) return false;
    if (targetAddrs.length === 0) return false;
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, tid);
        if (h.isNull()) { logFail("open", tid); return false; }
        SuspendThread(h);
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_FLAGS);
        let ok = false;
        if (GetThreadContext(h, buf) !== 0) {
            for (let i = 0; i < 4; i++) buf.add(0x48 + i * 8).writePointer(i < targetAddrs.length ? targetAddrs[i] : ptr(0));
            // keep reserved/global bits, replace the 8 enable/RW/LEN bits
            let dr7 = buf.add(OFF_DR7).readU32() & ~0xff;
            dr7 |= ((1 << targetAddrs.length) - 1);   // L0..Ln, exec, 1 byte
            buf.add(OFF_DR7).writeU32(dr7);
            ok = SetThreadContext(h, buf) !== 0;
            if (!ok) {
                let err = 0;
                try { err = GetLastError(); } catch (e) {}
                logFail("set", tid, { err: err, n: targetAddrs.length });
            } else if (readback) {
                const rb = Memory.alloc(CTX_SIZE);
                rb.writeByteArray(new Uint8Array(CTX_SIZE));
                rb.add(OFF_CF).writeU32(CTX_FLAGS);
                if (GetThreadContext(h, rb) !== 0) {
                    log("br-arm-readback", {
                        tid: tid, dr0: rb.add(0x48).readPointer().toString(),
                        dr1: rb.add(0x50).readPointer().toString(),
                        dr2: rb.add(0x58).readPointer().toString(),
                        dr7: rb.add(OFF_DR7).readU32()
                    });
                }
            }
        } else {
            let err = 0;
            try { err = GetLastError(); } catch (e) {}
            logFail("get", tid, { err: err });
        }
        ResumeThread(h);
        CloseHandle(h);
        return ok;
    } catch (e) {
        logFail("exc", tid, { err: String(e) });
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
        return false;
    }
}

let lastArmedCount = 0;
function armAll(readback) {
    if (base === null) return;           // no DR work before the login response
    let newly = 0;
    Process.enumerateThreads().forEach(function (t) {
        if (!armedThreads[t.id] && armThread(t.id, readback && newly === 0)) {
            armedThreads[t.id] = 1; newly++;
        }
    });
    if (newly > 0) log("br-armed", { newly: newly, total: Object.keys(armedThreads).length, targets: targetAddrs.length });
    lastArmedCount = Object.keys(armedThreads).length;
}
setInterval(function () { armAll(false); }, 400);

// re-arm everyone whenever the target set changes (base discovered)
let lastTargetCount = -1;
setInterval(function () {
    if (targetAddrs.length !== lastTargetCount) {
        lastTargetCount = targetAddrs.length;
        const ids = Object.keys(armedThreads);
        for (let i = 0; i < ids.length; i++) delete armedThreads[ids[i]];
        log("br-targets", { n: targetAddrs.length, list: targetAddrs.map(function (a) { return a.toString(); }), roles: Object.keys(roleAt) });
        armAll(true);
    }
}, 100);

// ---- time API observation (installed after base is known) ------------------
function installTimeHooks() {
    ["GetSystemTime", "GetSystemTimeAsFileTime", "GetSystemTimePreciseAsFileTime",
     "GetLocalTime", "GetTickCount64", "QueryPerformanceCounter", "CompareFileTime"]
        .forEach(function (name) {
            let a = null;
            try { a = k32.getExportByName(name); } catch (e) { return; }
            if (a === null) return;
            try {
                Interceptor.attach(a, {
                    onEnter: function () {
                        const ra = this.returnAddress;
                        const rva = rvaOf(ra);
                        this._ra = ra;
                        if (rva !== null) log("time-call", { name: name, ret: ra.toString(), rva: rva, tid: this.threadId });
                    }
                });
            } catch (e) {}
        });

    try {
        const ucrt = Process.findModuleByName("ucrtbase.dll");
        if (ucrt !== null) {
            ["time", "_time64"].forEach(function (name) {
                const a = ucrt.findExportByName(name);
                if (a === null) return;
                Interceptor.attach(a, {
                    onEnter: function () {
                        const rva = rvaOf(this.returnAddress);
                        if (rva !== null) log("time-call", { name: name, ret: this.returnAddress.toString(), rva: rva, tid: this.threadId });
                    }
                });
            });
        }
    } catch (e) {}
}

// ---- base detection -------------------------------------------------------
function looksLikeImage(b) {
    try {
        if (!b.and(0xfff).equals(0)) return false;
        if (b.readU16() !== 0x5a4d) return false;
        const pe = b.add(b.add(0x3c).readU32()).readU32();
        if (pe !== 0x00004550) return false;
        return b.add(0x425f0).readUtf16String(23) === "HAP.PureEngine.Lease.v4";
    } catch (e) { return false; }
}

setInterval(function () {
    if (pending !== null && base === null) {
        base = pending; pending = null;
        refreshTargets();
        installTimeHooks();
        log("br-base", { base: base.toString(), recv_tid: pendingTid,
                         box: boxAddr.toString(), targets: targetAddrs.map(function (a) { return a.toString(); }) });
        const ids = Object.keys(armedThreads);
        for (let i = 0; i < ids.length; i++) delete armedThreads[ids[i]];
        armAll(true);
        if (pendingTid !== 0 && armThread(pendingTid, true)) {
            armedThreads[pendingTid] = 1;
            log("br-armed-recv", { tid: pendingTid });
        }
    }
}, 25);

Interceptor.attach(Module.getGlobalExportByName("recv"), {
    onLeave(ret) {
        try {
            if (ret.toInt32() <= 0) return;
            const tid = this.threadId;
            if (base !== null) {
                if (tid !== undefined && !armedThreads[tid] && armThread(tid, false)) {
                    armedThreads[tid] = 1;
                    log("br-armed-late", { tid: tid });
                }
                return;
            }
            const ra = this.returnAddress;
            if (!ra.toString().endsWith("c6e")) return;
            const cand = ra.sub(0x75C6E);
            if (looksLikeImage(cand)) { pending = cand; pendingTid = tid || 0; }
        } catch (e) {}
    }
});

refreshTargets();
log("br-ready", { box: boxAddr.toString(), targets: targetAddrs.length });
