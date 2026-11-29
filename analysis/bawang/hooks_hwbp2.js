// Hardware-breakpoint login bypass (multi-target): no code memory is modified.
// Roles:
//   result / guard / verif -> skip the function, return 1
//   lease                  -> rewrite expiry argument (r8) to a far-future unix time, continue
"use strict";

const HW_TARGETS = __HW_TARGETS__;   // array of role names, max 4 (DR0..DR3)
const RVA = { result: 0x0EF70, guard: 0x0FBE0, verif: 0x0E500, lease: 0x21850, sign: 0x0F4D0 };
const FUTURE = 1893456000;            // 2030-01-01T00:00:00Z

const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_DR7 = 0x70;
const CTX_FLAGS = 0x00100013;
const THREAD_ACCESS = 0x001A;

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

let base = null;
const roles = {};                     // "0x..." -> role
const armedThreads = {};
let unknownSteps = 0;

// ---- exception path -------------------------------------------------------
Process.setExceptionHandler(function (d) {
    try {
        if (d.type !== "single-step") return false;
        const rip = d.context.pc;
        const role = roles[rip.toString()];
        if (role === undefined) {
            unknownSteps++;
            if (unknownSteps <= 20) log("hwbp-unknown-step", { rip: rip.toString() });
            return false;
        }
        const sp = d.context.sp;
        if (role === "lease") {
            let a3 = null;
            try { a3 = d.context.r8; } catch (e) {}
            log("hwbp-lease", {
                a1: d.context.rcx.toString(), a2: d.context.rdx.toString(),
                a3: a3 === null ? null : a3.toString(),
                a3_dec: a3 === null ? null : parseInt(a3.toString(), 16)
            });
            try {
                if (a3 === null || d.context.r8.compare(ptr(FUTURE)) < 0) {
                    d.context.r8 = ptr(FUTURE);
                    log("hwbp-lease-forced", { from: a3 === null ? null : a3.toString() });
                }
            } catch (e) { log("hwbp-lease-err", { err: String(e) }); }
            return true;   // continue executing the function normally
        }
        // skip-mode
        let ret = null;
        try { ret = sp.readPointer(); } catch (e) {}
        d.context.rax = ptr(1);
        if (ret !== null && !ret.isNull()) {
            d.context.sp = sp.add(8);
            d.context.pc = ret;
        }
        log("hwbp-skip", { role: role, rip: rip.toString(), ret: ret === null ? null : ret.toString(), bt: safeBt(d.context) });
        return true;
    } catch (e) {
        log("exc-err", { err: String(e) });
        return false;
    }
});
function safeBt(ctx) {
    try { return Thread.backtrace(ctx, Backtracer.FUZZY).slice(0, 6).map(function (p) { return p.toString(); }); }
    catch (e) { return null; }
}

// ---- thread arming --------------------------------------------------------
const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const SetThreadContext = new NativeFunction(exp("SetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);
const GetLastError = new NativeFunction(exp("GetLastError"), "uint32", []);

const targetAddrs = [];               // absolute addresses, DR0..DRn
const loggedFail = {};
function logFail(kind, tid, extra) {
    const k = kind + ":" + tid;
    if (loggedFail[k]) return;
    loggedFail[k] = 1;
    log("hwbp-arm-fail", Object.assign({ kind: kind, tid: tid }, extra || {}));
}

function armThread(tid) {
    if (tid === Process.getCurrentThreadId()) return false;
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
            for (let i = 0; i < targetAddrs.length; i++) {
                buf.add(0x48 + i * 8).writePointer(targetAddrs[i]);
            }
            const lo = buf.add(OFF_DR7).readU32() | ((1 << targetAddrs.length) - 1);
            buf.add(OFF_DR7).writeU32(lo);
            ok = SetThreadContext(h, buf) !== 0;
            if (!ok) {
                let err = 0;
                try { err = GetLastError(); } catch (e) {}
                logFail("set", tid, { err: err, dr7: buf.add(OFF_DR7).readU32() });
            } else if (Object.keys(armedThreads).length < 3) {
                // read back immediately on the first few threads
                const rb = Memory.alloc(CTX_SIZE);
                rb.writeByteArray(new Uint8Array(CTX_SIZE));
                rb.add(OFF_CF).writeU32(CTX_FLAGS);
                if (GetThreadContext(h, rb) !== 0) {
                    log("hwbp-arm-readback", {
                        tid: tid, dr0: rb.add(0x48).readPointer().toString(),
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

let lastCount = -1;
setInterval(function () {
    const n = Process.enumerateThreads().length;
    if (n !== lastCount) {
        lastCount = n;
        log("thread-count", { n: n, armed: Object.keys(armedThreads).length });
    }
}, 2000);

let lastArmed = 0;
function armAll() {
    if (base === null) return;
    let newly = 0;
    Process.enumerateThreads().forEach(function (t) {
        if (!armedThreads[t.id] && armThread(t.id)) { armedThreads[t.id] = 1; newly++; }
    });
    if (newly > 0) log("hwbp-armed", { newly: newly, total: Object.keys(armedThreads).length });
}
setInterval(armAll, 500);

// Verify that the debug registers we set are still there.
let verifyRuns = 0;
function verifyDr() {
    if (base === null || targetAddrs.length === 0) return;
    verifyRuns++;
    let checked = 0, cleared = 0, intact = 0, failed = 0;
    Process.enumerateThreads().forEach(function (t) {
        if (!armedThreads[t.id]) return;
        let h = null;
        try {
            h = OpenThread(THREAD_ACCESS, 0, t.id);
            if (h.isNull()) return;
            SuspendThread(h);
            const buf = Memory.alloc(CTX_SIZE);
            buf.writeByteArray(new Uint8Array(CTX_SIZE));
            buf.add(OFF_CF).writeU32(CTX_FLAGS);
            if (GetThreadContext(h, buf) !== 0) {
                checked++;
                const dr0 = buf.add(0x48).readPointer();
                const dr7 = buf.add(OFF_DR7).readU32();
                if (!dr0.equals(targetAddrs[0]) || (dr7 & 1) === 0) {
                    cleared++;
                    if (cleared <= 3) log("hwbp-dr-cleared", { tid: t.id, dr0: dr0.toString(), dr7: dr7 });
                } else {
                    intact++;
                }
            } else {
                failed++;
            }
            ResumeThread(h);
            CloseHandle(h);
        } catch (e) {
            if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
        }
    });
    if (cleared > 0 || verifyRuns % 5 === 1) {
        log("hwbp-dr-check", { run: verifyRuns, checked: checked, intact: intact, cleared: cleared, failed: failed });
    }
}
setInterval(verifyDr, 1000);

// ---- base detection via the login recv ------------------------------------
function looksLikeImage(b) {
    try {
        if (!b.and(0xfff).equals(0)) return false;
        if (b.readU16() !== 0x5a4d) return false;
        const pe = b.add(b.add(0x3c).readU32()).readU32();
        if (pe !== 0x00004550) return false;
        return b.add(0x425f0).readUtf16String(23) === "HAP.PureEngine.Lease.v4";
    } catch (e) { return false; }
}

let pending = null, pendingTid = 0;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b;
        const list = [];
        HW_TARGETS.forEach(function (role) {
            if (RVA[role] === undefined) return;
            const a = b.add(RVA[role]);
            roles[a.toString()] = role;
            targetAddrs.push(a);
            list.push(role + "=" + a.toString());
        });
        log("hwbp-base", { base: b.toString(), targets: list, recv_tid: pendingTid });
        armAll();
        if (pendingTid !== 0 && armThread(pendingTid)) {
            armedThreads[pendingTid] = 1;
            log("hwbp-armed-recv-thread", { tid: pendingTid });
        }
    }
}, 25);

Interceptor.attach(Module.getGlobalExportByName("recv"), {
    onLeave(ret) {
        try {
            if (ret.toInt32() <= 0) return;
            const tid = this.threadId;
            if (base !== null) {
                // keep the I/O thread armed across the whole response-processing window
                if (tid !== undefined && !armedThreads[tid] && armThread(tid)) {
                    armedThreads[tid] = 1;
                    log("hwbp-armed-late", { tid: tid });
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

log("hwbp-ready", { targets: HW_TARGETS });
