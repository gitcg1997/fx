// Hardware-breakpoint login bypass: no code memory is modified.
// Dr0 is set per-thread on the target function; EXCEPTION_SINGLE_STEP is caught
// and turned into "return 1" by rewriting RIP/RSP/RAX.
"use strict";

const HW_TARGET = __HW_TARGET__;   // "result" | "sign"
const RVA = { result: 0x0EF70, sign: 0x0F4D0 };
const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_DR0 = 0x48, OFF_DR7 = 0x70;
const CTX_FLAGS = 0x00100013;      // CONTROL | INTEGER | DEBUG_REGISTERS
const THREAD_ACCESS = 0x001A;      // SUSPEND_RESUME|GET_CONTEXT|SET_CONTEXT

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

let base = null, target = null;
const armedThreads = {};

// ---- exception path -------------------------------------------------------
Process.setExceptionHandler(function (d) {
    try {
        if (d.type === "single-step") {
            const rip = d.context.pc;
            if (target !== null && rip.equals(target)) {
                const sp = d.context.sp;
                let ret = null;
                try { ret = sp.readPointer(); } catch (e) {}
                d.context.rax = ptr(1);
                if (ret !== null && !ret.isNull()) {
                    d.context.sp = sp.add(8);
                    d.context.pc = ret;
                }
                log("hwbp-bypass", { rip: rip.toString(), ret: ret === null ? null : ret.toString() });
                return true;
            }
            log("hwbp-other-step", { rip: rip.toString() });
            return false;
        }
        return false;
    } catch (e) {
        log("exc-err", { err: String(e) });
        return false;
    }
});

// ---- thread arming --------------------------------------------------------
const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const SetThreadContext = new NativeFunction(exp("SetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);

function armThread(tid) {
    if (tid === Process.getCurrentThreadId()) return false;   // never suspend ourselves
    let h = null;
    try {
        h = OpenThread(THREAD_ACCESS, 0, tid);
        if (h.isNull()) return false;
        SuspendThread(h);
        const buf = Memory.alloc(CTX_SIZE);
        buf.writeByteArray(new Uint8Array(CTX_SIZE));
        buf.add(OFF_CF).writeU32(CTX_FLAGS);
        let ok = false;
        if (GetThreadContext(h, buf) !== 0) {
            buf.add(OFF_DR0).writePointer(target);
            const lo = buf.add(OFF_DR7).readU32() | 1;   // L0 enable, execute
            buf.add(OFF_DR7).writeU32(lo);
            ok = SetThreadContext(h, buf) !== 0;
        }
        ResumeThread(h);
        CloseHandle(h);
        return ok;
    } catch (e) {
        log("arm-err", { tid: tid, err: String(e) });
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
        return false;
    }
}

function armAll() {
    if (target === null) return;
    let newly = 0, total = 0;
    Process.enumerateThreads().forEach(function (t) {
        total++;
        if (!armedThreads[t.id]) {
            if (armThread(t.id)) { armedThreads[t.id] = 1; newly++; }
        }
    });
    if (newly > 0) log("hwbp-armed", { newly: newly, total: Object.keys(armedThreads).length, seen: total, target: target.toString() });
}
setInterval(armAll, 500);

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

let pending = null;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b;
        target = b.add(RVA[HW_TARGET]);
        log("hwbp-base", { base: b.toString(), target: target.toString(), kind: HW_TARGET });
        armAll();
    }
}, 25);

Interceptor.attach(Module.getGlobalExportByName("recv"), {
    onEnter(args) { this.len = args[2].toInt32(); },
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

log("hwbp-ready", { kind: HW_TARGET });
