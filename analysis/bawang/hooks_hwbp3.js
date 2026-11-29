// Hardware-breakpoint skip with a LATE-registered native VEH (CModule).
// Rationale: the target registers its own vectored handler for EXCEPTION_SINGLE_STEP
// (it uses TF single-stepping as anti-debug). VEH handlers run LIFO, so a handler
// registered AFTER the target's runs before it and gets to see our DR0 trap first.
// Dr0 is armed exactly like hooks_hwbp2.js; nothing in code memory is modified.
"use strict";

const TARGET_RVA = __TARGET_RVA__;     // e.g. 0x0EF70 (result handler)
const FUTURE = 1893456000;
const CTX_SIZE = 0x4D0, OFF_CF = 0x30, OFF_DR7 = 0x70;
const CTX_FLAGS = 0x00100013;
const THREAD_ACCESS = 0x001A;

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

// ---- native VEH (CModule) --------------------------------------------------
// CONTEXT offsets (x64): Rax 0x78, Rsp 0x98, Rip 0xF8.
// EXCEPTION_POINTERS: [0]=ExceptionRecord, [1]=ContextRecord.
const C_SRC = `
typedef unsigned long long u64;
typedef unsigned int u32;
typedef void *(*add_veh_t)(u32 first, void *handler);
static add_veh_t g_add_veh;
static u64 g_target;
volatile u32 g_seen;
volatile u32 g_hit;
volatile u32 g_seen_other;

static long long veh(void *ep) {
    u32 code = *(volatile u32 *)ep;
    if (code != 0x80000004) return 0;          /* not SINGLE_STEP */
    void **pp = (void **)ep;
    unsigned char *ctx = (unsigned char *)pp[1];
    u64 *rip = (u64 *)(ctx + 0xF8);
    g_seen++;
    if (g_target != 0 && *rip == g_target) {
        u64 *rsp = (u64 *)(ctx + 0x98);
        u64 *rax = (u64 *)(ctx + 0x78);
        u64 ret = *(u64 *)(*rsp);
        *rax = 1;
        *rsp = *rsp + 8;
        *rip = ret;
        g_hit++;
        return -1;                               /* CONTINUE_EXECUTION */
    }
    g_seen_other++;
    return 0;                                    /* CONTINUE_SEARCH */
}

void set_api(void *add_veh) { g_add_veh = (add_veh_t)add_veh; }
void set_target(u64 t) { g_target = t; }
void install(void) { if (g_add_veh) g_add_veh(1, (void *)veh); }
u32 get_seen(void) { return g_seen; }
u32 get_hit(void) { return g_hit; }
u32 get_other(void) { return g_seen_other; }
`;

let cm = null;
try {
    cm = new CModule(C_SRC);
    const addVeh = Module.getGlobalExportByName("AddVectoredExceptionHandler");
    new NativeFunction(Module.getGlobalExportByName("VirtualProtect"), "int",
        ["pointer", "ulong", "uint32", "pointer"]);  // warm the export in case
    new NativeFunction(cm.set_api, "void", ["pointer"])(addVeh);
    new NativeFunction(cm.install, "void", [])();
    log("veh-installed", { addVeh: addVeh.toString() });
} catch (e) {
    log("veh-install-err", { err: String(e) });
}

// ---- thread arming (DR0) ---------------------------------------------------
const k32 = Process.getModuleByName("kernel32.dll");
function exp(n) { return k32.getExportByName(n); }
const OpenThread = new NativeFunction(exp("OpenThread"), "pointer", ["uint32", "int", "uint32"]);
const SuspendThread = new NativeFunction(exp("SuspendThread"), "uint32", ["pointer"]);
const ResumeThread = new NativeFunction(exp("ResumeThread"), "uint32", ["pointer"]);
const GetThreadContext = new NativeFunction(exp("GetThreadContext"), "int", ["pointer", "pointer"]);
const SetThreadContext = new NativeFunction(exp("SetThreadContext"), "int", ["pointer", "pointer"]);
const CloseHandle = new NativeFunction(exp("CloseHandle"), "int", ["pointer"]);
const GetLastError = new NativeFunction(exp("GetLastError"), "uint32", []);

let base = null, target = null;
const armedThreads = {};

function armThread(tid) {
    if (tid === Process.getCurrentThreadId()) return false;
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
            buf.add(0x48).writePointer(target);
            buf.add(OFF_DR7).writeU32(buf.add(OFF_DR7).readU32() | 1);
            ok = SetThreadContext(h, buf) !== 0;
        }
        ResumeThread(h);
        CloseHandle(h);
        return ok;
    } catch (e) {
        if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
        return false;
    }
}

function armAll() {
    if (target === null) return;
    let newly = 0;
    Process.enumerateThreads().forEach(function (t) {
        if (!armedThreads[t.id] && armThread(t.id)) { armedThreads[t.id] = 1; newly++; }
    });
    if (newly > 0) log("hwbp-armed", { newly: newly, total: Object.keys(armedThreads).length });
}
setInterval(armAll, 500);

// DR read-back: are our registers still there?
function verifyDr() {
    if (target === null || cm === null) return;
    let checked = 0, cleared = 0;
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
                if (!dr0.equals(target) || (dr7 & 1) === 0) {
                    cleared++;
                    if (cleared <= 3) log("hwbp-dr-cleared", { tid: t.id, dr0: dr0.toString(), dr7: dr7 });
                }
            }
            ResumeThread(h);
            CloseHandle(h);
        } catch (e) {
            if (h !== null) { try { ResumeThread(h); CloseHandle(h); } catch (e2) {} }
        }
    });
    if (cleared > 0) log("hwbp-dr-check", { checked: checked, cleared: cleared });
}
setInterval(verifyDr, 1000);

// counters from the native handler
let lastSeen = -1, lastHit = -1, lastOther = -1;
setInterval(function () {
    if (cm === null) return;
    try {
        const seen = new NativeFunction(cm.get_seen, "uint32", [])();
        const hit = new NativeFunction(cm.get_hit, "uint32", [])();
        const other = new NativeFunction(cm.get_other, "uint32", [])();
        if (seen !== lastSeen || hit !== lastHit || other !== lastOther) {
            lastSeen = seen; lastHit = hit; lastOther = other;
            log("veh-stats", { seen: seen, hit: hit, other: other });
        }
    } catch (e) {}
}, 250);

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
        target = b.add(TARGET_RVA);
        if (cm !== null) {
            new NativeFunction(cm.set_target, "void", ["uint64"])(target);
        }
        log("hwbp-base", { base: b.toString(), target: target.toString() });
        armAll();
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

log("hwbp3-ready", { rva: TARGET_RVA });
