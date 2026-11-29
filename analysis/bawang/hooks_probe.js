// Execution probe v2: map layout report + PAGE_GUARD trap on the result-handler page.
// PAGE_GUARD is a page attribute, so it catches instruction fetch from ANY thread
// (independent of debug registers) without modifying code bytes.
"use strict";

const TARGET_RVA = __TARGET_RVA__;
const ARM_DELAY_MS = __ARM_DELAY_MS__;
const WINDOW_MS = 25000;
const PAGE_EXECUTE_READ = 0x20, PAGE_GUARD = 0x100;
const RVAS_CHECK = [0x1000, 0x0EF70, 0x0E500, 0x0D350, 0x35000, 0x0A6000, 0x0A2000, 0x69000, 0x1450000, 0x1451000, 0x27C5611, 0x75C6E];

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const VirtualProtect = new NativeFunction(
    Module.getGlobalExportByName("VirtualProtect"), "int",
    ["pointer", "ulong", "uint32", "pointer"]);

let base = null, target = null, page = null, baseAt = 0;
let armed = false, faults = 0, skips = 0, otherGuard = 0;

function looksLikeImage(b) {
    try {
        if (!b.and(0xfff).equals(0)) return false;
        if (b.readU16() !== 0x5a4d) return false;
        const pe = b.add(b.add(0x3c).readU32()).readU32();
        if (pe !== 0x00004550) return false;
        return b.add(0x425f0).readUtf16String(23) === "HAP.PureEngine.Lease.v4";
    } catch (e) { return false; }
}

function hex16(p, n) {
    try { return Array.from(new Uint8Array(p.readByteArray(n))).map(function (b) { return ("0" + b.toString(16)).slice(-2); }).join(""); }
    catch (e) { return null; }
}

function describe(addr) {
    let r = null;
    try { r = Process.findRangeByAddress(addr); } catch (e) {}
    return {
        range: r === null ? null : { base: r.base.toString(), size: r.size, prot: r.protection },
        bytes: hex16(addr, 16)
    };
}

function reportLayout(tag) {
    const out = {};
    RVAS_CHECK.forEach(function (rva) {
        out["rva_" + rva.toString(16)] = describe(base.add(rva));
    });
    log("layout", { tag: tag, base: base.toString(), map: out });
}

function scanImages(tag) {
    const found = [];
    ["r--", "r-x", "rw-", "rwx"].forEach(function (prot) {
        let ranges = [];
        try { ranges = Process.enumerateRanges({ protection: prot, coalesce: false }); } catch (e) { return; }
        ranges.forEach(function (r) {
            if (!looksLikeImage(r.base)) return;
            found.push(r.base.toString() + " size=" + r.size + " prot=" + r.protection);
        });
    });
    log("images", { tag: tag, copies: found });
}

// ---- exception path --------------------------------------------------------
Process.setExceptionHandler(function (d) {
    try {
        if (d.type === "guard-page") {
            faults++;
            const rip = d.context.pc;
            armed = false;
            if (target !== null && rip.equals(target)) {
                const sp = d.context.sp;
                let ret = null;
                try { ret = sp.readPointer(); } catch (e) {}
                d.context.rax = ptr(1);
                if (ret !== null && !ret.isNull()) {
                    d.context.sp = sp.add(8);
                    d.context.pc = ret;
                }
                skips++;
                log("guard-skip", { rip: rip.toString(), ret: ret === null ? null : ret.toString() });
            } else {
                otherGuard++;
                if (otherGuard <= 15) log("guard-other", { rip: rip.toString(), n: otherGuard });
            }
            return true;
        }
        if (d.type === "single-step") {
            const rip = d.context.pc;
            log("step", { rip: rip.toString(), at: describe(rip) });
            return false;
        }
    } catch (e) {
        log("exc-err", { err: String(e) });
    }
    return false;
});

function armGuard() {
    if (page === null || armed) return;
    const old = Memory.alloc(4);
    if (VirtualProtect(page, 0x1000, PAGE_EXECUTE_READ | PAGE_GUARD, old) !== 0) armed = true;
}

setInterval(function () {
    if (base === null || baseAt === 0) return;
    const t = Date.now() - baseAt;
    if (t < ARM_DELAY_MS || t > WINDOW_MS) return;
    armGuard();
}, 50);

setInterval(function () {
    if (base !== null && baseAt !== 0 && Date.now() - baseAt < 30000) {
        log("guard-stats", { t: Date.now() - baseAt, armed: armed, faults: faults, skips: skips, other: otherGuard });
    }
}, 2000);

// ---- who shows the dialog, and what is at that call site -------------------
function hookBox(mod, name) {
    let p = null;
    try { p = Module.getGlobalExportByName(name); } catch (e) { return; }
    Interceptor.attach(p, {
        onEnter(args) {
            try {
                const ra = this.returnAddress;
                let rva = null;
                if (base !== null && ra.compare(base) >= 0 && ra.compare(base.add(0x318449f)) < 0) {
                    rva = "0x" + ra.sub(base).toString(16);
                }
                const r = Process.findRangeByAddress(ra);
                const bt = [];
                try {
                    Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 16).forEach(function (p) {
                        let s = p.toString();
                        try {
                            if (base !== null && p.compare(base) >= 0 && p.compare(base.add(0x318449f)) < 0) {
                                s += "(rva 0x" + p.sub(base).toString(16) + ")";
                            }
                        } catch (e2) {}
                        bt.push(s);
                    });
                } catch (e3) {}
                // manual stack walk: obfuscated frames have no unwind info, so scan raw stack
                const stack = [];
                try {
                    const sp = this.context.sp;
                    for (let i = 0; i < 128; i++) {
                        const v = sp.add(i * 8).readPointer();
                        if (base !== null && v.compare(base) >= 0 && v.compare(base.add(0x318449f)) < 0) {
                            let prev = hex16(v.sub(8), 8);
                            stack.push({ i: i, rva: "0x" + v.sub(base).toString(16), prev: prev });
                        }
                    }
                } catch (e4) {}
                log("box-call", {
                    fn: name, ra: ra.toString(), rva: rva,
                    range: r === null ? null : { base: r.base.toString(), size: r.size, prot: r.protection },
                    bytes: hex16(ra.sub(16), 32),
                    tid: this.threadId,
                    regs: {
                        rcx: this.context.rcx.toString(), rdx: this.context.rdx.toString(),
                        r8: this.context.r8.toString(), r9: this.context.r9.toString()
                    },
                    bt: bt, stack: stack,
                    text: (function () { try { return args[1].isNull() ? null : args[1].readUtf16String(80); } catch (e) { return null; } })()
                });
            } catch (e) { log("box-err", { err: String(e) }); }
        }
    });
}
hookBox("user32.dll", "MessageBoxW");

// ---- base detection --------------------------------------------------------
let pending = null;
setInterval(function () {
    if (pending !== null && base === null) {
        const b = pending; pending = null;
        base = b;
        baseAt = Date.now();
        target = b.add(TARGET_RVA);
        page = target.sub(target.and(0xfff));
        log("probe-base", { base: b.toString(), target: target.toString(), page: page.toString(), delay: ARM_DELAY_MS });
        reportLayout("at-base");
        scanImages("at-base");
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

log("probe-ready", { rva: TARGET_RVA, delay: ARM_DELAY_MS });
