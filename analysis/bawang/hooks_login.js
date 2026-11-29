// Login-chain hooks, corrected RVAs (base recovered from recv() inside '.&{p' at RVA 0x75C6E).
// FUN_2052ef70 is at RVA 0xEF70 (NOT 0xF070 - that lands mid-function and kills the process).
"use strict";

const FORCE = __FORCE__;         // true -> force result/verify/guard success
const FORCEALL = __FORCEALL__;   // true -> force every hooked check
const FORCE_EXPIRY = __FORCE_EXPIRY__; // true -> rewrite lease expiry (arg3) to a far-future timestamp
const MODE = __MODE__;                 // "full" | "result" | "sign" | "none" (isolation tests)
const DELAY_MS = __DELAY_MS__;         // wait this long after base detection before patching
const ENABLED = MODE === "full" ? null
    : MODE === "result" ? ["FUN_2052ef70"]
    : MODE === "sign" ? ["FUN_2052f4d0"]
    : MODE === "ep" ? ["entry_point"]      // AddressOfEntryPoint, inside .%;: (never re-executed)
    : [];
const RVA = {
    result: 0x0EF70,       // FUN_2052ef70 result handler
    clip:   0x0D350,       // FUN_2052d350 clipboard license reader
    verif:  0x0E500,       // FUN_2052e500 verify(session, string)
    guard:  0x0FBE0,       // FUN_2052fbe0 local session guard
    session:0x0F930,       // FUN_2052f930 build "HAPLogin.Session.v1"
    sign:   0x0F4D0,       // FUN_2052f4d0 HMAC over session blob
    lease:  0x21850,       // FUN_20521850 HAP.PureEngine.Lease.v4 builder
};
const FUTURE = 1893456000; // 2030-01-01T00:00:00Z

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}
function wide(p, n) {
    if (!p || p.isNull()) return null;
    try { return p.readUtf16String(n || 256); } catch (e) { return null; }
}
function hex(p, n) {
    if (!p || p.isNull() || n <= 0) return null;
    try {
        const b = new Uint8Array(p.readByteArray(Math.min(n, 1024)));
        let s = "";
        for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
        return s;
    } catch (e) { return null; }
}

let base = null;
let installed = false;
let dummy = null;
let pendingBase = null;
let pendingSince = 0;

// Install interceptors from the JS timer thread, never from inside a hooked
// callback: re-entrant Interceptor.attach crashes the target.
setInterval(function () {
    if (pendingBase !== null && !installed) {
        if (Date.now() - pendingSince < DELAY_MS) return;
        const b = pendingBase;
        pendingBase = null;
        try { installLoginHooks(b); } catch (e) { log("install-err", { err: String(e) }); }
    }
}, 25);
setInterval(function () { log("heartbeat", { installed: installed, base: base === null ? null : base.toString() }); }, 5000);

function looksLikeImage(b) {
    try {
        if (!b.and(0xfff).equals(0)) return false;
        if (b.readU16() !== 0x5a4d) return false;
        const pe = b.add(b.add(0x3c).readU32()).readU32();
        if (pe !== 0x00004550) return false;
        return b.add(0x425f0).readUtf16String(23) === "HAP.PureEngine.Lease.v4";
    } catch (e) { return false; }
}

function installLoginHooks(b) {
    if (installed) return;
    installed = true;
    base = b;
    try { dummy = Memory.allocUtf16String("0123456789abcdef0123456789abcdef"); } catch (e) {}
    log("login-base", { base: b.toString() });

    function attach(rva, name, onEnter, onLeave) {
        if (ENABLED !== null && ENABLED.indexOf(name) < 0) { log("attach-skip", { fn: name }); return; }
        const addr = b.add(rva);
        log("attach-begin", { fn: name, addr: addr.toString() });
        try {
            Interceptor.attach(addr, {
                onEnter(args) { try { onEnter && onEnter.call(this, args); } catch (e) { log("h-err", { name: name, err: String(e) }); } },
                onLeave(ret) { try { onLeave && onLeave.call(this, ret); } catch (e) { log("h-err", { name: name, err: String(e) }); } }
            });
            log("login-hook", { fn: name, addr: addr.toString() });
        } catch (e) { log("login-hook-fail", { fn: name, err: String(e) }); }
    }

    attach(RVA.result, "FUN_2052ef70", function (args) {
        const s = wide(args[0], 200);
        this.orig = args[0].toString();
        let bt = [];
        try { bt = Thread.backtrace(this.context, Backtracer.FUZZY).slice(0, 8).map(p => p.toString()); } catch (e) {}
        log("result-enter", { p1: this.orig, p1_str: s, p1_len: s === null ? null : s.length, p1_hex: hex(args[0], 64), p2: args[1].toString(), ret: this.returnAddress.toString(), bt: bt });
        // If the string length is invalid, the handler itself pops the "expired" box.
        // Point it at a valid 32-char string so we take the verify branch instead.
        if (FORCE && dummy !== null && (s === null || s.length === 0 || s.length > 128)) {
            this.context.rcx = dummy;
            log("result-p1-replaced", { from: this.orig });
        }
    }, function (ret) {
        log("result-leave", { ret: ret.toString() });
        if (FORCE) { ret.replace(ptr(1)); log("result-forced", { ret: "1" }); }
    });

    attach(RVA.guard, "FUN_2052fbe0", function () { log("guard-enter", {}); }, function (ret) {
        log("guard-leave", { ret: ret.toString() });
        if (FORCEALL) { ret.replace(ptr(1)); }
    });

    attach(RVA.verif, "FUN_2052e500", function (args) {
        log("verif-enter", {
            p0: args[0].toString(), p1: args[1].toString(), p1_hex: hex(args[1], 64),
            p2: args[2].toString(), p2_str: wide(args[2], 160), p2_hex: hex(args[2], 64)
        });
    }, function (ret) {
        log("verif-leave", { ret: ret.toString() });
        if (FORCEALL) { ret.replace(ptr(1)); }
    });

    attach(RVA.session, "FUN_2052f930", function (args) {
        log("session-enter", { p0: args[0].toString(), p0_hex: hex(args[0], 64), p1: args[1].toString(), p1_hex: hex(args[1], 64) });
    }, function (ret) {
        log("session-leave", { ret: ret.toString() });
        if (FORCEALL) { ret.replace(ptr(1)); }
    });

    attach(RVA.sign, "FUN_2052f4d0", function (args) {
        log("sign-enter", { p0: args[0].toString(), p0_hex: hex(args[0], 64), p2: args[2].toInt32(), p3: args[3].toInt32() });
    }, function (ret) {
        log("sign-leave", { ret: ret.toString() });
    });

    attach(RVA.lease, "FUN_20521850", function (args) {
        let inHex = null;
        try { inHex = hex(args[0], Math.min(args[1].toInt32() & 0xffff, 64)); } catch (e) {}
        log("lease-enter", { p0: args[0].toString(), p1: args[1].toString(), p2: args[2].toString(), p0_hex: inHex });
        if (FORCE_EXPIRY) {
            try {
                if (args[2].toUInt64().compare(ptr(FUTURE)) < 0) {
                    this.context.r8 = ptr(FUTURE);
                    log("lease-expiry-forced", { from: args[2].toString(), to: FUTURE });
                }
            } catch (e) { log("lease-expiry-fail", { err: String(e) }); }
        }
    }, function (ret) {
        log("lease-leave", { ret: ret.toString() });
    });

    attach(RVA.clip, "FUN_2052d350", function (args) {
        this.wstr = args[1];
        log("clip-enter", { a0: args[0].toString(), a1: args[1].toString() });
    }, function (ret) {
        log("clip-leave", { ret: ret.toString(), out: hex(this.wstr, 96) });
    });
}

Interceptor.attach(Module.getGlobalExportByName("recv"), {
    onEnter(args) { this.buf = args[1]; this.len = args[2].toInt32(); },
    onLeave(ret) {
        try {
            const n = ret.toInt32();
            if (n <= 0) return;
            const ra = this.returnAddress;
            if (base === null) {
                if (!ra.toString().endsWith("c6e")) return;
                const cand = ra.sub(0x75C6E);
                if (looksLikeImage(cand)) { pendingBase = cand; pendingSince = Date.now(); }
            }
        } catch (e) {}
    }
});

function findExport(mod, name) {
    try {
        if (mod) return Process.getModuleByName(mod).findExportByName(name);
        return Module.getGlobalExportByName(name);
    } catch (e) { return null; }
}
["OpenClipboard", "GetClipboardData", "CloseClipboard"].forEach(function (fn) {
    const a = findExport("user32.dll", fn);
    if (!a) return;
    try {
        Interceptor.attach(a, {
            onEnter(args) { log("clip-api", { fn: fn, a0: args[0].toString(), a1: args[1] ? args[1].toString() : null }); },
            onLeave(ret) { try { log("clip-api-ret", { fn: fn, ret: ret.toString() }); } catch (e) {} }
        });
    } catch (e) {}
});

log("login-hooks-ready", { force: FORCE, forceAll: FORCEALL, forceExpiry: FORCE_EXPIRY });
