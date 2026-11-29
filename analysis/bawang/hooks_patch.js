// Integrity-probe: patch ONE byte at a chosen RVA (default: mid-function of a
// never-executed helper) and report whether the process survives.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

const PATCH_RVA = __PATCH_RVA__;       // e.g. 0xF4D5
const CTRL_RVA = __CTRL_RVA__;         // e.g. 0x200 (PE header padding) or -1
const QUERY_RVA = __QUERY_RVA__;       // e.g. 0x11E2DCB (engine region), query only

function looksLikeImage(b) {
    try {
        if (!b.and(0xfff).equals(0)) return false;
        if (b.readU16() !== 0x5a4d) return false;
        const pe = b.add(b.add(0x3c).readU32()).readU32();
        if (pe !== 0x00004550) return false;
        return b.add(0x425f0).readUtf16String(23) === "HAP.PureEngine.Lease.v4";
    } catch (e) { return false; }
}

function patchByte(addr, label) {
    try {
        const k32 = Process.getModuleByName("kernel32.dll");
        const VirtualProtect = new NativeFunction(k32.getExportByName("VirtualProtect"), "int",
            ["pointer", "ulong", "uint32", "pointer"]);
        const VirtualQuery = new NativeFunction(k32.getExportByName("VirtualQuery"), "pointer",
            ["pointer", "pointer", "ulong"]);
        const GetLastError = new NativeFunction(k32.getExportByName("GetLastError"), "uint32", []);
        const mbi = Memory.alloc(48);
        let info = null;
        if (!VirtualQuery(addr, mbi, 48).isNull()) {
            info = {
                base: mbi.readPointer().toString(),
                alloc_base: mbi.add(8).readPointer().toString(),
                region: mbi.add(24).readPointer().toString(),
                state: mbi.add(32).readU32(),       // 0x1000 COMMIT, 0x10000 RESERVE, 0x2000 FREE
                protect: mbi.add(36).readU32(),     // 0x20 RX, 0x40 RWX, 0x02 R, 0x04 RW, 0x10 EXECUTE
                type: mbi.add(40).readU32()         // 0x10000 PRIVATE, 0x40000 MAPPED, 0x1000000 IMAGE
            };
        }
        const old = Memory.alloc(4);
        const ret = VirtualProtect(addr, 0x1000, 0x40, old);
        const err = GetLastError();
        log("vprotect", { label: label, addr: addr.toString(), ret: ret, err: err, old_protect: old.readU32(), mbi: info });
        if (ret !== 0 && label !== "query") {
            const before = addr.readU8();
            addr.writeU8(0x90);
            log("patched", { label: label, rva: "0x" + addr.toString(16), before: before, after: addr.readU8() });
        } else if (ret !== 0) {
            // restore original protection for the query-only page
            const old2 = Memory.alloc(4);
            VirtualProtect(addr, 0x1000, info === null ? 0x20 : info.protect, old2);
            log("query-restored", { label: label, prot: info === null ? null : info.protect });
        }
    } catch (e) { log("patch-err", { label: label, err: String(e) }); }
}

let base = null, patched = false;
setInterval(function () {
    if (base !== null && !patched) {
        patched = true;
        if (PATCH_RVA >= 0) patchByte(base.add(PATCH_RVA), "target");
        if (CTRL_RVA >= 0) patchByte(base.add(CTRL_RVA), "control");
        if (QUERY_RVA >= 0) patchByte(base.add(QUERY_RVA), "query");
    }
}, 25);

let pending = null;
setInterval(function () {
    if (pending !== null && base === null) {
        base = pending; pending = null;
        log("patch-base", { base: base.toString() });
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

setInterval(function () {
    log("patch-alive", { t: Date.now() % 100000, base: base === null ? null : base.toString() });
}, 5000);

log("patch-ready", { patch_rva: PATCH_RVA, ctrl_rva: CTRL_RVA });
