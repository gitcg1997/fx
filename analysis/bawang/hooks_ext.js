// Extended runtime probes: license response plaintext hunt + VM page dumps.
"use strict";

const LICENSE = __LICENSE__;          // injected by host as JSON string

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}
function hex(p, n) {
    if (!p || p.isNull() || n <= 0) return null;
    try {
        const b = new Uint8Array(p.readByteArray(Math.min(n, 4096)));
        let s = "";
        for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
        return s;
    } catch (e) { return null; }
}
function findExport(mod, name) {
    try {
        if (mod) return Process.getModuleByName(mod).findExportByName(name);
        return Module.getGlobalExportByName(name);
    } catch (e) { return null; }
}
const seen = new Set();
function hook(mod, name, callbacks) {
    const addr = findExport(mod, name);
    if (!addr) return;
    if (seen.has(addr.toString())) return;
    seen.add(addr.toString());
    try { Interceptor.attach(addr, callbacks); } catch (e) { log("hook-fail", { fn: name, err: String(e) }); }
}
function utf16Pat(s) {
    let out = [];
    for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        out.push((c & 0xff).toString(16).padStart(2, "0"), ((c >> 8) & 0xff).toString(16).padStart(2, "0"));
    }
    return out.join(" ");
}
function asciiPat(s) {
    const out = [];
    for (let i = 0; i < s.length; i++) out.push((s.charCodeAt(i) & 0xff).toString(16).padStart(2, "0"));
    return out.join(" ");
}

const NEEDLES = [
    { name: "lease16", pat: utf16Pat("HAP.PureEngine.Lease.v4") },
    { name: "lease8", pat: asciiPat("HAP.PureEngine.Lease.v4") },
    { name: "login16", pat: utf16Pat("HAPLogin.Session.v1") },
    { name: "license16", pat: utf16Pat(LICENSE) },
    { name: "license8", pat: asciiPat(LICENSE) },
];
const hits = Object.create(null);

function scanAll(why) {
    for (const needle of NEEDLES) {
        let n = 0;
        const ranges = Process.enumerateRanges("rw-", { coalesce: true })
            .concat(Process.enumerateRanges("r--", { coalesce: true }))
            .filter(r => r.size <= 0x4000000);
        const seenBases = new Set();
        for (const r of ranges) {
            if (n >= 8) break;
            const key = r.base.toString() + ":" + r.size;
            if (seenBases.has(key)) continue;
            seenBases.add(key);
            try {
                Memory.scanSync(r.base, r.size, needle.pat).slice(0, 8).forEach(m => {
                    const ctx = hex(m.address.sub(32), 96);
                    log("needle", { why: why, needle: needle.name, addr: m.address.toString(), ctx: ctx });
                    n++;
                });
            } catch (e) {}
        }
    }
}

// Snapshot of the receive buffer at several points (checks in-place decrypt).
function snapBuf(addr, label) {
    try { log("bufsnap", { label: label, addr: addr.toString(), data: hex(addr, 512) }); } catch (e) {}
}

// Dump the VM code region that owns an address (once per label).
function dumpRegion(addr, label) {
    try {
        const r = Process.findRangeByAddress(addr);
        if (!r) { log("dump-miss", { addr: addr.toString() }); return; }
        const data = r.base.readByteArray(r.size);
        send({ tag: "dump", label: label, base: r.base.toString(), size: r.size }, data);
    } catch (e) { log("dump-fail", { label: label, err: String(e) }); }
}

let respSeen = false;
let lastRespRet = null;

hook("ws2_32.dll", "recv", {
    onEnter(args) { this.buf = args[1]; this.len = args[2].toInt32(); },
    onLeave(ret) {
        const n = ret.toInt32();
        if (n <= 0) return;
        const isLicense = (n === 4 || n === 388);
        if (!isLicense) return;
        const head = hex(this.buf, Math.min(n, 8));
        log("recv2", { len: n, head: head, ret: this.returnAddress.toString() });
        if (n === 388) {
            respSeen = true;
            lastRespRet = this.returnAddress;
            const bufAddr = this.buf;
            log("resp-buf", { addr: bufAddr.toString(), first64: hex(bufAddr, 64) });
            setTimeout(() => { scanAll("t+0.5"); snapBuf(bufAddr, "t05"); dumpRegion(lastRespRet, "t05"); }, 500);
            setTimeout(() => { scanAll("t+2.0"); snapBuf(bufAddr, "t20"); dumpRegion(lastRespRet, "t20"); }, 2000);
            setTimeout(() => { scanAll("t+4.5"); snapBuf(bufAddr, "t45"); dumpRegion(lastRespRet, "t45"); }, 4500);
        }
    }
});

hook("user32.dll", "MessageBoxW", {
    onEnter(args) {
        let raw = null, bt = [];
        try { raw = hex(args[1], 256); } catch (e) {}
        try { bt = Thread.backtrace(this.context, Backtracer.FUZZY).slice(0, 24).map(p => p.toString()); } catch (e) {}
        log("msgbox-detail", { text_raw: raw, caption_raw: hex(args[2], 128), ret: this.returnAddress.toString(), bt: bt });
        scanAll("msgbox");
        dumpRegion(this.returnAddress, "msgbox");
    }
});
hook("user32.dll", "MessageBoxA", {
    onEnter(args) {
        let raw = null, bt = [];
        try { raw = hex(args[1], 256); } catch (e) {}
        try { bt = Thread.backtrace(this.context, Backtracer.FUZZY).slice(0, 24).map(p => p.toString()); } catch (e) {}
        log("msgboxA-detail", { text_raw: raw, caption_raw: hex(args[2], 128), ret: this.returnAddress.toString(), bt: bt });
        scanAll("msgboxA");
        dumpRegion(this.returnAddress, "msgbox");
    }
});

// Crypto / allocation surface (catch custom crypto going through APIs)
hook("advapi32.dll", "CryptAcquireContextW", { onEnter(a) { log("CryptAcquireContextW", { prov: a[3].toInt32() }); } });
hook("advapi32.dll", "CryptCreateHash", { onEnter(a) { log("CryptCreateHash", { alg: a[1].toInt32() }); } });
hook("advapi32.dll", "CryptHashData", {
    onEnter(a) { log("CryptHashData", { len: a[2].toInt32(), data: hex(a[1], a[2].toInt32()) }); }
});
hook("advapi32.dll", "CryptDeriveKey", { onEnter(a) { log("CryptDeriveKey", { alg: a[2].toInt32(), keylen: a[4].toInt32() }); } });
hook("advapi32.dll", "CryptDecrypt", {
    onEnter(a) { this.buf = a[1]; this.outlen = a[5]; log("CryptDecrypt-in", { len: a[3].toInt32(), data: hex(a[1], a[3].toInt32()) }); },
    onLeave(r) {
        try { const n = this.outlen.readU32(); log("CryptDecrypt-out", { ok: r.toInt32(), len: n, data: hex(this.buf, n) }); } catch (e) {}
    }
});
hook("bcrypt.dll", "BCryptCreateHash", { onEnter(a) { log("BCryptCreateHash", { alg: hex(a[1], 64) }); } });
hook("bcrypt.dll", "BCryptHashData", { onEnter(a) { log("BCryptHashData", { len: a[2].toInt32(), data: hex(a[1], a[2].toInt32()) }); } });
hook("bcrypt.dll", "BCryptFinishHash", { onEnter(a) { log("BCryptFinishHash", { len: a[2].toInt32(), out: hex(a[1], a[2].toInt32()) }); } });
hook("bcrypt.dll", "BCryptKeyDerivation", { onEnter(a) { log("BCryptKeyDerivation", { outlen: a[4].toInt32() }); } });

log("ext-ready", { license_len: LICENSE.length });
