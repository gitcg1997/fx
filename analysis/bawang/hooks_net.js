// Network / license-surface hooks for the 41.ps1 -> 41.dll manual-map loader.
// Loaded into the spawned powershell.exe before the script runs.
"use strict";

const seen = new Set();
function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}
function wide(p) {
    if (!p || p.isNull()) return null;
    try { return p.readUtf16String(); } catch (e) { return null; }
}
function ansi(p) {
    if (!p || p.isNull()) return null;
    try { return p.readUtf8String(); } catch (e) { return null; }
}
function hex(p, n) {
    if (!p || p.isNull() || n <= 0) return null;
    const len = Math.min(n, 512);
    try {
        const b = new Uint8Array(p.readByteArray(len));
        let s = "";
        for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
        return s;
    } catch (e) { return null; }
}
function bufText(p, n) {
    if (!p || p.isNull() || n <= 0) return null;
    const len = Math.min(n, 4096);
    try {
        const bytes = new Uint8Array(p.readByteArray(len));
        let s = "";
        for (let i = 0; i < bytes.length; i++) {
            const c = bytes[i];
            s += (c >= 32 && c < 127) ? String.fromCharCode(c) : (c === 10 || c === 13 ? " " : ".");
        }
        return s;
    } catch (e) { return null; }
}

// Frida 17 removed Module.findExportByName; use module-scoped lookup.
function findExport(mod, name) {
    try {
        if (mod) return Process.getModuleByName(mod).findExportByName(name);
        return Module.getGlobalExportByName(name);
    } catch (e) {
        return null;
    }
}

function hook(mod, name, callbacks) {
    const addr = findExport(mod, name);
    if (!addr) { log("miss", { fn: mod + "!" + name }); return; }
    if (seen.has(addr.toString())) return;
    seen.add(addr.toString());
    try {
        Interceptor.attach(addr, callbacks);
        log("hook", { fn: mod + "!" + name, addr: addr.toString() });
    } catch (e) {
        log("hook-fail", { fn: name, err: String(e) });
    }
}

// ---- WININET -------------------------------------------------------------
function installWininet() {
hook("wininet.dll", "InternetOpenW", {
    onEnter(args) { log("InternetOpenW", { agent: wide(args[0]), access: args[1].toInt32(), proxy: wide(args[2]), bypass: wide(args[3]) }); }
});
hook("wininet.dll", "InternetConnectW", {
    onEnter(args) { log("InternetConnectW", { server: wide(args[1]), port: args[2].toInt32() & 0xffff, user: wide(args[3]), service: args[6].toInt32() }); }
});
hook("wininet.dll", "InternetOpenUrlW", {
    onEnter(args) { log("InternetOpenUrlW", { url: wide(args[1]), headers: wide(args[2]) }); }
});
hook("wininet.dll", "HttpOpenRequestW", {
    onEnter(args) { log("HttpOpenRequestW", { verb: wide(args[1]), object: wide(args[2]), version: wide(args[3]), referer: wide(args[4]), flags: args[6].toInt32() }); }
});
hook("wininet.dll", "HttpSendRequestW", {
    onEnter(args) {
        const bodyLen = args[4].toInt32();
        log("HttpSendRequestW", { headers: wide(args[1]), body_len: bodyLen, body: bufText(args[3], bodyLen) });
    }
});
hook("wininet.dll", "HttpSendRequestA", {
    onEnter(args) {
        const bodyLen = args[4].toInt32();
        log("HttpSendRequestA", { headers: ansi(args[1]), body_len: bodyLen, body: bufText(args[3], bodyLen) });
    }
});
hook("wininet.dll", "InternetReadFile", {
    onEnter(args) { this.hFile = args[0]; this.buf = args[1]; this.pOut = args[3]; },
    onLeave(ret) {
        try {
            if (ret.toInt32() === 0) return;
            const n = this.pOut.readU32();
            if (n > 0) log("InternetReadFile", { len: n, body: bufText(this.buf, n) });
        } catch (e) {}
    }
});
hook("wininet.dll", "InternetQueryDataAvailable", {
    onEnter(args) { this.pOut = args[1]; },
    onLeave(ret) { try { if (ret.toInt32()) log("InternetQueryDataAvailable", { avail: this.pOut.readU32() }); } catch (e) {} }
});
}
installWininet();


// ---- Winsock -------------------------------------------------------------
hook("ws2_32.dll", "getaddrinfo", {
    onEnter(args) { log("getaddrinfo", { host: ansi(args[0]), service: ansi(args[1]) }); }
});
hook("ws2_32.dll", "GetAddrInfoW", {
    onEnter(args) { log("GetAddrInfoW", { host: wide(args[0]), service: wide(args[1]) }); }
});
hook("ws2_32.dll", "connect", {
    onEnter(args) {
        try {
            const sa = args[1];
            const fam = sa.readU16();
            let out = { family: fam };
            if (fam === 2) { out.port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
                out.ip = [0,1,2,3].map(i => sa.add(4 + i).readU8()).join("."); }
            log("connect", out);
        } catch (e) { log("connect", { err: String(e) }); }
    }
});
hook("ws2_32.dll", "send", {
    onEnter(args) {
        const len = args[2].toInt32();
        let bt = [];
        try { if (len > 0 && len <= 2048) bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 8).map(p => p.toString()); } catch (e) {}
        log("send", { len: len, data: hex(args[1], len), head: len > 0 ? bufText(args[1], Math.min(len, 64)) : null, ret: this.returnAddress.toString(), bt: bt });
    }
});
hook("ws2_32.dll", "recv", {
    onEnter(args) { this.buf = args[1]; this.len = args[2].toInt32(); },
    onLeave(ret) {
        try {
            const n = ret.toInt32();
            if (n > 0) {
                let bt = [];
                try { if (n <= 2048) bt = Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 8).map(p => p.toString()); } catch (e) {}
                log("recv", { len: n, data: hex(this.buf, n), head: bufText(this.buf, Math.min(n, 64)), ret: this.returnAddress.toString(), bt: bt });
            }
        } catch (e) {}
    }
});
hook("ws2_32.dll", "WSASend", {
    onEnter(args) {
        try {
            const n = args[2].toInt32();
            const bufs = [];
            for (let i = 0; i < Math.min(n, 8); i++) {
                const len = args[1].add(i * 16).readU32();
                const ptr = args[1].add(i * 16 + 8).readPointer();
                bufs.push({ len: len, data: hex(ptr, len) });
            }
            log("WSASend", { buffers: n, bufs: bufs });
        } catch (e) { log("WSASend", { err: String(e) }); }
    }
});
hook("ws2_32.dll", "WSARecv", {
    onEnter(args) { this.pBufs = args[1]; this.nBufs = args[2].toInt32(); this.pOut = args[4]; },
    onLeave(ret) {
        try {
            if (ret.toInt32() !== 0) return;
            const got = this.pOut.readU32();
            let hexs = null, total = 0;
            for (let i = 0; i < Math.min(this.nBufs, 8); i++) {
                const len = this.pBufs.add(i * 16).readU32();
                const ptr = this.pBufs.add(i * 16 + 8).readPointer();
                total += len;
                if (ptr && !ptr.isNull() && len > 0) hexs = hex(ptr, len);
            }
            log("WSARecv", { got: got, total: total, data: hexs });
        } catch (e) {}
    }
});

// ---- Machine binding -----------------------------------------------------
hook("kernel32.dll", "GetComputerNameW", {
    onEnter(args) { this.buf = args[0]; },
    onLeave(ret) { try { log("GetComputerNameW", { name: wide(this.buf) }); } catch (e) {} }
});
hook("kernel32.dll", "GetVolumeInformationW", {
    onEnter(args) { log("GetVolumeInformationW", { root: wide(args[0]) }); }
});
hook("kernel32.dll", "GetSystemInfo", { onEnter() { log("GetSystemInfo", {}); } });
hook("kernel32.dll", "GlobalMemoryStatusEx", { onEnter() { log("GlobalMemoryStatusEx", {}); } });
hook("kernel32.dll", "GetSystemFirmwareTable", {
    onEnter(args) { log("GetSystemFirmwareTable", { sig: args[0].toInt32(), size: args[2].toInt32() }); }
});
hook("kernel32.dll", "MessageBoxW", {
    onEnter(args) { log("MessageBoxW", { text: wide(args[1]), caption: wide(args[2]), type: args[3].toInt32() }); }
});

// ---- Registry / crypto ---------------------------------------------------
hook("advapi32.dll", "RegOpenKeyExW", {
    onEnter(args) { log("RegOpenKeyExW", { subkey: wide(args[1]) }); }
});
hook("advapi32.dll", "RegQueryValueExW", {
    onEnter(args) { log("RegQueryValueExW", { value: wide(args[1]) }); }
});
hook("crypt32.dll", "CryptProtectData", {
    onEnter(args) {
        try { log("CryptProtectData", { in_len: args[0].readU32(), desc: wide(args[1]) }); } catch (e) {}
    }
});
hook("bcrypt.dll", "BCryptGetProperty", {
    onEnter(args) { log("BCryptGetProperty", { prop: wide(args[1]) }); }
});

// ---- UI (login window / dialogs) ----------------------------------------
function installUser32() {
hook("user32.dll", "CreateWindowExW", {
    onEnter(args) { log("CreateWindowExW", { exstyle: args[0].toInt32(), cls: wide(args[1]), title: wide(args[2]), style: args[3].toInt32() }); }
});
hook("user32.dll", "ShowWindow", {
    onEnter(args) { log("ShowWindow", { hwnd: args[0].toString(), cmd: args[1].toInt32() }); }
});
hook("user32.dll", "SetWindowTextW", {
    onEnter(args) { log("SetWindowTextW", { hwnd: args[0].toString(), text: wide(args[1]) }); }
});
hook("user32.dll", "GetWindowTextW", {
    onEnter(args) { this.buf = args[1]; },
    onLeave(ret) { try { if (ret.toInt32() > 0) log("GetWindowTextW", { text: wide(this.buf) }); } catch (e) {} }
});
hook("user32.dll", "SetDlgItemTextW", {
    onEnter(args) { log("SetDlgItemTextW", { id: args[1].toInt32(), text: wide(args[2]) }); }
});
hook("user32.dll", "GetDlgItemTextW", {
    onEnter(args) { this.buf = args[2]; },
    onLeave(ret) { try { if (ret.toInt32() > 0) log("GetDlgItemTextW", { text: wide(this.buf) }); } catch (e) {} }
});
hook("user32.dll", "EndDialog", {
    onEnter(args) { log("EndDialog", { hwnd: args[0].toString(), result: args[1].toInt32() }); }
});

hook("user32.dll", "MessageBoxW", {
    onEnter(args) {
        log("MessageBoxW", { text: wide(args[1]), caption: wide(args[2]), type: args[3].toInt32(), ret: this.returnAddress.toString() });
    }
});
hook("user32.dll", "MessageBoxA", {
    onEnter(args) {
        log("MessageBoxA", { text: ansi(args[1]), caption: ansi(args[2]), type: args[3].toInt32(), ret: this.returnAddress.toString() });
    }
});
hook("user32.dll", "CreateDialogIndirectParamW", {
    onEnter(args) { log("CreateDialogIndirectParamW", { ret: this.returnAddress.toString() }); }
});
}
installUser32();

// ---- BCrypt (plaintext before/after crypto) ------------------------------
function installBcrypt() {
    hook("bcrypt.dll", "BCryptEncrypt", {
        onEnter(a) { this.in = a[1]; this.inLen = a[2].toInt32(); this.outLenPtr = a[8]; this.out = a[6]; },
        onLeave(r) {
            try {
                log("BCryptEncrypt", {
                    status: r.toInt32(), in_len: this.inLen, in: bufText(this.in, this.inLen),
                    in_hex: hex(this.in, this.inLen), out_len: this.outLenPtr.readU32(), out_hex: hex(this.out, this.outLenPtr.readU32())
                });
            } catch (e) {}
        }
    });
    hook("bcrypt.dll", "BCryptDecrypt", {
        onEnter(a) { this.in = a[1]; this.inLen = a[2].toInt32(); this.out = a[6]; this.outLenPtr = a[8]; },
        onLeave(r) {
            try {
                const n = this.outLenPtr.readU32();
                log("BCryptDecrypt", {
                    status: r.toInt32(), in_len: this.inLen, in_hex: hex(this.in, this.inLen),
                    out_len: n, out: bufText(this.out, n), out_hex: hex(this.out, n)
                });
            } catch (e) {}
        }
    });
    hook("bcrypt.dll", "BCryptGenerateSymmetricKey", {
        onEnter(a) { this.secret = a[4]; this.secretLen = a[5].toInt32(); },
        onLeave(r) { try { log("BCryptGenerateSymmetricKey", { status: r.toInt32(), secret_len: this.secretLen, secret_hex: hex(this.secret, this.secretLen) }); } catch (e) {} }
    });
    hook("bcrypt.dll", "BCryptDeriveKey", {
        onEnter(a) { this.secret = a[0]; },
        onLeave(r) { log("BCryptDeriveKey", { status: r.toInt32() }); }
    });
}
installBcrypt();
try {
    Process.attachModuleObserver({
        onAdded(m) {
            const n = (m.name || "").toLowerCase();
            if (n === "bcrypt.dll") installBcrypt();
            if (n === "wininet.dll") installWininet();
            if (n === "winhttp.dll") installWinhttp();
            if (n === "user32.dll") installUser32();
        }
    });
} catch (e) { log("observer-fail", { err: String(e) }); }

function installWinhttp() {
    hook("winhttp.dll", "WinHttpOpen", {
        onEnter(a) { log("WinHttpOpen", { agent: wide(a[0]), access: a[1].toInt32() }); }
    });
    hook("winhttp.dll", "WinHttpConnect", {
        onEnter(a) { log("WinHttpConnect", { server: wide(a[1]), port: a[2].toInt32() & 0xffff }); }
    });
    hook("winhttp.dll", "WinHttpOpenRequest", {
        onEnter(a) { log("WinHttpOpenRequest", { verb: wide(a[1]), path: wide(a[2]) }); }
    });
    hook("winhttp.dll", "WinHttpSendRequest", {
        onEnter(a) { const n = a[4].toInt32(); log("WinHttpSendRequest", { headers: wide(a[1]), body_len: n, body: bufText(a[3], n) }); }
    });
    hook("winhttp.dll", "WinHttpReceiveResponse", { onEnter() { log("WinHttpReceiveResponse", {}); } });
}
installWinhttp();

// ---- Dialogs -------------------------------------------------------------
hook("user32.dll", "DialogBoxParamW", {
    onEnter(args) { log("DialogBoxParamW", { template: args[1].toString(), title: wide(args[3]) }); }
});
hook("user32.dll", "CreateDialogParamW", {
    onEnter(args) { log("CreateDialogParamW", { template: args[1].toString(), title: wide(args[3]) }); }
});
hook("comctl32.dll", "InitCommonControlsEx", { onEnter() { log("InitCommonControlsEx", {}); } });


// One-shot memory map probe once the login exchange has happened.
setTimeout(function () {
    try {
        const probes = [ptr("0x20e75ded"), ptr("0x20da8cd9"), ptr("0x21b9d64a")];
        probes.forEach(function (a) {
            try {
                const r = Process.findRangeByAddress(a);
                log("range", { addr: a.toString(), base: r.base.toString(), size: r.size, prot: r.protection });
            } catch (e) { log("range-miss", { addr: a.toString() }); }
        });
        Process.enumerateRanges("r-x").filter(function (r) { return r.size > 0x100000; }).slice(0, 15).forEach(function (r) {
            log("bigrange", { base: r.base.toString(), size: r.size, prot: r.protection });
        });
    } catch (e) { log("probe-fail", { err: String(e) }); }
}, 50000);

log("ready", {});
