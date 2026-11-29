// Suppress the client's error dialogs by replacing user32's MessageBox entry points.
// user32 is not part of the protected image, so this does not trip the image guard.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}

function wide(p, max) {
    try { return p.isNull() ? null : p.readUtf16String(max || 300); } catch (e) { return null; }
}

let n = 0;
const cbW = new NativeCallback(function (hwnd, text, cap, type) {
    n++;
    log("box-suppressed", { n: n, fn: "MessageBoxW", hwnd: hwnd.toString(), text: wide(text), cap: wide(cap), type: type.toInt32() });
    return 1;
}, "int", ["pointer", "pointer", "pointer", "uint32"]);

const cbA = new NativeCallback(function (hwnd, text, cap, type) {
    n++;
    log("box-suppressed", { n: n, fn: "MessageBoxA", hwnd: hwnd.toString(), text: (function () { try { return text.isNull() ? null : text.readCString(300); } catch (e) { return null; } })(), cap: (function () { try { return cap.isNull() ? null : cap.readCString(300); } catch (e) { return null; } })(), type: type.toInt32() });
    return 1;
}, "int", ["pointer", "pointer", "pointer", "uint32"]);

function resolve(mod, name) {
    try { return Process.getModuleByName(mod).getExportByName(name); } catch (e) { return null; }
}

function install(mod, name, cb) {
    const p = resolve(mod, name);
    if (p === null) { log("box-miss", { mod: mod, fn: name }); return; }
    try {
        Interceptor.replace(p, cb);
        log("box-replaced", { mod: mod, fn: name, addr: p.toString() });
    } catch (e) { log("box-replace-err", { mod: mod, fn: name, err: String(e) }); }
}

install("user32.dll", "MessageBoxW", cbW);
install("user32.dll", "MessageBoxA", cbA);
install("kernel32.dll", "MessageBoxW", cbW);
install("kernel32.dll", "MessageBoxA", cbA);

setInterval(function () {
    log("box-heartbeat", { suppressed: n });
}, 10000);
