// Catch whoever terminates the process after a code-page modification.
// Hooks the exit path in real system modules and logs a backtrace.
"use strict";

function log(tag, obj) {
    send(Object.assign({ tag: tag, ts: new Date().toISOString() }, obj));
}
function bt(ctx) {
    try { return Thread.backtrace(ctx, Backtracer.FUZZY).slice(0, 16).map(p => p.toString()); }
    catch (e) { return ["bt-fail: " + e]; }
}

const TARGETS = [
    ["kernel32.dll", "ExitProcess"],
    ["kernel32.dll", "TerminateProcess"],
    ["kernel32.dll", "FatalExit"],
    ["ntdll.dll", "NtTerminateProcess"],
    ["ntdll.dll", "RtlExitUserProcess"],
    ["ntdll.dll", "RtlExitUserThread"],
    ["ntdll.dll", "NtTerminateThread"],
];

TARGETS.forEach(function (pair) {
    let addr = null;
    try { addr = Process.getModuleByName(pair[0]).findExportByName(pair[1]); } catch (e) {}
    if (!addr) { try { addr = Module.getGlobalExportByName(pair[1]); } catch (e) {} }
    if (!addr) { log("exit-hook-miss", { mod: pair[0], fn: pair[1] }); return; }
    try {
        Interceptor.attach(addr, {
            onEnter(args) {
                log("exit-call", {
                    fn: pair[1], mod: pair[0], a0: args[0] ? args[0].toString() : null,
                    a1: args[1] ? args[1].toString() : null, bt: bt(this.context)
                });
            }
        });
        log("exit-hook", { mod: pair[0], fn: pair[1], addr: addr.toString() });
    } catch (e) {
        log("exit-hook-fail", { mod: pair[0], fn: pair[1], err: String(e) });
    }
});

log("exit-hooks-ready", {});
