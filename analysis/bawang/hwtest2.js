"use strict";
function log(t, o) { send(Object.assign({ tag: t }, o)); }
try {
  const b = Memory.alloc(0x4D0);
  log("alloc", { p: b.toString(), aligned: b.and(0xfff).toString() });
  b.writeByteArray(new Uint8Array(0x4D0));
  log("wb", {});
  b.writeU32(0x30, 0x1234);
  log("wu32", { v: b.add(0x30).readU32() });
  const b2 = Memory.alloc(16);
  b2.writePointer(ptr(0x1234));
  log("wp", {});
} catch (e) { log("err", { e: String(e) }); }
log("done", {});
