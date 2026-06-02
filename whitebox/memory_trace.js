import { VM, VMAction, MemoryAccessType } from "./frida-qbdi.js";

const LIB     = "libnative-lib.so";
const FN_OFF  = 0x1780F0;
const CLASS   = "re.pwnme.MainActivity";
const CTRL    = 0xf0;

const DATA_VADDR = 0x28c000, DATA_SIZE = 0x8d4af;

const EXCLUDE = [
  { start: 0x272c80, end: 0x27cf20 },   // heavy non-crypto function
];
const NOISE = [{ start: 0x8d040, end: 0x8d200 }];  // string noise at .data tail

// How many traces to collect. 500 is usually enough for daredevil CPA;
// increase to 1000 if correlation peaks are weak.
const N_TRACES  = 500;

// Only keep .data accesses in the last TAIL_WINDOW entries of each trace.
// This focuses on rounds 9-10 where key material is directly visible.
// Set to Infinity to keep all accesses (larger files, slower DCA).
const TAIL_WINDOW = 6000;

const OUT_DIR = "/data/data/re.pwnme/dca/";
// ---------------------------------------------------------------------

function randInput() {
  // 16 printable ASCII bytes, same charset as the real app PIN+amount field.
  let s = "";
  for (let i = 0; i < 16; i++) s += String.fromCharCode(0x30 + (Math.random() * 10 | 0));
  return s;
}

function hex2(b) { return ("0" + (b & 0xff).toString(16)).slice(-2); }

setTimeout(function () {
  Java.perform(function () {
    // ---- one-time setup ----
    const lib       = Process.getModuleByName(LIB);
    const base      = lib.base;
    const fn        = base.add(FN_OFF);
    const dataStart = base.add(DATA_VADDR);
    const dataEnd   = dataStart.add(DATA_SIZE);
    console.log("[*] DCA_Tracer start");
    console.log("[*] base=" + base + "  .data=" + dataStart + ".." + dataEnd);

    const env = Java.vm.getEnv();

    // Grab a live MainActivity instance for the JNI thiz pointer.
    let thiz = null;
    Java.choose(CLASS, {
      onMatch(o) { if (!thiz) thiz = env.newGlobalRef(o.$h); },
      onComplete() {},
    });
    if (!thiz) { console.log("[!] no " + CLASS + " live — open the screen first"); return; }

    // Precompute noise filter (absolute addresses).
    const noiseAbs = NOISE.map(n => ({ s: dataStart.add(n.start), e: dataStart.add(n.end) }));

    // Make sure we can write the output directory.
    try { new File(OUT_DIR + ".keep", "w").close(); } catch (_) {}

    // Accumulated plaintexts list (appended each run, so restartable).
    let plaintexts = [];
    try { plaintexts = JSON.parse(File.readAllText(OUT_DIR + "plaintexts.json")); }
    catch (_) { /* first run */ }
    const startIdx = plaintexts.length;
    console.log("[*] resuming from trace index " + startIdx);

    // ---- QBDI VM (built once, reused for all N traces) ----
    const vm    = new VM();
    const state = vm.getGPRState();
    const stack = vm.allocateVirtualStack(state, 0x100000);
    vm.addInstrumentedModule(LIB);
    for (const r of EXCLUDE) {
      vm.removeInstrumentedRange(base.add(r.start), base.add(r.end));
    }
    vm.recordMemoryAccess(MemoryAccessType.MEMORY_READ_WRITE);

    // Per-run trace buffer — cleared before each vm.call().
    let traceBuffer = [];

    const cb = vm.newInstCallback(function (vm, gpr, fpr, _data) {
      const accs = vm.getInstMemoryAccess();
      for (let i = 0; i < accs.length; i++) {
        const a   = accs[i];
        const acc = ptr(a.accessAddress);
        if (acc.compare(dataStart) < 0 || acc.compare(dataEnd) >= 0) continue;
        let noisy = false;
        for (const n of noiseAbs) {
          if (acc.compare(n.s) >= 0 && acc.compare(n.e) < 0) { noisy = true; break; }
        }
        if (noisy) continue;
        traceBuffer.push([
          ptr(a.instAddress).sub(base).toInt32(),   // instruction offset
          acc.sub(dataStart).toInt32(),              // .data offset (address)
          a.size,                                    // access width in bytes
          a.value & 0xffffffff,                      // value read/written  <-- DCA signal
          (a.type & MemoryAccessType.MEMORY_WRITE) ? 1 : 0,
        ]);
      }
      return VMAction.CONTINUE;
    });

    vm.addMemRangeCB(dataStart, dataEnd, MemoryAccessType.MEMORY_READ_WRITE, cb, NULL);

    // ---- main collection loop ----
    const inputBuf = Memory.alloc(16);
    const tTotal   = Date.now();

    for (let idx = startIdx; idx < startIdx + N_TRACES; idx++) {
      const input = randInput();

      // Build the JNI jbyteArray for this input.
      for (let i = 0; i < 16; i++) inputBuf.add(i).writeS8(input.charCodeAt(i));
      const jarr = env.newByteArray(16);
      env.setByteArrayRegion(jarr, 0, 16, inputBuf);

      // Clear trace buffer before this run.
      traceBuffer = [];

      let ct = null;
      try {
        const ret = vm.call(fn, [env.handle, thiz, jarr, CTRL]);
        if (!ret.isNull()) {
          const len = env.getArrayLength(ret);
          const buf = Memory.alloc(len);
          env.getByteArrayRegion(ret, 0, len, buf);
          ct = [];
          for (let i = 1; i <= 16; i++) ct.push(buf.add(i).readU8());  // offset=1
          env.deleteLocalRef(ret);
        }
      } catch (e) {
        console.log("[!] vm.call error at trace " + idx + ": " + e);
        env.deleteLocalRef(jarr);
        continue;
      }
      env.deleteLocalRef(jarr);

      if (!ct) { console.log("[!] null ciphertext at trace " + idx + ", skipping"); continue; }

      // Apply tail window (focus on last rounds).
      const tail = (TAIL_WINDOW === Infinity)
        ? traceBuffer
        : traceBuffer.slice(-TAIL_WINDOW);

      // Write trace file.
      const traceFile = OUT_DIR + "trace_" + String(idx).padStart(4, "0") + ".json";
      try {
        const f = new File(traceFile, "w");
        f.write(JSON.stringify(tail));
        f.flush(); f.close();
      } catch (e) {
        console.log("[!] write failed for " + traceFile + ": " + e);
        continue;
      }

      // Accumulate plaintext + ciphertext metadata.
      plaintexts.push({
        idx,
        pt: input.split("").map(c => c.charCodeAt(0)),
        ct,
      });

      if ((idx - startIdx + 1) % 50 === 0 || idx === startIdx + N_TRACES - 1) {
        // Checkpoint plaintexts every 50 traces.
        try {
          const pf = new File(OUT_DIR + "plaintexts.json", "w");
          pf.write(JSON.stringify(plaintexts));
          pf.flush(); pf.close();
        } catch (e) { console.log("[!] plaintexts checkpoint failed: " + e); }
        const elapsed = ((Date.now() - tTotal) / 1000).toFixed(1);
        console.log("[+] " + (idx - startIdx + 1) + "/" + N_TRACES
          + " traces done  (" + elapsed + "s)  last ct="
          + ct.map(hex2).join(""));
      }
    }

    vm.alignedFree(stack);
    console.log("[*] collection complete — " + N_TRACES + " traces in " + OUT_DIR);
    console.log("[*] next step: pull traces + plaintexts.json, run dca_format.py");
  });
}, 200);
