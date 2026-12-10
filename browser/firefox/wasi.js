// Minimal WASI preview1 imports for the KeyWitness verifier (no files, no network):
// randomness, clocks, and stderr; everything else reports "not supported".
"use strict";
function keywitnessWasi(getMemory) {
  const ENOSYS = 52, EBADF = 8;
  const view = () => new DataView(getMemory().buffer);
  return {
    random_get(ptr, len) { crypto.getRandomValues(new Uint8Array(getMemory().buffer, ptr, len)); return 0; },
    clock_time_get(_id, _prec, out) { view().setBigUint64(out, BigInt(Date.now()) * 1000000n, true); return 0; },
    environ_sizes_get(c, s) { view().setUint32(c, 0, true); view().setUint32(s, 0, true); return 0; },
    environ_get() { return 0; },
    fd_write(fd, iovs, n, written) {
      let total = 0, text = "";
      for (let i = 0; i < n; i++) {
        const p = view().getUint32(iovs + i * 8, true), l = view().getUint32(iovs + i * 8 + 4, true);
        text += new TextDecoder().decode(new Uint8Array(getMemory().buffer, p, l)); total += l;
      }
      if (fd === 1 || fd === 2) console.debug("[keywitness-verify]", text);
      view().setUint32(written, total, true); return 0;
    },
    fd_prestat_get() { return EBADF; },
    fd_prestat_dir_name() { return EBADF; },
    fd_close() { return EBADF; }, fd_fdstat_get() { return EBADF; }, fd_filestat_get() { return EBADF; },
    fd_read() { return EBADF; }, fd_seek() { return EBADF; },
    path_open() { return ENOSYS; }, path_rename() { return ENOSYS; },
    proc_exit(code) { throw new Error("keywitness-verify exited " + code); },
  };
}

/** Load the verifier once; returns verify(requestObject) -> answerObject. */
async function loadKeyWitnessVerifier(bytes) {
  let memory;
  const { instance } = await WebAssembly.instantiate(bytes, { wasi_snapshot_preview1: keywitnessWasi(() => memory) });
  memory = instance.exports.memory;
  instance.exports._initialize();
  const x = instance.exports;
  return (req) => {
    const input = new TextEncoder().encode(JSON.stringify(req));
    const ip = x.keywitness_alloc(input.length);
    new Uint8Array(memory.buffer, ip, input.length).set(input);
    const op = x.keywitness_verify(ip, input.length);
    x.keywitness_free(ip, input.length);
    const len = new DataView(memory.buffer).getUint32(op, true);
    const out = new TextDecoder().decode(new Uint8Array(memory.buffer, op + 4, len).slice());
    x.keywitness_free(op, len + 4);
    return JSON.parse(out);
  };
}
if (typeof module !== "undefined") module.exports = { loadKeyWitnessVerifier };
