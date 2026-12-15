import {dlopen, JSCallback, ptr, read, toArrayBuffer} from 'bun:ffi';
import {requireRuntimeSigner} from './runtime-signer.js';

const OK = 0, INTERNAL_ERROR = 6, PROOF_UNAVAILABLE = 9, FEATURE_XPC = 1, FEATURE_SINGLE_EXCHANGE = 4, CALL_SINGLE_EXCHANGE = 2;
const FEATURE_OPEN_FAILURE = 8, CALL_REPORT_OPEN_FAILURE = 4;
const TIMEOUT = 1, FEATURE_TIMED_CALL = 16, TOO_LARGE = 11, FEATURE_CONTINUED = 128;
const EXPECTATION_SIZE = 48, EXPECTATION_V2_SIZE = 56;
const utf8 = new TextDecoder('utf-8', {fatal: true});

function optional(library, symbols) {
  try { return dlopen(library, symbols).symbols; } catch { return null; }
}

function features(library) {
  let handle;
  try {
    handle = dlopen(library, {oa_ipc_features: {args: [], returns: 'u32'}});
    return handle.symbols.oa_ipc_features();
  } catch { return 0; }
  finally { handle?.close(); }
}

/* oa_ipc_server_expectation on the 64-bit little-endian platforms Bun supports:
   four u32 fields, then pointer/length pairs for the principal and program byte
   spans; version 2 adds require_runtime_signer and a zero u32, sent when
   requireRuntimeSigner asks for the publisher check. The spans stay
   referenced until the call returns. */
function expectation(server, keep, capabilities = 0) {
  const principal = new TextEncoder().encode(server.principal);
  const program = new TextEncoder().encode(server.program);
  const signer = requireRuntimeSigner(server, capabilities);
  const size = signer ? EXPECTATION_V2_SIZE : EXPECTATION_SIZE;
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, size, true);
  view.setUint32(4, signer ? 2 : 1, true);
  if (signer) view.setUint32(48, 1, true);
  view.setUint32(8, server.principalKind, true);
  view.setUint32(12, 0, true);
  view.setBigUint64(16, BigInt(ptr(principal)), true);
  view.setBigUint64(24, BigInt(principal.byteLength), true);
  view.setBigUint64(32, BigInt(ptr(program)), true);
  view.setBigUint64(40, BigInt(program.byteLength), true);
  keep.push(principal, program, bytes);
  return bytes;
}

function call(request) {
  const keep = [];
  let library, timedLibrary, retime;
  let replyPointer = 0;
  try {
    const xpc = request.endpoint.startsWith('xpc:');
    const single = !request.sessions && !xpc;
    const capabilities = features(request.library);
    if (single) {
      if (!(capabilities & FEATURE_SINGLE_EXCHANGE))
        return {status: PROOF_UNAVAILABLE, sent: 0, message: 'native single exchange unavailable'};
    }
    if (xpc) {
      if (!request.server || (capabilities & FEATURE_XPC) === 0) {
        return {status: PROOF_UNAVAILABLE, sent: 0,
          message: 'XPC endpoints require a server identity expectation and a library with XPC support'};
      }
    }
    const bound = request.bound ?? request.maxFrame;
    library = dlopen(request.library, {
      oa_ipc_session_call: {args: ['ptr', 'u64', 'u32', 'ptr', 'ptr', 'ptr', 'u64', 'u32', 'u32', 'ptr', 'ptr'], returns: 'i32'},
      oa_ipc_reply_data: {args: ['ptr', 'ptr'], returns: 'ptr'},
      oa_ipc_reply_release: {args: ['ptr'], returns: 'void'},
    });
    const endpoint = new TextEncoder().encode(request.endpoint);
    const frame = new Uint8Array(request.frame);
    const server = request.server ? expectation(request.server, keep, capabilities) : null;
    const reply = new BigUint64Array(1);
    const sent = new BigUint64Array(1);
    const flags = (request.reply ? 0 : 1) | (single ? CALL_SINGLE_EXCHANGE : 0) |
      (!xpc && (capabilities & FEATURE_OPEN_FAILURE) ? CALL_REPORT_OPEN_FAILURE : 0);
    const {timedHead, timedTail} = request;
    if (request.reply && request.sessions && !xpc && (capabilities & FEATURE_TIMED_CALL) &&
        timedHead instanceof Uint8Array && timedTail instanceof Uint8Array &&
        timedHead.byteLength + 10 + timedTail.byteLength <= bound) {
      try {
        timedLibrary = dlopen(request.library, {oa_ipc_session_call_timed: {
          args: ['ptr', 'u64', 'u32', 'ptr', 'ptr', 'ptr', 'u64', 'u32', 'u32', 'function', 'ptr', 'ptr', 'ptr'], returns: 'i32',
        }});
      } catch { /* Older libraries can still send the original frame. */ }
    }
    let timeout = request.timeout;
    if (timedLibrary) {
      const encoder = new TextEncoder();
      // The C callback runs synchronously on this worker. Keep every result
      // pinned, including the first result if a closing repeat retimes again.
      retime = new JSCallback((_context, remaining, output, length) => {
        try {
          const digits = encoder.encode(String(remaining));
          const bytes = new Uint8Array(timedHead.byteLength + digits.byteLength + timedTail.byteLength);
          bytes.set(timedHead);
          bytes.set(digits, timedHead.byteLength);
          bytes.set(timedTail, timedHead.byteLength + digits.byteLength);
          keep.push(bytes);
          new DataView(toArrayBuffer(output, 0, 8)).setBigUint64(0, BigInt(ptr(bytes)), true);
          new DataView(toArrayBuffer(length, 0, 8)).setBigUint64(0, BigInt(bytes.byteLength), true);
          return OK;
        } catch { return INTERNAL_ERROR; }
      }, {args: ['ptr', 'u32', 'ptr', 'ptr'], returns: 'i32'});
      // Worker startup and copying count against the original waiting budget.
      timeout = Math.min(timeout, Math.floor(request.timedDeadline - (performance.timeOrigin + performance.now())));
      if (timeout <= 0) return {status: TIMEOUT, sent: 0, message: 'waiting budget exhausted'};
    }
    const args = [endpoint, BigInt(endpoint.byteLength), timeout,
      request.cancellation, server, frame.byteLength ? frame : null, BigInt(frame.byteLength), request.maxFrame,
      flags];
    const status = timedLibrary
      ? timedLibrary.symbols.oa_ipc_session_call_timed(...args, retime.ptr, null, reply, sent)
      : library.symbols.oa_ipc_session_call(...args, reply, sent);
    replyPointer = Number(reply[0]);
    let bytes = null;
    if (status === OK && request.reply) {
      const length = new BigUint64Array(1);
      const data = library.symbols.oa_ipc_reply_data(replyPointer, length);
      bytes = length[0] === 0n ? new Uint8Array() : new Uint8Array(toArrayBuffer(data, 0, Number(length[0]))).slice();
    }
    return {status, sent: Number(sent[0]), reply: bytes};
  } finally {
    if (replyPointer) library?.symbols.oa_ipc_reply_release(replyPointer);
    retime?.close();
    keep.length = 0;
    timedLibrary?.close();
    library?.close();
  }
}

/* The installed runtime's identity, copied out of the native selection and
   released before answering. Validation matches the Node addon. */
function select(request) {
  const library = optional(request.library, {
    oa_ipc_select_runtime: {args: ['u32', 'ptr', 'ptr'], returns: 'i32'},
    oa_ipc_selected_server: {args: ['ptr'], returns: 'ptr'},
    oa_ipc_runtime_selection_release: {args: ['ptr'], returns: 'void'},
  });
  if (!library) return {status: PROOF_UNAVAILABLE, message: 'native runtime selection unavailable'};
  const handle = new BigUint64Array(1);
  const status = library.oa_ipc_select_runtime(request.timeout, request.cancellation, handle);
  if (status !== OK) return {status, message: 'installed runtime selection failed'};
  const selection = Number(handle[0]);
  if (!selection) return {status: INTERNAL_ERROR, message: 'native runtime selection absent'};
  try {
    const server = library.oa_ipc_selected_server(selection);
    if (!server) return {status: INTERNAL_ERROR, message: 'native runtime identity absent'};
    const principalLength = Number(read.u64(server, 24));
    const programLength = Number(read.u64(server, 40));
    const principal = read.ptr(server, 16);
    const program = read.ptr(server, 32);
    if (read.u32(server, 0) !== EXPECTATION_SIZE || read.u32(server, 4) !== 1 || read.u32(server, 12) !== 0 ||
        !principal || !program || !(principalLength > 0 && principalLength <= 65536) ||
        !(programLength > 0 && programLength <= 65536)) {
      return {status: INTERNAL_ERROR, message: 'invalid native runtime identity'};
    }
    return {status: OK, principalKind: read.u32(server, 8),
      principal: utf8.decode(new Uint8Array(toArrayBuffer(principal, 0, principalLength)).slice()),
      program: utf8.decode(new Uint8Array(toArrayBuffer(program, 0, programLength)).slice())};
  } finally {
    library.oa_ipc_runtime_selection_release(selection);
  }
}

/* A request in parts (IPC-S13) held by this worker: begin opens the native
   call, each part and the end send the copy they carry, release frees it. */
let parts = null;
function stepParts(request) {
  if (request.op === 'begin') {
    const capabilities = features(request.library);
    if (!(capabilities & FEATURE_CONTINUED)) return {status: TOO_LARGE, sent: 0, message: 'request too large'};
    const library = dlopen(request.library, {
      oa_ipc_call_begin: {args: ['ptr', 'u64', 'u32', 'ptr', 'ptr', 'u64', 'u32', 'u32', 'ptr'], returns: 'i32'},
      oa_ipc_call_part: {args: ['ptr', 'ptr', 'u64', 'ptr'], returns: 'i32'},
      oa_ipc_call_end: {args: ['ptr', 'ptr', 'u64', 'ptr', 'ptr'], returns: 'i32'},
      oa_ipc_call_release: {args: ['ptr'], returns: 'void'},
      oa_ipc_reply_data: {args: ['ptr', 'ptr'], returns: 'ptr'},
      oa_ipc_reply_release: {args: ['ptr'], returns: 'void'},
    });
    const keep = [], endpoint = new TextEncoder().encode(request.endpoint), out = new BigUint64Array(1);
    const server = request.server ? expectation(request.server, keep, capabilities) : null;
    const status = library.symbols.oa_ipc_call_begin(endpoint, BigInt(endpoint.byteLength), request.timeout,
      request.cancellation, server, BigInt(request.frameLength), request.maxFrame, request.reply ? 0 : 1, out);
    parts = {library, call: Number(out[0]), reply: request.reply};
    return {status, sent: 0, message: 'request in parts not begun'};
  }
  const {library, call} = parts ?? {};
  if (request.op === 'release') {
    if (call) library.symbols.oa_ipc_call_release(call);
    library?.close();
    parts = null;
    return {status: OK};
  }
  const bytes = request.bytes.byteLength ? request.bytes : null;
  if (request.op === 'part') {
    const answered = new Uint8Array(1);
    const status = library.symbols.oa_ipc_call_part(call, bytes, BigInt(request.bytes.byteLength), answered);
    return {status, answered: answered[0] !== 0, message: 'request part not sent'};
  }
  const reply = new BigUint64Array(1), sent = new BigUint64Array(1), length = new BigUint64Array(1);
  const status = library.symbols.oa_ipc_call_end(call, bytes, BigInt(request.bytes.byteLength), reply, sent);
  let answer = null;
  if (status === OK && parts.reply) {
    const data = library.symbols.oa_ipc_reply_data(Number(reply[0]), length);
    answer = length[0] === 0n ? new Uint8Array() : new Uint8Array(toArrayBuffer(data, 0, Number(length[0]))).slice();
  }
  if (reply[0]) library.symbols.oa_ipc_reply_release(Number(reply[0]));
  return {status, sent: Number(sent[0]), reply: answer, message: 'request in parts failed'};
}

function activate(request) {
  let library;
  const keep=[];
  try {
    try {
      library=dlopen(request.library, {
        oa_ipc_features:{args:[],returns:'u32'},
        oa_ipc_activate_runtime:{args:['ptr','u32','ptr','ptr'],returns:'i32'},
      });
    } catch { return {status:PROOF_UNAVAILABLE,message:'native runtime activation unavailable'}; }
    if (!(library.symbols.oa_ipc_features() & 2))
      return {status:PROOF_UNAVAILABLE,message:'native runtime activation unavailable'};
    const server=expectation(request.server,keep),outcome=new Int32Array(1);
    const status=library.symbols.oa_ipc_activate_runtime(server,request.timeout,request.cancellation,outcome);
    if(status===OK && ![1,2,3,4].includes(outcome[0]))
      return {status:INTERNAL_ERROR,message:'invalid native activation outcome'};
    return {status,outcome:outcome[0],message:'installed runtime activation failed'};
  } finally { library?.close(); }
}

self.onmessage = (event) => {
  const request = event.data;
  try {
    const result = request.op === 'select' ? select(request) : request.op === 'activate' ? activate(request) :
      request.op === 'call' ? call(request) : stepParts(request);
    self.postMessage(result, result.reply ? [result.reply.buffer] : []);
  } catch (error) {
    self.postMessage({status: INTERNAL_ERROR, message: error instanceof Error ? error.message : String(error), sent: 0});
  }
};
