import {createRequire} from 'node:module';
import {isAbsolute} from 'node:path';
import {busyRepeated, checkFrame, FrameError, refusalCode, sendParts, Status} from './index.js';
import * as ipc from './js/abstraction/ipc/constants/index.mjs';
import {platformFile, platformIdentity, platformLibrary, platformPackage} from './platform.js';

let installed;
let active = 0;
const maxActive = 32;
const require = createRequire(import.meta.url);

/**
 * The shared C ABI library this connector opens, resolved before any native use:
 * `ABSTRACTION_IPC_LIBRARY` as a development override, then this platform's
 * package. A platform with no published package is refused by name.
 */
export function libraryPath() {
  const explicit = process.env.ABSTRACTION_IPC_LIBRARY;
  if (explicit) {
    if (!isAbsolute(explicit)) {
      throw new TypeError('ABSTRACTION_IPC_LIBRARY must be an absolute shared-library path');
    }
    return explicit;
  }
  const identity = platformIdentity();
  const file = platformLibrary(identity);
  if (file === null) {
    throw new FrameError(Status.ProofUnavailable,
      `@openabstractions/ipc publishes no native client for ${identity}`);
  }
  const resolved = platformFile((specifier) => require.resolve(specifier), identity, file);
  if (resolved === null) {
    throw new TypeError(`install ${platformPackage(identity)}, or set ABSTRACTION_IPC_LIBRARY ` +
      'to an absolute shared-library path');
  }
  return resolved;
}

/** The shared library's main-thread symbols; blocking entry points stay in the worker. */
function native() {
  if (installed) return installed;
  const path = libraryPath();
  let ffi;
  try { ffi = require('bun:ffi'); } catch {
    throw new FrameError(Status.ProofUnavailable, 'Bun binding requires the Bun runtime');
  }
  const api = ffi.dlopen(path, {
    oa_ipc_cancellation_create: {args: ['ptr'], returns: 'i32'},
    oa_ipc_cancellation_signal: {args: ['ptr'], returns: 'void'},
    oa_ipc_cancellation_release: {args: ['ptr'], returns: 'void'},
    oa_ipc_runtime_endpoint: {args: ['ptr', 'u64', 'ptr'], returns: 'i32'},
  });
  installed = {symbols: api.symbols, path};
  return installed;
}

function validCancellation(cancellation) {
  return cancellation === null || (typeof cancellation?.addEventListener === 'function' &&
    typeof cancellation?.removeEventListener === 'function');
}

function validExpectation(server) {
  return [1, 2].includes(server?.principalKind) &&
    [server?.principal, server?.program].every((value) => typeof value === 'string' && value && !value.includes('\0'));
}

function freezeExpectation(server) {
  return Object.freeze({principalKind: server.principalKind, principal: server.principal, program: server.program,
    runtimeSigned: server.runtimeSigned === true});
}

/**
 * One bounded native operation in a worker, with a shared cancellation object the
 * main thread signals on abort or deadline. The worker answers {status, ...}.
 */
// OA_IPC_NO_BUDGET: the native library adds no limit of its own (IPC-D1).
const noBudget = 0xffffffff;
const validTimeout = (t) => t === null || (Number.isFinite(t) && t >= 0 && t <= 0xffffffff);
/** The call's end: the caller's deadline, its timeout from now, or none (IPC-D1). */
const callEnd = (deadline, timeout) => deadline ?? (timeout === null ? Infinity : performance.now() + timeout);

// With frame, one worker carries a request in parts: begin, each part's copy,
// the end, and the release.
async function bounded(deadline, cancellation, request, frame = null) {
  if (cancellation?.aborted) throw new FrameError(Status.Cancelled, 'waiting cancelled');
  if (deadline - performance.now() <= 0) throw new FrameError(Status.Timeout, 'waiting budget exhausted');
  if (active >= maxActive) throw new FrameError(Status.InternalError, 'native call capacity exhausted');
  active++;
  let api;
  try { api = native(); } catch (error) { active--; throw error; }
  const pointer = new BigUint64Array(1);
  let created;
  try { created = api.symbols.oa_ipc_cancellation_create(pointer); } catch (error) { active--; throw error; }
  if (created !== Status.Ok) {
    active--;
    throw new FrameError(created, 'native cancellation allocation failed');
  }
  // Bun represents virtual-address pointers as safe JavaScript numbers.
  const nativeCancellation = Number(pointer[0]);
  let stopped = null;
  let timer;
  const signal = (reason) => {
    stopped ??= reason;
    api.symbols.oa_ipc_cancellation_signal(nativeCancellation);
  };
  const abort = () => signal('cancel');
  const expire = () => {
    if (!Number.isFinite(deadline)) return;
    const remaining = deadline - performance.now();
    if (remaining > 0) timer = setTimeout(expire, Math.min(2147483647, Math.ceil(remaining)));
    else signal('timeout');
  };
  expire();
  cancellation?.addEventListener('abort', abort, {once: true});
  if (cancellation?.aborted) abort();
  let worker;
  try {
    worker = new Worker(new URL('./bun-worker.js', import.meta.url), {type: 'module'});
    const waiting = [];
    worker.onmessage = (event) => waiting.shift().resolve(event.data);
    worker.onerror = (error) => { for (const each of waiting.splice(0)) each.reject(error); };
    const ask = (message, transfer = []) => new Promise((resolve, reject) => {
      waiting.push({resolve, reject});
      worker.postMessage(message, transfer);
    }).then((result) => {
      if (result.status === Status.Ok) return result;
      const status = stopped === 'timeout' && result.status === Status.Cancelled ? Status.Timeout : result.status;
      throw new FrameError(status, result.message || 'native operation failed', result.sent ?? 0, refusalCode(status));
    });
    const first = () => ({...request, library: api.path, cancellation: nativeCancellation,
      ...(request.timedHead ? {timedDeadline: performance.timeOrigin + deadline} : {}),
      timeout: Number.isFinite(deadline) ? Math.min(noBudget - 1, Math.max(0, Math.floor(deadline - performance.now()))) : noBudget});
    if (!frame) return await ask(first());
    return await busyRepeated(async () => {
      try {
        await ask({...first(), op: 'begin', frameLength: frame.byteLength});
        return await sendParts(frame, async (bytes, end) => {
          const copy = bytes.slice();
          const result = await ask({op: end ? 'end' : 'part', bytes: copy}, [copy.buffer]);
          return end ? result : result.answered;
        });
      } finally { await ask({op: 'release'}).catch(() => {}); }
    });
  } finally {
    clearTimeout(timer);
    cancellation?.removeEventListener('abort', abort);
    worker?.terminate();
    api.symbols.oa_ipc_cancellation_release(nativeCancellation);
    active--;
  }
}

/** Bun binding for the shared C ABI. Blocking calls run in a worker. */
export class BunNativeConnector {
  supports(scope, transport) {
    return (scope === 'local' || scope === 'remote') && transport === 'oa-framed-local@1';
  }

  connect(endpoint, options = {}) { return new BunFrameTransport(endpoint, options); }

  /**
   * The installed runtime's endpoint from the shared library's bootstrap query.
   * It connects to nothing and starts nothing.
   */
  runtimeEndpoint() {
    const api = native();
    const required = new BigUint64Array(1);
    let status = api.symbols.oa_ipc_runtime_endpoint(null, 0n, required);
    if (status !== Status.Ok) throw new FrameError(status, 'installed runtime endpoint unavailable');
    const size = Number(required[0]);
    if (size < 2 || size > 65536) throw new FrameError(Status.InternalError, 'invalid runtime endpoint size');
    const buffer = new Uint8Array(size);
    status = api.symbols.oa_ipc_runtime_endpoint(buffer, BigInt(size), required);
    if (status !== Status.Ok) throw new FrameError(status, 'installed runtime endpoint unavailable');
    const end = buffer.indexOf(0);
    if (end <= 0) throw new FrameError(Status.InternalError, 'invalid runtime endpoint');
    return new TextDecoder('utf-8', {fatal: true}).decode(buffer.subarray(0, end));
  }

  /**
   * The installed runtime's identity from the shared native selector, the one the
   * Go, C++, Python and Node defaults use. Missing or ambiguous installation
   * rejects with Status.Untrusted; unsupported facilities with Status.ProofUnavailable.
   */
  async selectRuntime({timeout = null, deadline = null, cancellation = null} = {}) {
    if (!validTimeout(timeout) ||
        (deadline !== null && !Number.isFinite(deadline)) || !validCancellation(cancellation)) {
      throw new TypeError('invalid selection waiting');
    }
    const result = await bounded(callEnd(deadline, timeout), cancellation, {op: 'select'});
    const server = {principalKind: result.principalKind, principal: result.principal, program: result.program,
      runtimeSigned: true};
    if (!validExpectation(server)) throw new FrameError(Status.InternalError, 'invalid native runtime identity');
    return freezeExpectation(server);
  }
  async activateRuntime(expected, {timeout = null, deadline = null, cancellation = null} = {}) {
    if (!validExpectation(expected) || !validTimeout(timeout) ||
        (deadline !== null && !Number.isFinite(deadline)) || !validCancellation(cancellation))
      throw new TypeError('invalid activation request');
    const end=callEnd(deadline, timeout);
    const result = await bounded(end, cancellation,
      {op:'activate',server:freezeExpectation(expected)});
    if(cancellation?.aborted)throw new FrameError(Status.Cancelled,'waiting cancelled');
    if(performance.now()>=end)throw new FrameError(Status.Timeout,'runtime activation deadline expired');
    if (![1,2,3,4].includes(result.outcome))
      throw new FrameError(Status.InternalError,'invalid native activation outcome');
    return result.outcome;
  }
}

export class BunFrameTransport {
  /**
   * A server expectation is enforced by the shared library on every call, before
   * any application byte is sent. XPC endpoints require one.
   */
  constructor(endpoint, {timeout = null, deadline = null, cancellation = null,
    maxFrame = ipc.ipcDefaultMaxFrame, server = null, sessions = true} = {}) {
    if (typeof endpoint !== 'string' || !endpoint || endpoint.includes('\0') ||
        !validTimeout(timeout) ||
        (deadline !== null && !Number.isFinite(deadline)) ||
        !Number.isInteger(maxFrame) || maxFrame < 1 || maxFrame > ipc.ipcClientMaxFrame ||
        !validCancellation(cancellation) || typeof sessions !== 'boolean') {
      throw new TypeError('invalid frame binding');
    }
    if (server !== null && !validExpectation(server)) {
      throw new TypeError('invalid server expectation');
    }
    if (server === null && endpoint.startsWith('xpc:')) {
      throw new FrameError(Status.ProofUnavailable, 'XPC requires a server identity expectation');
    }
    this.endpoint = endpoint;
    this.timeout = timeout;
    this.deadline = deadline;
    this.cancellation = cancellation;
    this.maxFrame = maxFrame;
    this.sessions = sessions;
    this.server = server === null ? null : freezeExpectation(server);
    Object.freeze(this);
  }

  callScope() {
    return new BunFrameTransport(this.endpoint, {...this,
      deadline: this.deadline ?? (this.timeout === null ? null : performance.now() + this.timeout)});
  }

  withWaiting({deadline = null, cancellation = null} = {}) {
    return new BunFrameTransport(this.endpoint, {...this, deadline, cancellation});
  }

  async #call(frame, reply, timedHead, timedTail) {
    const continued = checkFrame(frame, this.maxFrame);
    const bound = this.maxFrame;
    const deadline = callEnd(this.deadline, this.timeout);
    const request = {op: 'call', endpoint: this.endpoint, server: this.server, frame: continued ? null : frame,
      maxFrame: this.maxFrame, bound, reply, sessions: this.sessions};
    if (!continued && reply && Number.isFinite(deadline) && this.sessions && !this.endpoint.startsWith('xpc:') &&
        timedHead instanceof Uint8Array && timedTail instanceof Uint8Array &&
        timedHead.byteLength + 10 + timedTail.byteLength <= bound) {
      // Copy only the supplied spans, independently of their caller-owned buffers.
      request.timedHead = new Uint8Array(timedHead);
      request.timedTail = new Uint8Array(timedTail);
    }
    const result = await bounded(deadline, this.cancellation, request, continued ? frame : null);
    return reply ? new Uint8Array(result.reply) : undefined;
  }

  exchangeFrame(frame) { return this.#call(frame, true); }
  exchangeFrameTimed(frame, timedHead, timedTail) {
    // An inherited timed method respects an existing subclass's ordinary exchange.
    if (this.exchangeFrameTimed === BunFrameTransport.prototype.exchangeFrameTimed &&
        this.exchangeFrame !== BunFrameTransport.prototype.exchangeFrame) return this.exchangeFrame(frame);
    return this.#call(frame, true, timedHead, timedTail);
  }
  writeFrame(frame) { return this.#call(frame, false); }
}
