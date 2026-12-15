import {createRequire} from 'node:module';
import {isAbsolute} from 'node:path';
import {addonFile, platformFile, platformIdentity, platformLibrary, platformPackage} from './platform.js';
// The status codes, frame bounds and call budget of identity.thrift
// (abstraction-ipc CONTRACT.md IPC-E1, IPC-F1, IPC-D1), generated beside this file.
import * as ipc from './js/abstraction/ipc/constants/index.mjs';
// OpenIoError is the optional ABI-1 native open-phase extension (feature 8).
const require = createRequire(import.meta.url);
const featureTimedCall = 16;
export const Status = Object.freeze({Ok:ipc.ipcOk, Timeout:ipc.ipcTimeout, Disconnected:ipc.ipcDisconnected,
  IoError:ipc.ipcIoError, InvalidArgument:ipc.ipcInvalidArgument, NoMemory:ipc.ipcNoMemory,
  InternalError:ipc.ipcInternalError, Cancelled:ipc.ipcCancelled, Untrusted:ipc.ipcUntrusted,
  ProofUnavailable:ipc.ipcProofUnavailable, OpenIoError:10});
/** The development addon a source build installs beside this file. */
const developmentAddon = './native/oa_ipc_node.node';
/**
 * The addon this connector loads, resolved before any native load:
 * `ABSTRACTION_IPC_NODE` as a development override, then this platform's package,
 * then the development addon of a source build. A platform with no published
 * package is refused by name.
 */
export function addonPath() {
  const explicit = process.env.ABSTRACTION_IPC_NODE;
  if (explicit) {
    if (!isAbsolute(explicit)) throw new TypeError('ABSTRACTION_IPC_NODE must be absolute');
    return explicit;
  }
  const identity = platformIdentity();
  if (platformLibrary(identity) === null)
    throw new FrameError(Status.ProofUnavailable,
      `@openabstractions/ipc publishes no native client for ${identity}`);
  return platformFile((specifier) => require.resolve(specifier), identity, addonFile) ?? developmentAddon;
}
let installed;
function native() {
  if (!installed) installed = require(addonPath());
  return installed;
}
export class FrameError extends Error {
  constructor(status, message, transferred=0) {
    super(message); this.status=status; this.transferred=transferred;
  }
}
/** Runs one native wait under an absolute deadline and an optional AbortSignal. */
async function waiting(deadline, cancellation, invoke) {
  if (cancellation?.aborted) throw new FrameError(Status.Cancelled,'waiting cancelled');
  if (deadline-performance.now()<=0) throw new FrameError(Status.Timeout,'waiting budget exhausted');
  const api=native();
  const signal=api.createCancellation();
  let stopped=null,timer;
  const abort=()=>{stopped??='cancel';api.cancel(signal);};
  const expire=()=>{
    const remaining=deadline-performance.now();
    if(remaining>0)timer=setTimeout(expire,Math.min(2147483647,Math.ceil(remaining)));
    else {stopped??='timeout';api.cancel(signal);}
  };
  expire();
  cancellation?.addEventListener('abort',abort,{once:true});
  // Abort can occur between the initial check and listener installation.
  if (cancellation?.aborted) abort();
  try {
    return await invoke(api,signal,Math.min(0xffffffff,Math.max(0,Math.floor(deadline-performance.now()))));
  } catch (error) {
    const status=stopped==='timeout'&&error.status===Status.Cancelled?Status.Timeout:error.status;
    throw new FrameError(status??Status.InternalError,error.message,error.transferred??0);
  } finally { clearTimeout(timer);cancellation?.removeEventListener('abort',abort); }
}
export function runtimeEndpoint() { return native().runtimeEndpoint(); }
export const ActivationOutcome = Object.freeze({None:0, RequestCompleted:1, EndpointPresent:2,
  UpgradeInProgress:3, Refused:4});
/** Request activation using independent evidence and the caller's remaining budget. */
export function activateRuntime(expected, {timeout=ipc.ipcDefaultCallBudgetMs, deadline=null, cancellation=null}={}) {
  if (!expected || ![1,2].includes(expected.principalKind) ||
      [expected.principal,expected.program].some(v=>typeof v!=='string'||!v||v.includes('\0')) ||
      !Number.isFinite(timeout)||timeout<0||timeout>0xffffffff||(deadline!==null&&!Number.isFinite(deadline)) ||
      (cancellation!==null && (typeof cancellation.addEventListener!=='function'||typeof cancellation.removeEventListener!=='function')))
    return Promise.reject(new TypeError('invalid activation request'));
  const server=Object.freeze({...expected});
  const end=deadline??performance.now()+timeout;
  return waiting(end,cancellation,async(api,signal,ms)=>{
    if(typeof api.activateRuntime!=='function')
      throw new FrameError(Status.ProofUnavailable,'native runtime activation unavailable');
    const outcome=await api.activateRuntime(server,ms,signal);
    if(cancellation?.aborted)throw new FrameError(Status.Cancelled,'waiting cancelled');
    if(performance.now()>=end)throw new FrameError(Status.Timeout,'runtime activation deadline expired');
    if(![1,2,3,4].includes(outcome)) throw new FrameError(Status.InternalError,'invalid native activation outcome');
    return outcome;
  });
}
/**
 * The installed runtime's identity from the shared native selector, the one the
 * Go, C++ and Python defaults use. It connects to nothing and starts nothing.
 * No installation, or an ambiguous one, rejects with Status.Untrusted; a platform
 * without the required facilities rejects with Status.ProofUnavailable.
 */
export function selectRuntime({timeout=ipc.ipcDefaultCallBudgetMs, deadline=null, cancellation=null}={}) {
  if (!Number.isFinite(timeout)||timeout<0||timeout>0xffffffff||(deadline!==null&&!Number.isFinite(deadline)) ||
      (cancellation!==null && (typeof cancellation.addEventListener!=='function'||typeof cancellation.removeEventListener!=='function')))
    return Promise.reject(new TypeError('invalid selection waiting'));
  return waiting(deadline??performance.now()+timeout,cancellation,async (api,signal,ms)=>{
    const s=await api.selectRuntime(ms,signal);
    return Object.freeze({principalKind:s.principalKind,principal:s.principal,program:s.program});
  });
}
/** One native implementation; alternate connectors implement the same frame contract. */
export class NativeConnector {
  supports(scope, transport) { return (scope==='local'||scope==='remote') && transport==='oa-framed-local@1'; }
  connect(endpoint, options={}) { return new FrameTransport(endpoint, options); }
  runtimeEndpoint() { return runtimeEndpoint(); }
  selectRuntime(options={}) { return selectRuntime(options); }
  activateRuntime(expected, options={}) { return activateRuntime(expected, options); }
}
export class FrameTransport {
  /**
   * With sessions (the default) the shared library places every call of this
   * process to the endpoint on one channel, opened at the first call and bound
   * once (FRAMING.md "Channels"), and uses its session pool for a receiver that
   * predates channels. sessions:false opens a connection per call, for a peer
   * that neither answers nor closes an oversized header.
   */
  constructor(endpoint, {timeout=ipc.ipcDefaultCallBudgetMs, deadline=null, cancellation=null, maxFrame=ipc.ipcDefaultMaxFrame, server=null, sessions=true}={}) {
    if (typeof endpoint!=='string'||!endpoint||endpoint.includes('\0') ||
        !Number.isFinite(timeout)||timeout<0||timeout>0xffffffff ||
        (deadline!==null&&!Number.isFinite(deadline)) ||
        !Number.isInteger(maxFrame)||maxFrame<1||maxFrame>ipc.ipcClientMaxFrame ||
        (cancellation!==null && (typeof cancellation.addEventListener!=='function'||typeof cancellation.removeEventListener!=='function')))
      throw new TypeError('invalid frame binding');
    if(server!==null && (![1,2].includes(server.principalKind)||
        [server.principal,server.program].some(v=>typeof v!=='string'||!v||v.includes('\0'))))
      throw new TypeError('invalid server expectation');
    this.server=server===null?null:Object.freeze({principalKind:server.principalKind,principal:server.principal,program:server.program});
    if (typeof sessions!=='boolean') throw new TypeError('invalid frame binding');
    this.sessions=sessions;
    this.endpoint=endpoint; this.timeout=timeout; this.deadline=deadline;
    this.cancellation=cancellation; this.maxFrame=maxFrame;
    Object.freeze(this);
  }
  /** Independent view with one total budget; original reusable binding stays unchanged. */
  callScope() {
    return new FrameTransport(this.endpoint, {...this,
      deadline:this.deadline??performance.now()+this.timeout});
  }
  withWaiting({deadline=null, cancellation=null}={}) {
    return new FrameTransport(this.endpoint,{...this,deadline,cancellation});
  }
  #call(frame, reply, timedHead, timedTail) {
    if (!(frame instanceof Uint8Array)||frame.byteLength>this.maxFrame)
      return Promise.reject(new FrameError(Status.InvalidArgument,'frame must be bounded Uint8Array'));
    return waiting(this.deadline??performance.now()+this.timeout,this.cancellation,
      (api,signal,ms)=>{
        if(!this.sessions&&!this.endpoint.startsWith('xpc:')&&
            (typeof api.features!=='function'||!(api.features()&4)))
          throw new FrameError(Status.ProofUnavailable,'native single exchange unavailable');
        if(reply&&this.sessions&&!this.endpoint.startsWith('xpc:')&&
            timedHead instanceof Uint8Array&&timedTail instanceof Uint8Array&&
            timedHead.byteLength+10+timedTail.byteLength<=this.maxFrame&&
            typeof api.callTimed==='function'&&typeof api.features==='function'&&(api.features()&featureTimedCall))
          return api.callTimed(this.endpoint,frame,ms,signal,this.maxFrame,reply,this.server,this.sessions,timedHead,timedTail);
        return api.call(this.endpoint,frame,ms,signal,this.maxFrame,reply,this.server,this.sessions);
      });
  }
  exchangeFrame(frame) { return this.#call(frame,true); }
  exchangeFrameTimed(frame, timedHead, timedTail) {
    // An inherited timed method respects an existing subclass's ordinary exchange.
    if (this.exchangeFrameTimed===FrameTransport.prototype.exchangeFrameTimed &&
        this.exchangeFrame!==FrameTransport.prototype.exchangeFrame) return this.exchangeFrame(frame);
    return this.#call(frame,true,timedHead,timedTail);
  }
  writeFrame(frame) { return this.#call(frame,false); }
}
