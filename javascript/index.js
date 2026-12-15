import {createRequire} from 'node:module';
import {isAbsolute} from 'node:path';
import {addonFile, platformFile, platformIdentity, platformLibrary, platformPackage} from './platform.js';
// The status codes, frame bounds and call budget of identity.thrift
// (abstraction-ipc CONTRACT.md IPC-E1, IPC-F1, IPC-D1), generated beside this file.
import * as ipc from './js/abstraction/ipc/constants/index.mjs';
// OpenIoError is the optional ABI-1 native open-phase extension (feature 8).
const require = createRequire(import.meta.url);
const featureTimedCall = 16, featureLargeRequest = 64;
// OA_IPC_NO_BUDGET: the native library adds no limit of its own (IPC-D1).
const noBudget = 0xffffffff;
const validTimeout = (t) => t===null || (Number.isFinite(t)&&t>=0&&t<=0xffffffff);
/** The call's end: the caller's deadline, its timeout from now, or none (IPC-D1). */
const callEnd = (deadline, timeout) => deadline ?? (timeout===null ? Infinity : performance.now()+timeout);
const remainingMs = (end) => Number.isFinite(end) ? Math.min(noBudget-1,Math.max(0,Math.floor(end-performance.now()))) : noBudget;
export const Status = Object.freeze({Ok:ipc.ipcOk, Timeout:ipc.ipcTimeout, Disconnected:ipc.ipcDisconnected,
  IoError:ipc.ipcIoError, InvalidArgument:ipc.ipcInvalidArgument, NoMemory:ipc.ipcNoMemory,
  InternalError:ipc.ipcInternalError, Cancelled:ipc.ipcCancelled, Untrusted:ipc.ipcUntrusted,
  ProofUnavailable:ipc.ipcProofUnavailable, OpenIoError:10,
  TooLarge:ipc.ipcTooLarge, Busy:ipc.ipcBusy});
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
export const FrameErrorCode = Object.freeze({FrameTooLarge:'frame_too_large', RequestBusy:'request_busy'});
// The next three functions are shared with bun.js and are no public interface.
/** The typed code of a size refusal, which says the call was never dispatched; '' for another status. */
export function refusalCode(status) {
  return status===Status.TooLarge?FrameErrorCode.FrameTooLarge:status===Status.Busy?FrameErrorCode.RequestBusy:'';
}
/**
 * The largest frame a binding takes before it reads the endpoint's answer. At
 * the default maxFrame the caller set no maximum, and a request over it may be
 * as large as the endpoint states.
 */
export function requestBound(maxFrame, length) {
  return maxFrame===ipc.ipcDefaultMaxFrame&&length>maxFrame?ipc.ipcRequestMaxFrame:maxFrame;
}
/** Throws the refusal of a frame the binding itself does not take. */
export function checkFrame(frame, maxFrame) {
  if (!(frame instanceof Uint8Array)) throw new FrameError(Status.InvalidArgument,'frame must be bounded Uint8Array');
  if (frame.byteLength<=requestBound(maxFrame,frame.byteLength)) return;
  const status=maxFrame===ipc.ipcDefaultMaxFrame?Status.TooLarge:Status.InvalidArgument;
  throw new FrameError(status,'frame must be bounded Uint8Array',0,FrameErrorCode.FrameTooLarge);
}
export class FrameError extends Error {
  constructor(status, message, transferred=0, code='') {
    super(message); this.status=status; this.transferred=transferred;
    if (code) this.code=code;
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
    if(!Number.isFinite(deadline))return;
    const remaining=deadline-performance.now();
    if(remaining>0)timer=setTimeout(expire,Math.min(2147483647,Math.ceil(remaining)));
    else {stopped??='timeout';api.cancel(signal);}
  };
  expire();
  cancellation?.addEventListener('abort',abort,{once:true});
  // Abort can occur between the initial check and listener installation.
  if (cancellation?.aborted) abort();
  try {
    return await invoke(api,signal,remainingMs(deadline));
  } catch (error) {
    const status=stopped==='timeout'&&error.status===Status.Cancelled?Status.Timeout:error.status;
    throw new FrameError(status??Status.InternalError,error.message,error.transferred??0,(error instanceof FrameError&&error.code)||refusalCode(status));
  } finally { clearTimeout(timer);cancellation?.removeEventListener('abort',abort); }
}
export function runtimeEndpoint() { return native().runtimeEndpoint(); }
export const ActivationOutcome = Object.freeze({None:0, RequestCompleted:1, EndpointPresent:2,
  UpgradeInProgress:3, Refused:4});
/** Request activation using independent evidence and the caller's remaining budget. */
export function activateRuntime(expected, {timeout=null, deadline=null, cancellation=null}={}) {
  if (!expected || ![1,2].includes(expected.principalKind) ||
      [expected.principal,expected.program].some(v=>typeof v!=='string'||!v||v.includes('\0')) ||
      !validTimeout(timeout)||(deadline!==null&&!Number.isFinite(deadline)) ||
      (cancellation!==null && (typeof cancellation.addEventListener!=='function'||typeof cancellation.removeEventListener!=='function')))
    return Promise.reject(new TypeError('invalid activation request'));
  const server=Object.freeze({...expected});
  const end=callEnd(deadline,timeout);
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
export function selectRuntime({timeout=null, deadline=null, cancellation=null}={}) {
  if (!validTimeout(timeout)||(deadline!==null&&!Number.isFinite(deadline)) ||
      (cancellation!==null && (typeof cancellation.addEventListener!=='function'||typeof cancellation.removeEventListener!=='function')))
    return Promise.reject(new TypeError('invalid selection waiting'));
  return waiting(callEnd(deadline,timeout),cancellation,async (api,signal,ms)=>{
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
  constructor(endpoint, {timeout=null, deadline=null, cancellation=null, maxFrame=ipc.ipcDefaultMaxFrame, server=null, sessions=true}={}) {
    if (typeof endpoint!=='string'||!endpoint||endpoint.includes('\0') ||
        !validTimeout(timeout) ||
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
      deadline:this.deadline??(this.timeout===null?null:performance.now()+this.timeout)});
  }
  withWaiting({deadline=null, cancellation=null}={}) {
    return new FrameTransport(this.endpoint,{...this,deadline,cancellation});
  }
  #call(frame, reply, timedHead, timedTail) {
    try { checkFrame(frame,this.maxFrame); } catch (error) { return Promise.reject(error); }
    const bound=requestBound(this.maxFrame,frame.byteLength), large=bound!==this.maxFrame;
    const end=callEnd(this.deadline,this.timeout);
    return waiting(end,this.cancellation,
      (api,signal,ms)=>{
        if(!this.sessions&&!this.endpoint.startsWith('xpc:')&&
            (typeof api.features!=='function'||!(api.features()&4)))
          throw new FrameError(Status.ProofUnavailable,'native single exchange unavailable');
        if(large&&(typeof api.features!=='function'||!(api.features()&featureLargeRequest)))
          throw new FrameError(Status.TooLarge,'request too large for this native addon');
        // An addon without the feature takes no argument for it.
        const size=large?[true]:[];
        if(reply&&Number.isFinite(end)&&this.sessions&&!this.endpoint.startsWith('xpc:')&&
            timedHead instanceof Uint8Array&&timedTail instanceof Uint8Array&&
            timedHead.byteLength+10+timedTail.byteLength<=bound&&
            typeof api.callTimed==='function'&&typeof api.features==='function'&&(api.features()&featureTimedCall))
          return api.callTimed(this.endpoint,frame,ms,signal,this.maxFrame,reply,this.server,this.sessions,timedHead,timedTail,...size);
        return api.call(this.endpoint,frame,ms,signal,this.maxFrame,reply,this.server,this.sessions,...size);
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
