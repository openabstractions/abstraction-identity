import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {BunFrameTransport, BunNativeConnector} from '../bun.js';
import {FrameError, FrameTransport, Status} from '../index.js';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

const expectation = {principalKind: 1, principal: 'fixture-user', program: '/fixture/runtime'};
const library = process.platform === 'win32' ? 'C:\\fixture\\libabstraction_ipc.dll' : '/fixture/libabstraction_ipc.so';

test('Node and Bun respect an inherited ordinary exchange override and an explicit timed override', async () => {
  const frame=Uint8Array.of(7), head=Uint8Array.of(8), tail=Uint8Array.of(9);
  for (const Base of [FrameTransport,BunFrameTransport]) {
    let ordinary=0;
    class Legacy extends Base {
      async exchangeFrame(request) { assert.equal(request,frame); ordinary++; return frame; }
    }
    const legacy=new Legacy('never-connect');
    assert.equal(await legacy.exchangeFrameTimed(frame,head,tail),frame);
    class Timed extends Legacy {
      exchangeFrameTimed(...args) { return super.exchangeFrameTimed(...args); }
    }
    // The base implementation rejects invalid input before opening a native library.
    await assert.rejects(new Timed('never-connect').exchangeFrameTimed(null,head,tail),
      error=>error instanceof FrameError && error.status===Status.InvalidArgument);
    assert.equal(ordinary,1);
  }
});

test('Bun worker refuses an old native feature set before loading the exchange entry point', () => {
  const source=readFileSync(new URL('../bun-worker.js',import.meta.url),'utf8').replace(/^import .*from 'bun:ffi';\s*/, '');
  for(const missing of [false,true]) {
    let answer,loads=0,closed=0;
    const context={TextDecoder,TextEncoder,Uint8Array,DataView,BigUint64Array,Int32Array,
      self:{postMessage:value=>{answer=value;}},
      dlopen:(_library,symbols)=>{loads++;assert.deepEqual(Object.keys(symbols),['oa_ipc_features']);if(missing)throw Error('old library');return {symbols:{oa_ipc_features:()=>0},close:()=>{closed++;}};}};
    vm.createContext(context);vm.runInContext(source,context);
    context.self.onmessage({data:{endpoint:'never-connect',library,sessions:false,frame:new Uint8Array(),reply:true}});
    assert.equal(answer.status,Status.ProofUnavailable);assert.equal(answer.sent,0);assert.equal(loads,1);
    assert.equal(closed,missing?0:1,'the feature-query handle closes before refusal');
  }
});

test('Bun opts into open proof only when advertised and preserves native zero-count failures', () => {
  const source=readFileSync(new URL('../bun-worker.js',import.meta.url),'utf8').replace(/^import .*from 'bun:ffi';\s*/, '');
  for(const [capabilities,sessions,want] of [[4,false,2],[4,true,0],[12,false,6],[12,true,4]]) {
    let answer,flags,closed=0;
    const context={TextDecoder,TextEncoder,Uint8Array,DataView,BigUint64Array,Int32Array,
      self:{postMessage:value=>{answer=value;}},
      dlopen:(_library,symbols)=>({close:()=>{closed++;},symbols:'oa_ipc_features' in symbols?{oa_ipc_features:()=>capabilities}:{
        oa_ipc_session_call:(...args)=>{flags=args[8];assert.equal(args[5],null);args[9][0]=0n;args[10][0]=0n;return 3;},
      }})};
    vm.createContext(context);vm.runInContext(source,context);
    context.self.onmessage({data:{endpoint:'never-connect',library,sessions,frame:new Uint8Array(),reply:true}});
    assert.equal(flags,want);assert.equal(answer.status,Status.IoError);assert.equal(answer.sent,0);assert.equal(closed,2);
  }
});

test('Bun retimes on its synchronous call thread and keeps both buffers until return', () => {
  const source=readFileSync(new URL('../bun-worker.js',import.meta.url),'utf8').replace(/^import .*from 'bun:ffi';\s*/, '');
  const encoder=new TextEncoder();
  const frame=encoder.encode('{"arguments":{"timeout_ms":0}}');
  const timedHead=encoder.encode('{"arguments":{"timeout_ms":0},"timeout_ms":');
  const timedTail=encoder.encode('}');
  const maxFrame=timedHead.byteLength+10+timedTail.byteLength;
  const cases=[
    {kind:'timed', reply:true, sessions:true, capabilities:20, limit:maxFrame},
    {kind:'absent bit', reply:true, sessions:true, capabilities:4, limit:maxFrame},
    {kind:'absent symbol', reply:true, sessions:true, capabilities:20, limit:maxFrame},
    {kind:'oversize', reply:true, sessions:true, capabilities:20, limit:maxFrame-1},
    {kind:'one way', reply:false, sessions:true, capabilities:20, limit:maxFrame},
    {kind:'single', reply:true, sessions:false, capabilities:20, limit:maxFrame},
  ];
  for(const {kind,reply,sessions,capabilities,limit} of cases) {
    const output=new ArrayBuffer(8), length=new ArrayBuffer(8), buffers=new Map();
    const events=[];
    let callback, answer;
    const context={TextDecoder,TextEncoder,Uint8Array,DataView,BigUint64Array,
      performance:{timeOrigin:1_000_000, now:()=>70},
      self:{postMessage:value=>{answer=value;}},
      ptr:bytes=>{const address=100+buffers.size;buffers.set(address,bytes);return address;},
      toArrayBuffer:(address,offset,size)=>{
        assert.equal(offset,0);assert.equal(size,8);
        assert.ok(address===1||address===2);
        return address===1?output:length;
      },
      JSCallback:class {
        constructor(fn,description) { assert.equal(description.threadsafe,undefined);callback=fn;this.ptr=5;events.push('allocate'); }
        close() { events.push('close callback'); }
      },
      dlopen:(_library,symbols)=>{
        if('oa_ipc_features' in symbols)return {symbols:{oa_ipc_features:()=>capabilities},close:()=>events.push('close feature')};
        if('oa_ipc_session_call_timed' in symbols) {
          events.push('look up timed');
          if(kind==='absent symbol')throw Error('symbol unavailable');
          assert.equal(kind,'timed');
          return {close:()=>events.push('close timed'),symbols:{oa_ipc_session_call_timed:(...args)=>{
            assert.equal(args[2],430,'time spent starting the worker counts');
            assert.deepEqual(args[5],frame);
            assert.equal(args[9],5);assert.equal(args[10],null);
            assert.equal(callback(null,4294967295,1,2),Status.Ok);
            const first=buffers.get(Number(new DataView(output).getBigUint64(0,true)));
            assert.equal(new DataView(length).getBigUint64(0,true),BigInt(maxFrame));
            assert.equal(callback(null,7,1,2),Status.Ok);
            const second=buffers.get(Number(new DataView(output).getBigUint64(0,true)));
            assert.equal(new DataView(length).getBigUint64(0,true),BigInt(second.byteLength));
            assert.equal(new TextDecoder().decode(first),'{"arguments":{"timeout_ms":0},"timeout_ms":4294967295}');
            assert.equal(new TextDecoder().decode(second),'{"arguments":{"timeout_ms":0},"timeout_ms":7}');
            events.push('return timed');
            return Status.IoError;
          }}};
        }
        return {close:()=>events.push('close plain'),symbols:{oa_ipc_session_call:(...args)=>{
          assert.notEqual(kind,'timed');assert.equal(args[2],800);assert.deepEqual(args[5],frame);
          assert.equal(args[8],(reply?0:1)|(sessions?0:2));
          events.push('return plain');
          return Status.IoError;
        }}};
      }};
    vm.createContext(context);vm.runInContext(source,context);
    context.self.onmessage({data:{endpoint:'never-connect',library,sessions,reply,frame,maxFrame:limit,
      timeout:800,timedDeadline:1_000_500,timedHead,timedTail}});
    assert.equal(answer.status,Status.IoError,kind);
    const outcome=kind==='timed'?['look up timed','allocate','return timed','close callback','close timed']:
      [...(kind==='absent symbol'?['look up timed']:[]),'return plain'];
    assert.deepEqual(events,['close feature',...outcome,'close plain'],kind);
  }
});

if(globalThis.Bun && process.env.OA_IPC_ACTIVATION_TEST_LIBRARY) {
  test('Bun reaches paired native activation validation before any installation selection', async()=>{
    const {dlopen,ptr}=await import('bun:ffi');
    const selected=process.env.OA_IPC_ACTIVATION_TEST_LIBRARY;
    const api=dlopen(selected,{
      oa_ipc_features:{args:[],returns:'u32'},
      oa_ipc_activate_runtime:{args:['ptr','u32','ptr','ptr'],returns:'i32'},
    });
    const principal=new TextEncoder().encode('fixture-user'),program=new TextEncoder().encode('relative');
    const expected=new Uint8Array(48),view=new DataView(expected.buffer);
    view.setUint32(0,48,true);view.setUint32(4,1,true);view.setUint32(8,process.platform==='win32'?1:2,true);
    view.setBigUint64(16,BigInt(ptr(principal)),true);view.setBigUint64(24,BigInt(principal.length),true);
    view.setBigUint64(32,BigInt(ptr(program)),true);view.setBigUint64(40,BigInt(program.length),true);
    const outcome=new Int32Array([123]);
    try {
      assert.ok(api.symbols.oa_ipc_features()&2);
      assert.equal(api.symbols.oa_ipc_activate_runtime(expected,100,0,outcome),Status.InvalidArgument);
      assert.equal(outcome[0],0);
    } finally {api.close();}
    const saved=process.env.ABSTRACTION_IPC_LIBRARY;
    try {
      process.env.ABSTRACTION_IPC_LIBRARY=selected;
      await assert.rejects(new BunNativeConnector().activateRuntime({principalKind:process.platform==='win32'?1:2,
        principal:'fixture-user',program:'relative'},{timeout:1000}),error=>error instanceof FrameError&&error.status===Status.InvalidArgument);
    } finally {
      if(saved===undefined)delete process.env.ABSTRACTION_IPC_LIBRARY;else process.env.ABSTRACTION_IPC_LIBRARY=saved;
    }
  });
}

test('Bun rejects XPC without a server expectation before loading the native transport', () => {
  assert.throws(() => new BunNativeConnector().connect('xpc:org.openabstractions.test'),
    (error) => error instanceof FrameError && error.status === Status.ProofUnavailable);
});

test('Bun connector binds a server expectation and refuses a malformed one', () => {
  const connector = new BunNativeConnector();
  const transport = connector.connect('fixture-endpoint', {server: expectation});
  assert.deepEqual(transport.server, expectation);
  assert.ok(Object.isFrozen(transport.server));
  assert.deepEqual(transport.callScope().server, expectation);
  assert.deepEqual(connector.connect('xpc:org.openabstractions.test', {server: expectation}).server, expectation);
  assert.throws(() => connector.connect('fixture-endpoint', {server: {principalKind: 1}}), TypeError);
  assert.throws(() => connector.connect('fixture-endpoint', {server: {...expectation, principal: 'a\0b'}}), TypeError);
});

test('Bun connector requires an absolute shared-library path before any native use', async () => {
  const saved = process.env.ABSTRACTION_IPC_LIBRARY;
  try {
    delete process.env.ABSTRACTION_IPC_LIBRARY;
    const connector = new BunNativeConnector();
    assert.throws(() => connector.runtimeEndpoint(), TypeError);
    await assert.rejects(connector.selectRuntime(), TypeError);
    process.env.ABSTRACTION_IPC_LIBRARY = 'relative/library';
    assert.throws(() => connector.runtimeEndpoint(), TypeError);
    await assert.rejects(connector.connect('fixture-endpoint', {server: expectation}).exchangeFrame(new Uint8Array(1)), TypeError);
  } finally {
    if (saved === undefined) delete process.env.ABSTRACTION_IPC_LIBRARY; else process.env.ABSTRACTION_IPC_LIBRARY = saved;
  }
});

test('Bun connector reports the Bun runtime as unavailable outside Bun instead of skipping verification', async () => {
  const saved = process.env.ABSTRACTION_IPC_LIBRARY;
  try {
    process.env.ABSTRACTION_IPC_LIBRARY = library;
    const connector = new BunNativeConnector();
    const outsideBun = (error) => error instanceof FrameError && error.status === Status.ProofUnavailable &&
      /Bun runtime/.test(error.message);
    assert.throws(() => connector.runtimeEndpoint(), outsideBun);
    await assert.rejects(connector.selectRuntime(), outsideBun);
    await assert.rejects(connector.activateRuntime(expectation), outsideBun);
    await assert.rejects(connector.activateRuntime({...expectation,program:''}), TypeError);
    await assert.rejects(connector.connect('fixture-endpoint', {server: expectation}).exchangeFrame(new Uint8Array(1)), outsideBun);
    await assert.rejects(connector.selectRuntime({timeout: -1}), TypeError);
  } finally {
    if (saved === undefined) delete process.env.ABSTRACTION_IPC_LIBRARY; else process.env.ABSTRACTION_IPC_LIBRARY = saved;
  }
});
