import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import * as ipc from '../index.js';
import {FrameError, FrameTransport, Status} from '../index.js';
import {BunFrameTransport} from '../bun.js';

test('a frame over the binding maximum is refused before sending with a typed code', async () => {
  assert.ok(ipc.FrameErrorCode, 'the binding exports its typed frame error codes');
  for (const Transport of [FrameTransport, BunFrameTransport]) {
    const transport = new Transport('never-connect', {maxFrame: 8});
    for (const call of ['exchangeFrame', 'writeFrame']) {
      await assert.rejects(transport[call](new Uint8Array(9)), (error) => {
        assert.ok(error instanceof FrameError);
        assert.equal(error.status, Status.InvalidArgument);
        assert.equal(error.transferred, 0);
        assert.equal(error.code, ipc.FrameErrorCode.FrameTooLarge);
        return true;
      }, `${Transport.name}.${call}`);
    }
    await assert.rejects(transport.exchangeFrame('not bytes'), (error) => {
      assert.ok(error instanceof FrameError);
      assert.equal(error.status, Status.InvalidArgument);
      assert.equal(error.code, undefined);
      return true;
    }, `${Transport.name} invalid input`);
  }
});

// Past the default maximum a request travels in parts (IPC-S13); a receiver
// without the bit answers too_large (conformance/clients/continued).
test('a request over one frame at the default maximum goes in parts, over a set maximum it is refused', () => {
  assert.equal(ipc.checkFrame(new Uint8Array(1 << 20), 1 << 20), false);
  assert.equal(ipc.checkFrame(new Uint8Array((1 << 20) + 1), 1 << 20), true);
  assert.throws(() => ipc.checkFrame(new Uint8Array(9), 8), (error) => error.status === Status.InvalidArgument);
});
