// The JavaScript half of a request in parts (IPC-S13): each part is taken from
// the caller's frame just before it goes, and a frame that is detached,
// transferred, shrunk or changed meanwhile never sends bytes it no longer has.
import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {busyRepeated, FrameError, sendParts, Status} from '../index.js';

const part = 1 << 20;
const request = (length) => Uint8Array.from({length}, (_, i) => i % 251);

// A step that records what each part carried, and runs then() after the first.
function recorder(then = () => {}, answerAt = -1) {
  const sent = [];
  return {sent, step: async (bytes, end) => {
    sent.push({bytes: bytes.slice(), end});
    if (sent.length === 1) then();
    return end ? 'reply' : sent.length - 1 === answerAt;
  }};
}

test('parts carry the frame in order and the end carries the last bytes', async () => {
  const frame = request(3 * part + 5), {sent, step} = recorder();
  assert.equal(await sendParts(frame, step), 'reply');
  assert.deepEqual(sent.map((s) => [s.bytes.byteLength, s.end]), [[part, false], [part, false], [part, false], [5, true]]);
  assert.deepEqual(Buffer.concat(sent.map((s) => s.bytes)), Buffer.from(frame));
});

test('a call answered before its last part ends with an empty end', async () => {
  const {sent, step} = recorder(() => {}, 0);
  assert.equal(await sendParts(request(3 * part), step), 'reply');
  assert.deepEqual(sent.map((s) => [s.bytes.byteLength, s.end]), [[part, false], [0, true]]);
});

for (const [name, spoil] of [
  ['detached', (frame) => structuredClone(frame.buffer, {transfer: [frame.buffer]})],
  ['transferred', (frame) => frame.buffer.transfer()],
  ['shrunk', (frame) => frame.buffer.resize(part)],
]) {
  test(`a frame ${name} between two parts ends the call with InvalidArgument`, async () => {
    const buffer = new ArrayBuffer(3 * part, {maxByteLength: 3 * part});
    const frame = new Uint8Array(buffer);
    const {sent, step} = recorder(() => spoil(frame));
    await assert.rejects(sendParts(frame, step), (error) =>
      error instanceof FrameError && error.status === Status.InvalidArgument);
    assert.equal(sent.length, 1, 'no byte goes after the frame changed');
  });
}

test('a frame changed between two parts sends the bytes it holds when each part goes', async () => {
  const frame = request(2 * part + 1);
  const {sent, step} = recorder(() => frame.fill(7, part));
  assert.equal(await sendParts(frame, step), 'reply');
  assert.equal(sent[1].bytes[0], 7);
  assert.equal(sent[0].bytes[1], 1);
});

test('a frame dropped by its caller stays whole through a collection between parts', {skip: !globalThis.gc}, async () => {
  const {sent, step} = recorder(() => globalThis.gc());
  assert.equal(await sendParts(request(2 * part + 3), step), 'reply');
  assert.equal(sent.reduce((n, s) => n + s.bytes.byteLength, 0), 2 * part + 3);
});

test('a request in parts answered busy goes again, at most three times', async () => {
  const busy = () => Object.assign(new Error('busy'), {status: Status.Busy});
  let runs = 0;
  assert.equal(await busyRepeated(async () => { if (++runs < 3) throw busy(); return 'reply'; }), 'reply');
  assert.equal(runs, 3);
  runs = 0;
  await assert.rejects(busyRepeated(async () => { runs++; throw busy(); }), (error) => error.status === Status.Busy);
  assert.equal(runs, 3);
  runs = 0;
  await assert.rejects(busyRepeated(async () => { runs++; throw new FrameError(Status.TooLarge, 'too large'); }));
  assert.equal(runs, 1, 'only busy goes again');
});
