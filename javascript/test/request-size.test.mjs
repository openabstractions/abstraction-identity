// Requests over 1 MiB from the Node and Bun bindings against the Go listener
// listen/testdata/requestsize, which states 64 MiB at one endpoint and no size
// at the other. Runs with the built addon and Go on PATH; under Bun it runs the
// Bun binding with ABSTRACTION_IPC_LIBRARY.
//
// OA_IPC_OLD_ADDON names an addon built before the stated size, and
// OA_IPC_OLD_BINDING the folder of an index.js from before it: each mixed pair
// carries small requests.
import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import test from 'node:test';
import * as node from '../index.js';
import {BunFrameTransport} from '../bun.js';

const {FrameErrorCode, Status} = node;
const Transport = globalThis.Bun ? BunFrameTransport : node.FrameTransport;
const identity = fileURLToPath(new URL('../..', import.meta.url));
const mib = 1 << 20;
// One 64 MiB call takes well under a second; this bounds a stuck fixture.
const timeout = 30000;
// Building the fixture takes seconds with a warm Go cache; this bounds a cold one.
const buildMs = 600000;

function hasGo() {
  try { execFileSync('go', ['version'], {stdio: 'ignore'}); return true; } catch { return false; }
}
const skip = process.platform === 'darwin' ? 'macOS opens no channel' : !hasGo() && 'Go is not on PATH';

// The pattern the listener compares a request with.
function request(length) {
  const bytes = new Uint8Array(length);
  for (let i = 0; i < length; i++) bytes[i] = i * 31 + (i >> 12);
  bytes[0] = 0x78;
  return bytes;
}
const text = (value) => new TextEncoder().encode(value);
const ask = async (transport, value) => new TextDecoder().decode(
  await transport.exchangeFrame(typeof value === 'string' ? text(value) : value));
const refusal = (status, code) => (error) => {
  assert.ok(error instanceof node.FrameError, String(error));
  assert.deepEqual([error.status, error.code, error.transferred], [status, code, 0]);
  return true;
};
const tooLarge = refusal(Status.TooLarge, FrameErrorCode.FrameTooLarge);

async function withFixture(run) {
  const folder = mkdtempSync(join(tmpdir(), 'oa-js-request-size-'));
  try {
    const fixture = join(folder, 'requestsize.exe');
    execFileSync('go', ['build', '-o', fixture, './listen/testdata/requestsize'], {cwd: identity, stdio: 'inherit', timeout: buildMs});
    const server = spawn(fixture, [], {stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true});
    const exited = new Promise((done) => server.once('exit', done));
    try {
      const [stated, unstated] = JSON.parse(await new Promise((resolve, reject) => {
        let line = '';
        server.stdout.setEncoding('utf8').on('data', (chunk) => { line += chunk; if (line.includes('\n')) resolve(line); });
        server.once('exit', () => reject(new Error('the fixture ended')));
      }));
      await run(stated, unstated);
    } finally {
      server.stdin.end();
      await exited;
    }
  } finally {
    rmSync(folder, {recursive: true, force: true, maxRetries: 10});
  }
}

test('a request over 1 MiB follows the size the endpoint states', {skip}, () => withFixture(async (stated, unstated) => {
  const four = request(4 * mib), large = new Transport(stated, {timeout}), plain = new Transport(unstated, {timeout});
  assert.equal(await ask(large, four), `equal ${4 * mib}`);
  assert.equal(await ask(large.callScope(), request(64 * mib)), `equal ${64 * mib}`);
  await assert.rejects(large.exchangeFrame(new Uint8Array(64 * mib + 1)), tooLarge);

  // The generated client's timed form: the frame is rebuilt with its timeout.
  const timed = await large.exchangeFrameTimed(four, text('t'), text(' '.repeat(4 * mib)));
  assert.match(new TextDecoder().decode(timed), /^t\d{5} /, 'the listener received the timed form');

  await assert.rejects(plain.exchangeFrame(four), tooLarge);
  await assert.rejects(plain.writeFrame(four), tooLarge);
  await assert.rejects(new Transport(unstated, {timeout, sessions: false}).exchangeFrame(four), tooLarge);
  assert.equal(await ask(plain, 'c'), '1 1', 'the refused requests sent nothing on the one channel');
  assert.equal(await ask(new Transport(unstated, {timeout, maxFrame: 2 * mib}), request(2 * mib)), `equal ${2 * mib}`);
  await assert.rejects(new Transport(stated, {timeout, maxFrame: 2 * mib}).exchangeFrame(four),
    refusal(Status.InvalidArgument, FrameErrorCode.FrameTooLarge));

  assert.equal(await ask(large, 'h'), 'held');
  const [small] = await Promise.all([ask(large, 'small'),
    assert.rejects(large.exchangeFrame(four), refusal(Status.Busy, FrameErrorCode.RequestBusy))]);
  assert.equal(small, 'small');
  assert.equal(await ask(large, 'f'), 'freed');
  assert.equal(await ask(large, four), `equal ${4 * mib}`);
  assert.match(await ask(large, 'c'), /^1 /, 'every call shared one channel');

  // maxFrame bounds an answer, and 2 MiB is the largest a caller may set.
  for (const transport of [large, new Transport(stated, {timeout, maxFrame: 2 * mib})])
    await assert.rejects(transport.exchangeFrame(text('r')), (error) => error.status === Status.InvalidArgument && error.code === undefined);
}));

const {OA_IPC_OLD_ADDON: oldAddon, OA_IPC_OLD_BINDING: oldBinding} = process.env;
// A process loads one addon, so each mixed pair runs in its own.
test('a binding and an addon of different ages carry small requests', {skip: skip || !oldAddon || !oldBinding}, () => withFixture((stated) => {
  for (const [folder, addon, large] of [
    [new URL('..', import.meta.url).href, oldAddon, [Status.TooLarge, FrameErrorCode.FrameTooLarge, 0]],
    [`${pathToFileURL(oldBinding).href}/`, node.addonPath(), [Status.InvalidArgument, FrameErrorCode.FrameTooLarge, 0]],
  ]) {
    const script = `const {FrameTransport} = await import(${JSON.stringify(new URL('index.js', folder).href)});
      const transport = new FrameTransport(${JSON.stringify(stated)}, {timeout: ${timeout}});
      const small = new TextDecoder().decode(await transport.exchangeFrame(new TextEncoder().encode('small')));
      const refused = await transport.exchangeFrame(new Uint8Array(${4 * mib})).then(() => 'sent', (e) => [e.status, e.code, e.transferred]);
      console.log(JSON.stringify([small, refused]));`;
    const env = {...process.env, ...(addon === oldAddon ? {ABSTRACTION_IPC_NODE: oldAddon}
      : {ABSTRACTION_IPC_NODE: fileURLToPath(new URL('../native/oa_ipc_node.node', import.meta.url))})};
    const out = execFileSync(process.execPath, ['--input-type=module', '-e', script], {env, encoding: 'utf8', timeout});
    assert.deepEqual(JSON.parse(out), ['small', large], addon);
  }
}));
