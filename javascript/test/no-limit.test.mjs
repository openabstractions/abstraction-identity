// RULING-2026-12-22-call-budget.md decision 3: a client library fills no time
// limit. A call without the caller's timeout or deadline runs as long as its
// work (B4a's storage Commit ended at the old 5 s default), and ends only at the
// caller's cancellation or the connection's close. Connecting to an endpoint
// that does not exist still fails at once. Runs where the native addon is built.
import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import net from 'node:net';
import test from 'node:test';
import {addonPath, FrameTransport, Status} from '../index.js';
import {ipcDefaultCallBudgetMs} from '../js/abstraction/ipc/constants/index.mjs';

function addonBuilt() {
  try { createRequire(new URL('../index.js', import.meta.url)).resolve(addonPath()); return true; }
  catch { return false; }
}
const enabled = !globalThis.Bun && (process.platform === 'win32' || process.platform === 'linux') && addonBuilt();

// A request whose first byte is 1 is answered after the old default call budget
// and one more second; 2 is never answered; 3 closes the connection.
async function standIn(run) {
  const folder = mkdtempSync(join(tmpdir(), 'oa-node-nolimit-'));
  const endpoint = process.platform === 'win32' ? `\\\\.\\pipe\\oa-node-nolimit-${process.pid}-${process.hrtime.bigint()}` : join(folder, 'endpoint');
  const sockets = new Set();
  const arrived = [];
  const server = net.createServer((socket) => {
    sockets.add(socket); socket.on('close', () => sockets.delete(socket)); socket.on('error', () => {});
    let bytes = Buffer.alloc(0);
    socket.on('data', (part) => {
      bytes = Buffer.concat([bytes, part]);
      if (bytes.length < 4) return;
      const size = bytes.readUInt32BE();
      if (bytes.length < 4 + size) return;
      arrived.forEach((wake) => wake(bytes[4]));
      if (bytes[4] === 1) setTimeout(() => socket.end(bytes.subarray(0, 4 + size)), ipcDefaultCallBudgetMs + 1000);
      if (bytes[4] === 3) socket.destroy();
    });
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(endpoint, resolve); });
  const reached = (kind) => new Promise((resolve) => arrived.push((k) => { if (k === kind) resolve(); }));
  try { await run(endpoint, reached); }
  finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
    rmSync(folder, {recursive: true, force: true});
  }
}

test('a call without a limit outlives the old 5 s default and gets its reply', {skip: !enabled}, async () => {
  await standIn(async (endpoint) => {
    const transport = new FrameTransport(endpoint, {sessions: false});
    assert.equal(transport.timeout, null);
    const started = performance.now();
    const answer = await transport.exchangeFrame(Uint8Array.of(1, 7));
    assert.deepEqual(Buffer.from(answer), Buffer.from([1, 7]));
    assert(performance.now() - started > ipcDefaultCallBudgetMs, 'the reply came after the old default');
  });
});

test('a call without a limit ends at its caller\'s cancellation', {skip: !enabled}, async () => {
  await standIn(async (endpoint, reached) => {
    const stop = new AbortController();
    const call = new FrameTransport(endpoint, {sessions: false, cancellation: stop.signal}).exchangeFrame(Uint8Array.of(2));
    await reached(2);
    stop.abort();
    await assert.rejects(call, (e) => e.status === Status.Cancelled);
  });
});

test('a call without a limit ends when the connection closes', {skip: !enabled}, async () => {
  await standIn(async (endpoint) => {
    await assert.rejects(new FrameTransport(endpoint, {sessions: false}).exchangeFrame(Uint8Array.of(3)),
      (e) => e.status === Status.Disconnected || e.status === Status.IoError);
  });
});

test('a call without a limit to a missing endpoint fails at once', {skip: !enabled}, async () => {
  const missing = process.platform === 'win32' ? `\\\\.\\pipe\\oa-node-missing-${process.pid}-${process.hrtime.bigint()}`
    : join(tmpdir(), `oa-node-missing-${process.pid}`);
  const started = performance.now();
  await assert.rejects(new FrameTransport(missing, {sessions: false}).exchangeFrame(Uint8Array.of(1)),
    (e) => e.status !== Status.Timeout && e.status !== Status.Cancelled);
  assert(performance.now() - started < ipcDefaultCallBudgetMs, 'the open failed before any budget could matter');
});
