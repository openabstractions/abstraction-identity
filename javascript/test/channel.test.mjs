// Calls from one process share one channel to an OA receiver (ipc IPC-S10).
// Runs on Windows with the built addon and Go on PATH. The receiver is the Go
// fixture listen/testdata/channelecho, which reports the connections it
// accepted when its standard input closes.
import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import {execFileSync, spawn} from 'node:child_process';
import {mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {FrameTransport} from '../index.js';

const identity = fileURLToPath(new URL('../..', import.meta.url));
// One echo call takes well under a millisecond; this bounds a stuck fixture.
const callMs = 10000;
// Building the fixture takes seconds with a warm Go cache; this bounds a cold one.
const buildMs = 600000;

function hasGo() {
  try { execFileSync('go', ['version'], {stdio: 'ignore'}); return true; } catch { return false; }
}

function lines(stream) {
  let pending = '';
  const waiting = [];
  const ready = [];
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    pending += chunk;
    for (let at = pending.indexOf('\n'); at >= 0; at = pending.indexOf('\n')) {
      const line = pending.slice(0, at).trim();
      pending = pending.slice(at + 1);
      if (waiting.length) waiting.shift()(line); else ready.push(line);
    }
  });
  return () => ready.length ? Promise.resolve(ready.shift()) : new Promise((resolve) => waiting.push(resolve));
}

test('calls from one process share one channel', {skip: process.platform !== 'win32' || !hasGo()}, async () => {
  const folder = mkdtempSync(join(tmpdir(), 'oa-js-channel-'));
  try {
    const fixture = join(folder, 'channelecho.exe');
    execFileSync('go', ['build', '-o', fixture, './listen/testdata/channelecho'], {cwd: identity, stdio: 'inherit', timeout: buildMs});
    const endpoint = `\\\\.\\pipe\\oa-js-channel-${process.pid}-${Date.now()}`;
    const server = spawn(fixture, [endpoint], {stdio: ['pipe', 'pipe', 'inherit'], windowsHide: true});
    const next = lines(server.stdout);
    try {
      assert.equal(await next(), 'ready');
      const transport = new FrameTransport(endpoint, {timeout: callMs});
      const frames = Array.from({length: 32}, (_, i) => Buffer.from(`call ${i}`));
      const replies = await Promise.all(frames.map((frame) => transport.exchangeFrame(frame)));
      assert.deepEqual(replies.map((reply) => Buffer.from(reply)), frames);
      server.stdin.end();
      assert.equal(await next(), '1', '32 calls from one process, want one connection');
    } finally {
      const exited = server.exitCode !== null ? Promise.resolve() : new Promise((done) => server.once('exit', done));
      server.kill();
      await exited;
    }
  } finally {
    rmSync(folder, {recursive: true, force: true, maxRetries: 10});
  }
});
