// The one decision whether a call asks the library for the runtime publisher
// check, shared by the Node and Bun bindings.
import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {featureRuntimeSigner, requireRuntimeSigner} from '../runtime-signer.js';

test('a selected runtime asks for the publisher check only from a library that reads it', () => {
  const selected = {principalKind: 1, principal: 'S-1-5-21-1', program: 'C:\\oa\\openabstractions.exe', runtimeSigned: true};
  assert.equal(requireRuntimeSigner(selected, featureRuntimeSigner | 4), true);
  assert.equal(requireRuntimeSigner({...selected, runtimeSigned: false}, featureRuntimeSigner), false);
  assert.equal(requireRuntimeSigner(null, featureRuntimeSigner), false);
  const warned = [];
  const warn = console.warn;
  console.warn = (line) => warned.push(line);
  try {
    // A library without the feature bit gets version 1, and the process says so once.
    assert.equal(requireRuntimeSigner(selected, 4), false);
    assert.equal(requireRuntimeSigner(selected, 0), false);
  } finally {
    console.warn = warn;
  }
  assert.equal(warned.length, 1);
  assert.match(warned[0], /cannot check the runtime's publisher/);
});
