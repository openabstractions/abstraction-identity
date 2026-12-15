import './runtime-isolation.mjs';
import assert from 'node:assert/strict';
import {existsSync, readFileSync} from 'node:fs';
import {link, mkdir, mkdtemp, rm, symlink, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {dirname, join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {within} from '../path.js';

// The shared path table, conformance/paths/cases.json, found above this file
// in the source workspace. Its Within rows run against within() here; the Go
// factory (placetest) and scripts/file_boundary_testkit.py run the same rows.
function table() {
  for (let folder = dirname(fileURLToPath(import.meta.url)); ; folder = dirname(folder)) {
    const candidate = join(folder, 'conformance', 'paths', 'cases.json');
    if (existsSync(candidate)) return JSON.parse(readFileSync(candidate, 'utf8'));
    if (dirname(folder) === folder) return null;
  }
}

const platform = {win32: 'windows', darwin: 'darwin'}[process.platform] ?? 'linux';
const cases = table();

async function fixture(root, setup) {
  if (setup === 'junction') {
    const target = join(root, 'target folder');
    await mkdir(target);
    await writeFile(join(target, 'file.txt'), 'fixture');
    const junction = join(root, 'junction folder');
    await symlink(target, junction, 'junction');
    return [join(junction, 'file.txt'), target];
  }
  if (setup === 'hardlink') {
    const first = join(root, 'folder A', 'file.txt');
    const second = join(root, 'folder B', 'file.txt');
    await mkdir(dirname(first));
    await mkdir(dirname(second));
    await writeFile(first, 'fixture');
    await link(first, second);
    return [second, dirname(first)];
  }
  return null;
}

test('the Within rows of the shared path table answer as recorded', {skip: cases ? false : 'conformance/paths/cases.json is not in this checkout'}, async () => {
  const rows = cases.rows.filter(row => row.op === 'Within' && !row.skip && (row.platform === 'any' || row.platform === platform));
  assert.ok(rows.length > 0, 'the table has a Within row for this platform');
  for (const row of rows) {
    const root = await mkdtemp(join(tmpdir(), 'OA Placetest Long Named Folder '));
    try {
      const spellings = await fixture(root, row.setup);
      assert.ok(spellings, `${row.id}: no JavaScript fixture for setup ${row.setup}`);
      const answer = await within(...spellings) ? 'within' : 'outside';
      assert.equal(answer, row.current, row.id);
    } finally {
      await rm(root, {recursive: true, force: true});
    }
  }
});
