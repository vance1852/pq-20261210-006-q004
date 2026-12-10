import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { jsonBytes, sha256 } from '../common/contracts.js';
import { CaseVault } from '../vault/cases.js';
import { makeCapture, makeHeader, makePolicy, sample } from '../samples/rig.js';
import { elfBytes, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

// Old build: one shared function carries both navigation and status code.
const OLD_SYMBOLS = [
  { name: 'shared_nav_status', offset: 16, size: 32 },
  { name: 'rig_trim', offset: 48, size: 16 },
];
// New build: the same logical work is split into two dedicated functions.
const NEW_SYMBOLS = [
  { name: 'nav_only', offset: 16, size: 16 },
  { name: 'status_only', offset: 32, size: 16 },
  { name: 'rig_trim', offset: 48, size: 16 },
];

async function lab(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-e2e-operations-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const root = join(directory, 'vault');
  const vault = new CaseVault(root);
  const oldBytes = elfBytes({ identity: 0x11, customSymbols: OLD_SYMBOLS });
  const newBytes = elfBytes({ identity: 0x22, customSymbols: NEW_SYMBOLS });
  const oldImage = sha256(oldBytes);
  const newImage = sha256(newBytes);
  await writeFile(join(directory, 'old.so'), oldBytes);
  await writeFile(join(directory, 'new.so'), newBytes);
  await vault.register(join(directory, 'old.so'));
  await vault.register(join(directory, 'new.so'));
  return { directory, root, vault, oldImage, newImage };
}

function catalogBytes(catalogId, image, definitions) {
  return jsonBytes({ schema: 1, id: catalogId, images: [{ image, definitions }] });
}

function capture(image, pcs, run = 'run-x', release = 'v1') {
  const events = [
    { kind: 'snapshot', mappings: [logicalMap(image)] },
    { kind: 'begin', phase: 'stabilize' },
    ...pcs.map(([offset, weight]) => sample(logicalPc(offset), weight)),
    { kind: 'end', phase: 'stabilize' },
  ];
  return makeCapture(makeHeader(run, release), events);
}

const policy = () => jsonBytes(makePolicy({
  watch: [{ symbol: 'rig_trim', maxShareBp: 9000, maxIncreaseBp: 5000 }],
  operations: [
    { operation: 'nav', maxShareBp: 8000, maxIncreaseBp: 2000 },
    { operation: 'status', maxShareBp: 8000, maxIncreaseBp: 2000 },
    { operation: 'trim', maxShareBp: 9000, maxIncreaseBp: 5000 },
  ],
}));

const FULL_DEFINITIONS = [
  { operation: 'nav', start: '0x4010', end: '0x4020' },
  { operation: 'status', start: '0x4020', end: '0x4030' },
  { operation: 'trim', start: '0x4030', end: '0x4040' },
];

test('old shared function and new split functions reconcile at the logical-operation level', async t => {
  const { directory, root, vault, oldImage, newImage } = await lab(t);
  const oldCatalog = catalogBytes('ops-old', oldImage, FULL_DEFINITIONS);
  const newCatalog = catalogBytes('ops-new', newImage, FULL_DEFINITIONS);
  const oldCapture = capture(oldImage, [[16, 6], [32, 4], [48, 10]], 'run-old', 'v1');
  const newCapture = capture(newImage, [[16, 12], [32, 2], [48, 6]], 'run-new', 'v2');
  const policyPath = join(directory, 'policy.json');
  await writeFile(policyPath, policy());
  await writeFile(join(directory, 'old-capture.ndjson'), oldCapture);
  await writeFile(join(directory, 'new-capture.ndjson'), newCapture);
  await writeFile(join(directory, 'old-ops.json'), oldCatalog);
  await writeFile(join(directory, 'new-ops.json'), newCatalog);
  const base = await vault.commit('old-case', 0,
    join(directory, 'old-capture.ndjson'), policyPath, join(directory, 'old-ops.json'));
  const candidate = await vault.commit('new-case', 0,
    join(directory, 'new-capture.ndjson'), policyPath, join(directory, 'new-ops.json'));
  assert.equal(base.outcome, 'pass');
  assert.equal(candidate.outcome, 'pass');
  const baseReview = base.phases[0].operationAssessment;
  assert.deepEqual(baseReview.map(item => [item.operation, item.confirmedWeight, item.outcome]),
    [['nav', 6, 'within-limit'], ['status', 4, 'within-limit'], ['trim', 10, 'within-limit']]);
  const navBase = baseReview.find(item => item.operation === 'nav');
  // contribution points at the shared function, with its exact confirmed subrange
  assert.equal(navBase.contributions[0].function, 'shared_nav_status');
  assert.deepEqual([navBase.contributions[0].rangeStart, navBase.contributions[0].rangeEnd],
    ['0x4010', '0x4020']);
  const comparison = await vault.compare('old-case', 1, 'new-case', 1);
  assert.equal(comparison.operationsOutcome, 'regression');
  const nav = comparison.phases[0].operations.comparisons.find(item => item.operation === 'nav');
  // baseline share 6/20=3000bp; candidate 12/20=6000bp; delta 3000bp exceeds 2000bp
  assert.deepEqual([nav.minimumDeltaBp, nav.maximumDeltaBp], [3000, 3000]);
  assert.equal(nav.outcome, 'regression');
  // the function-level watch remains its own independent stream
  assert.equal(comparison.outcome, 'within-limit');
  // both sides expose their confirmed contributions and definition scope
  assert.equal(nav.baseline.contributions[0].function, 'shared_nav_status');
  assert.equal(nav.candidate.contributions[0].function, 'nav_only');
  assert.equal(nav.baseline.definitionScope[0].image, oldImage);
  assert.equal(nav.candidate.definitionScope[0].image, newImage);
  // replay reproduces the operation review byte for byte
  const replayed = await vault.replay('old-case', 1);
  assert.equal(replayed.receipt, base.receipt);
  assert.deepEqual(replayed.phases[0].operationAssessment.map(item => item.confirmedWeight), [6, 4, 10]);
  void root;
});

test('a catalog that wrongly assigns the whole shared function to nav leaves a locatable unassigned gap', async t => {
  const { directory, vault, oldImage } = await lab(t);
  const wrongCatalog = catalogBytes('ops-wrong', oldImage, [
    { operation: 'nav', start: '0x4010', end: '0x4020' },
  ]);
  const oldCapture = capture(oldImage, [[16, 6], [32, 4], [48, 10]]);
  const policyPath = join(directory, 'policy.json');
  await writeFile(policyPath, policy());
  await writeFile(join(directory, 'capture.ndjson'), oldCapture);
  await writeFile(join(directory, 'ops.json'), wrongCatalog);
  const record = await vault.commit('gap-case', 0,
    join(directory, 'capture.ndjson'), policyPath, join(directory, 'ops.json'));
  const review = record.phases[0].operationAssessment;
  const nav = review.find(item => item.operation === 'nav');
  assert.equal(nav.confirmedWeight, 6);
  // status exists only as a budget with no confirming catalog range
  const status = review.find(item => item.operation === 'status');
  assert.equal(status.outcome, 'unobserved');
  const inspection = await vault.read('gap-case', 1);
  const unassigned = inspection.report.qualification.phases[0].operationReview.unassigned;
  const shared = unassigned.find(row => row.function === 'shared_nav_status');
  assert.equal(shared.weight, 4);
  assert.deepEqual([shared.symbolStart, shared.symbolEnd], ['0x4010', '0x4030']);
});

test('commit without an operations catalog keeps the legacy receipt shape and function-only review', async t => {
  const { directory, vault, oldImage, newImage } = await lab(t);
  const oldCapture = capture(oldImage, [[48, 10]], 'run-old', 'v1');
  const newCapture = capture(newImage, [[48, 8]], 'run-new', 'v2');
  const policyPath = join(directory, 'policy.json');
  await writeFile(policyPath, policy());
  const oldPath = join(directory, 'old.ndjson');
  const newPath = join(directory, 'new.ndjson');
  await writeFile(oldPath, oldCapture);
  await writeFile(newPath, newCapture);
  const first = await vault.commit('legacy-a', 0, oldPath, policyPath);
  const second = await vault.commit('legacy-b', 0, newPath, policyPath);
  assert.equal(first.operationsOutcome, null);
  assert.ok(first.phases[0].operationAssessment.every(item => item.outcome === 'no-operations-evidence'));
  const { receipt } = await vault.read('legacy-a', 1);
  assert.equal(receipt.operations, null);
  const comparison = await vault.compare('legacy-a', 1, 'legacy-b', 1);
  assert.equal(comparison.operationsOutcome, 'no-operation-evidence');
  assert.equal(second.operationsOutcome, null);
});

test('CLI accepts the optional operations argument and surfaces the operation verdict', async t => {
  const { directory, vault, oldImage, newImage } = await lab(t);
  void vault;
  const cli = fileURLToPath(new URL('../bin/airbench.js', import.meta.url));
  const root = join(directory, 'vault');
  const call = (...args) => JSON.parse(execFileSync(process.execPath, [cli, '--vault', root, ...args],
    { encoding: 'utf8', timeout: 5000 }));
  const policyPath = join(directory, 'policy.json');
  await writeFile(policyPath, policy());
  await writeFile(join(directory, 'old.ndjson'), capture(oldImage, [[16, 6], [32, 4], [48, 10]], 'run-old', 'v1'));
  await writeFile(join(directory, 'new.ndjson'), capture(newImage, [[16, 12], [32, 2], [48, 6]], 'run-new', 'v2'));
  await writeFile(join(directory, 'old-ops.json'), catalogBytes('ops-old', oldImage, FULL_DEFINITIONS));
  await writeFile(join(directory, 'new-ops.json'), catalogBytes('ops-new', newImage, FULL_DEFINITIONS));
  call('commit', 'a', '0', join(directory, 'old.ndjson'), policyPath, join(directory, 'old-ops.json'));
  call('commit', 'b', '0', join(directory, 'new.ndjson'), policyPath, join(directory, 'new-ops.json'));
  const comparison = call('compare', 'a', '1', 'b', '1');
  assert.equal(comparison.operationsOutcome, 'regression');
  assert.equal(comparison.phases[0].operations.comparisons[0].operation, 'nav');
});
