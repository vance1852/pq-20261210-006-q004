import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { ImageCatalog } from '../images/catalog.js';
import { attributeCapture } from '../resolve/attribution.js';
import { readOperationsCatalog } from '../resolve/operations.js';
import { makeCapture, makeHeader, sample } from '../samples/rig.js';
import { elfBytes, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

const begin = { kind: 'begin', phase: 'stabilize' };
const end = { kind: 'end', phase: 'stabilize' };
const header = makeHeader('operation-check', 'v1');
const shaped = events => makeCapture(header, events);

const OLD_SYMBOLS = [
  { name: 'shared_nav_status', offset: 16, size: 32 },
  { name: 'rig_trim', offset: 48, size: 16 },
];
const NEW_SYMBOLS = [
  { name: 'nav_only', offset: 16, size: 16 },
  { name: 'status_only', offset: 32, size: 16 },
  { name: 'rig_trim', offset: 48, size: 16 },
];
const CODE = 0x4000n;

function catalog(image, definitions) {
  return Buffer.from(JSON.stringify({
    schema: 1, id: 'rig-operations', images: [{ image, definitions }],
  }));
}

async function catalogue(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-operations-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const vault = new ImageCatalog(join(directory, 'vault'));
  return {
    directory,
    vault,
    async add(bytes) {
      const digest = sha256(bytes);
      await writeFile(join(directory, digest), bytes);
      return vault.register(join(directory, digest));
    },
  };
}

test('catalog parser enforces schema, addresses and non-overlapping half-open ranges', () => {
  const image = 'a'.repeat(64);
  const valid = catalog(image, [
    { operation: 'nav', start: '0x4010', end: '0x4020' },
    { operation: 'status', start: '0x4020', end: '0x4030' },
  ]);
  const parsed = readOperationsCatalog(valid);
  assert.equal(parsed.id, 'rig-operations');
  assert.deepEqual(parsed.images[0].ranges.map(r => r.operation), ['nav', 'status']);
  const overlap = catalog(image, [
    { operation: 'nav', start: '0x4010', end: '0x4021' },
    { operation: 'status', start: '0x4020', end: '0x4030' },
  ]);
  assert.throws(() => readOperationsCatalog(overlap), /overlap/);
  const empty = catalog(image, [{ operation: 'nav', start: '0x4010', end: '0x4010' }]);
  assert.throws(() => readOperationsCatalog(empty), /nonempty/);
  const badSchema = Buffer.from(JSON.stringify({
    schema: 2, id: 'rig-operations', images: [{ image, definitions: [] }],
  }));
  assert.throws(() => readOperationsCatalog(badSchema), /schema/);
  const badImage = Buffer.from(JSON.stringify({
    schema: 1, id: 'rig-operations', images: [{ image: 'nope', definitions: [] }],
  }));
  assert.throws(() => readOperationsCatalog(badImage), /SHA-256/);
});

test('a single observation spanning multiple functions is credited to an operation exactly once', async t => {
  const { add, vault } = await catalogue(t);
  const entry = await add(elfBytes({ customSymbols: OLD_SYMBOLS }));
  const operations = readOperationsCatalog(catalog(entry.digest, [
    // nav occupies the first half of the shared function; status the second half
    { operation: 'nav', start: '0x4010', end: '0x4020' },
    { operation: 'status', start: '0x4020', end: '0x4030' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    sample(logicalPc(16), 4),
    sample(logicalPc(20), 6),
    sample(logicalPc(32), 5),
    sample(logicalPc(48), 7),
    end,
  ]);
  const attribution = await attributeCapture(data, vault.view(), operations);
  const review = attribution.phases[0].operationReview;
  const byName = new Map(review.operations.map(item => [item.operation, item]));
  assert.equal(byName.get('nav').confirmedWeight, 10);
  assert.equal(byName.get('status').confirmedWeight, 5);
  // rig_trim is resolved code but covered by no confirmed range
  assert.equal(review.unassignedWeight, 7);
  assert.equal(review.confirmedWeight, 15);
  assert.equal(review.unknownWeight, 7);
  // every observed sample is accounted for once
  assert.equal(review.confirmedWeight + review.unassignedWeight, attribution.phases[0].resolved);
});

test('calling a shared function never assigns the whole function weight to one operation', async t => {
  const { add, vault } = await catalogue(t);
  const entry = await add(elfBytes({ customSymbols: OLD_SYMBOLS }));
  // only the nav half is confirmed; the rest of the shared function is ambiguous
  const operations = readOperationsCatalog(catalog(entry.digest, [
    { operation: 'nav', start: '0x4010', end: '0x4020' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    sample(logicalPc(16), 4),
    sample(logicalPc(32), 9),
    end,
  ]);
  const review = (await attributeCapture(data, vault.view(), operations)).phases[0].operationReview;
  const nav = review.operations.find(item => item.operation === 'nav');
  assert.equal(nav.confirmedWeight, 4);
  // provable ceiling includes the unconfirmed half, but never pre-counts it
  assert.equal(nav.maximumWeight, 13);
  assert.equal(review.unassignedWeight, 9);
  const row = review.unassigned[0];
  assert.equal(row.function, 'shared_nav_status');
  assert.equal(row.symbolStart, '0x4010');
  assert.equal(row.symbolEnd, '0x4030');
});

test('provable bounds widen with unresolved leaves and lost weight', async t => {
  const { add, vault } = await catalogue(t);
  const entry = await add(elfBytes({ customSymbols: OLD_SYMBOLS }));
  const operations = readOperationsCatalog(catalog(entry.digest, [
    { operation: 'nav', start: '0x4010', end: '0x4020' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin,
    sample(logicalPc(16), 4),
    sample(logicalPc(256), 3),
    { kind: 'gap', lostSamples: 5 },
    end,
  ]);
  const phase = (await attributeCapture(data, vault.view(), operations)).phases[0];
  const nav = phase.operationReview.operations[0];
  // unknown = 0 unassigned + 3 unresolved leaves + 5 lost
  assert.equal(phase.operationReview.unknownWeight, 8);
  assert.equal(nav.confirmedWeight, 4);
  assert.equal(nav.maximumWeight, 12);
});

test('confirmed ranges are validated against function symbols and cannot span two functions', async t => {
  const { add, vault } = await catalogue(t);
  const entry = await add(elfBytes({ customSymbols: NEW_SYMBOLS }));
  const spanning = readOperationsCatalog(catalog(entry.digest, [
    { operation: 'nav', start: '0x4010', end: '0x4030' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, sample(logicalPc(16), 2), end,
  ]);
  const report = await attributeCapture(data, vault.view(), spanning);
  const range = report.operations.validation[0].ranges[0];
  assert.equal(range.status, 'unvalidatable');
  assert.equal(range.reason, 'range-spans-functions');
  // an unvalidatable range never produces a confirmed hit
  assert.equal(report.phases[0].operationReview.unassignedWeight, 2);
  assert.deepEqual(report.phases[0].operationReview.operations, []);
});

test('a range provably outside executable code is rejected', async t => {
  const { add, vault } = await catalogue(t);
  const entry = await add(elfBytes({ customSymbols: NEW_SYMBOLS }));
  const bad = readOperationsCatalog(catalog(entry.digest, [
    { operation: 'nav', start: '0x5000', end: '0x5010' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, sample(logicalPc(16), 2), end,
  ]);
  await assert.rejects(attributeCapture(data, vault.view(), bad), {
    code: 'INVALID_OPERATIONS', message: /outside-executable-segment/,
  });
});

test('definition scope lists only images observed by the capture and records containing functions', async t => {
  const { add, vault } = await catalogue(t);
  const entry = await add(elfBytes({ customSymbols: NEW_SYMBOLS }));
  const operations = readOperationsCatalog(catalog(entry.digest, [
    { operation: 'nav', start: '0x4010', end: '0x4020' },
    { operation: 'status', start: '0x4020', end: '0x4030' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest)] },
    begin, sample(logicalPc(16), 2), end,
  ]);
  const report = await attributeCapture(data, vault.view(), operations);
  const nav = report.phases[0].operationReview.operations.find(item => item.operation === 'nav');
  assert.deepEqual(nav.definitionScope, [{ image: entry.digest, start: '0x4010', end: '0x4020' }]);
  const contribution = nav.contributions[0];
  assert.equal(contribution.function, 'nav_only');
  assert.equal(contribution.symbolStart, '0x4010');
  assert.equal(contribution.symbolEnd, '0x4020');
  assert.equal(contribution.rangeStart, '0x4010');
});

test('an unavailable image leaves ranges unvalidatable instead of inventing confirmation', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-operations-missing-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const vault = new ImageCatalog(join(directory, 'vault'));
  const bytes = elfBytes({ customSymbols: NEW_SYMBOLS });
  const digest = sha256(bytes);
  const operations = readOperationsCatalog(catalog(digest, [
    { operation: 'nav', start: '0x4010', end: '0x4020' },
  ]));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(digest)] },
    begin, sample(logicalPc(16), 2), end,
  ]);
  const report = await attributeCapture(data, vault.view(), operations);
  assert.equal(report.operations.validation[0].status, 'unvalidatable');
  const review = report.phases[0].operationReview;
  assert.deepEqual(review.operations, []);
  assert.equal(review.unassignedWeight, 0);
  assert.equal(review.unknownWeight, 2);
  assert.equal(report.phases[0].resolved, 0);
});
