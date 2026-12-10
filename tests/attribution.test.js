import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { sha256 } from '../common/contracts.js';
import { ImageCatalog } from '../images/catalog.js';
import { inspectElf } from '../images/elf.js';
import { attributeCapture } from '../resolve/attribution.js';
import { traceWindow } from '../resolve/trace.js';
import { makeCapture, makeHeader, normalEvents, prepareRig, sample } from '../samples/rig.js';
import { elfBytes, locations, logicalMap, logicalPc } from '../samples/synthetic-elf.js';

const begin = { kind: 'begin', phase: 'stabilize' };
const end = { kind: 'end', phase: 'stabilize' };
const header = makeHeader('address-check', 'v1');
const shaped = events => makeCapture(header, events);

async function catalogue(t) {
  const directory = await mkdtemp(join(tmpdir(), 'airbench-attribution-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const catalog = new ImageCatalog(join(directory, 'vault'));
  return {
    directory,
    catalog,
    async add(bytes) {
      const digest = sha256(bytes);
      const path = join(directory, digest);
      await writeFile(path, bytes);
      return catalog.register(path);
    },
  };
}

test('ELF uses sized executable functions, collapsed aliases and half-open boundaries', () => {
  const info = inspectElf(elfBytes({ customSymbols: [
    { name: 'weak_alias', offset: 16, size: 16, bind: 2 },
    { name: 'stable_alias', offset: 16, size: 16 },
    { name: 'fuse', offset: 16, size: 16 },
    { name: 'zero_size', offset: 32, size: 0 },
    { name: 'data', offset: 32, size: 16, type: 1 },
    { name: 'undefined_label', offset: 48, size: 16, section: 0 },
  ] }));
  assert.equal(info.buildId, 'ab'.repeat(16));
  assert.equal(info.arch, 'x86_64');
  assert.equal(info.type, 'dyn');
  assert.equal(info.symbolCount, 1);
  assert.deepEqual(info.symbolAt(0x4010n), {
    name: 'fuse', aliases: ['fuse', 'stable_alias', 'weak_alias'],
    start: '0x4010', end: '0x4020', offset: '0x0',
  });
  assert.equal(info.symbolAt(0x401fn).offset, '0xf');
  assert.deepEqual(info.symbolAt(0x4020n), { reason: 'no-symbol' });
  assert.deepEqual(info.symbolAt(0x4030n), { reason: 'no-symbol' });
});

test('unequal overlapping functions preserve an ambiguous subrange', () => {
  const info = inspectElf(elfBytes({ customSymbols: [
    { name: 'outer', offset: 16, size: 24 },
    { name: 'inner', offset: 24, size: 8 },
    { name: 'next', offset: 40, size: 4 },
  ] }));
  assert.equal(info.symbolAt(0x4017n).name, 'outer');
  assert.equal(info.symbolAt(0x4018n).reason, 'ambiguous-symbol');
  assert.equal(info.symbolAt(0x401fn).reason, 'ambiguous-symbol');
  assert.equal(info.symbolAt(0x4020n).name, 'outer');
  assert.equal(info.symbolAt(0x4028n).name, 'next');
});

test('rejects broken object metadata with controlled diagnostics', () => {
  assert.throws(() => inspectElf(Buffer.alloc(40)), { code: 'INVALID_ELF', message: /ELF header/ });
  assert.throws(() => inspectElf(elfBytes({ machine: 3 })), { code: 'INVALID_ELF', message: /machine/ });
  assert.throws(() => inspectElf(elfBytes({ type: 1 })), { code: 'INVALID_ELF', message: /executable or shared/ });
  const missingExec = elfBytes();
  missingExec.writeUInt32LE(4, 68);
  assert.throws(() => inspectElf(missingExec), /no file-backed executable/);
  const badNote = elfBytes();
  badNote.writeUInt32LE(0xffff, 0x184);
  assert.throws(() => inspectElf(badNote), /truncated ELF note body/);
  const badSymbols = elfBytes();
  badSymbols.writeUInt32LE(1, locations.sectionStart + 3 * 64 + 40);
  assert.throws(() => inspectElf(badSymbols), /invalid ELF symbol or string table/);
  const missingStrings = elfBytes();
  missingStrings.writeUInt32LE(8000, locations.symbolStart + 24);
  assert.throws(() => inspectElf(missingStrings), /outside its string table/);
});

test('symbol-free program remains a known image with an unresolved function', () => {
  const bytes = elfBytes();
  bytes.writeBigUInt64LE(0n, 40);
  bytes.writeUInt16LE(0, 60);
  const info = inspectElf(bytes);
  assert.equal(info.symbolCount, 0);
  assert.equal(info.buildId, 'ab'.repeat(16));
  assert.equal(info.symbolAt(0x4010n).reason, 'no-symbol');
});

test('relocated address and a caller on a function boundary use different attribution rules', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes());
  const base = 0xffff800000010000n;
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(entry.digest, base)] },
    begin, sample(logicalPc(32, base), 3, [logicalPc(32, base)]), end,
  ]);
  const attribution = await attributeCapture(data, catalog.view());
  const phase = attribution.phases[0];
  const first = phase.leaves[0].example;
  assert.equal(phase.resolved, 3);
  assert.equal(phase.completeStacks, 3);
  assert.equal(first.seq, 3);
  assert.equal(first.frames[0].symbol, 'rig_trim');
  assert.equal(first.frames[0].fileOffset, '0x1020');
  assert.equal(first.frames[0].virtual, '0x4020');
  assert.equal(first.frames[1].symbol, 'rig_fuse');
  assert.equal(first.frames[1].symbolOffset, '0xf');
  assert.equal(first.frames[1].pc, first.frames[0].pc);
  assert.notEqual(first.frames[1].lookup, first.frames[0].lookup);
});

test('architecture disagreement, unmapped file padding and zero return remain distinct', async t => {
  const { add, catalog } = await catalogue(t);
  const right = await add(elfBytes());
  const wrong = await add(elfBytes({ machine: 183 }));
  const otherBase = 0x70000000n;
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(right.digest), logicalMap(wrong.digest, otherBase, 'other')] },
    begin,
    sample(logicalPc(16, otherBase), 2),
    sample(logicalPc(256), 3),
    sample(logicalPc(16), 4, ['0x0']),
    end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.observed, 9);
  assert.equal(phase.resolved, 4);
  assert.equal(phase.completeStacks, 0);
  assert.deepEqual(phase.unresolvedLeaves.map(({ reason, weight }) => [reason, weight]),
    [['outside-file-code', 3], ['wrong-machine', 2]]);
  assert.equal(phase.partialCallers[0].reason, 'invalid-return');
  assert.equal(phase.partialCallers[0].example.leaf.symbol, 'rig_fuse');
});

test('relocation is disallowed for a fixed-address ET_EXEC artifact', async t => {
  const { add, catalog } = await catalogue(t);
  const entry = await add(elfBytes({ type: 2 }));
  const data = shaped([
    { kind: 'snapshot', mappings: [
      logicalMap(entry.digest, 0x4000n, 'fixed'), logicalMap(entry.digest, 0x9000n, 'relocated'),
    ] },
    begin, sample('0x4010', 6), sample('0x9010', 3), end,
  ]);
  const [phase] = (await attributeCapture(data, catalog.view())).phases;
  assert.equal(phase.resolved, 6);
  assert.equal(phase.leaves[0].example.frames[0].virtual, '0x4010');
  assert.equal(phase.unresolvedLeaves[0].reason, 'outside-file-code');
  assert.equal(phase.unresolvedLeaves[0].weight, 3);
});

test('trace crosses a recorder gap and same-address load with immutable digest attribution', async t => {
  const { add, catalog } = await catalogue(t);
  const before = await add(elfBytes());
  const after = await add(elfBytes({ identity: 0xde, customSymbols: [
    { name: 'replacement', offset: 16, size: 16 },
  ] }));
  const data = shaped([
    { kind: 'snapshot', mappings: [logicalMap(before.digest)] },
    begin, sample(logicalPc(16), 4),
    { kind: 'gap', lostSamples: 5 }, sample(logicalPc(16), 3),
    { kind: 'map', mapping: logicalMap(after.digest) }, sample(logicalPc(16), 6), end,
  ]);
  const result = await attributeCapture(data, catalog.view());
  const [phase] = result.phases;
  assert.equal(phase.observed, 13);
  assert.equal(phase.lost, 5);
  assert.equal(phase.resolved, 10);
  assert.equal(phase.firstGap, 4);
  const trace = await traceWindow(data, catalog.view(result.sources), 3, 7);
  assert.equal(trace.before.complete, true);
  assert.equal(trace.after.complete, false);
  assert.equal(trace.before.mappings[0].image, before.digest);
  assert.equal(trace.after.mappings[0].image, after.digest);
  assert.deepEqual(trace.records.map(row => row.kind), ['sample', 'gap', 'sample', 'map', 'sample']);
  assert.equal(trace.records[0].frames[0].symbol, 'rig_fuse');
  assert.equal(trace.records[2].frames[0].reason, 'map-gap');
  assert.equal(trace.records[4].frames[0].symbol, 'replacement');
  assert.equal(trace.records[4].frames[0].installedAt, 6);
  await assert.rejects(traceWindow(data, catalog.view(result.sources), 3, 10), { code: 'SEQUENCE_NOT_FOUND' });
});

test('content bytes, rather than a shared path or build ID, identify observed native mappings', async t => {
  const { directory, catalog } = await catalogue(t);
  const rig = prepareRig(directory);
  const installed = await catalog.register(rig.images[0]);
  const other = await catalog.register(rig.images[1]);
  const observed = rig.observe(rig.images[0]);
  assert.notEqual(installed.buildId, other.buildId);
  assert.notEqual(installed.digest, other.digest);
  assert.equal(installed.digest, sha256(await readFile(rig.images[0])));
  const attribution = await attributeCapture(shaped(normalEvents(observed, installed.digest, 4, 16)), catalog.view());
  const leaf = attribution.phases[0].leaves.find(item => item.name === 'rig_fuse');
  assert.equal(leaf.example.frames[0].pc, observed.fuse);
  assert.equal(leaf.example.frames[0].image, installed.digest);
  assert.equal(leaf.example.frames[1].symbol, 'rig_cycle');
  assert.equal(leaf.weight, 4);
  assert.equal(attribution.phases[0].completeStacks, 20);
});
