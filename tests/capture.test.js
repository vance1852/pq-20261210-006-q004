import assert from 'node:assert/strict';
import test from 'node:test';
import { MappingEpochs } from '../capture/epochs.js';
import { readCapture } from '../capture/protocol.js';
import { frame, makeCapture, makeHeader, sample } from '../samples/rig.js';
import { logicalMap } from '../samples/synthetic-elf.js';

const image = '1'.repeat(64);
const map = logicalMap(image);
const begin = { kind: 'begin', phase: 'stabilize' };
const end = { kind: 'end', phase: 'stabilize' };
const head = makeHeader('capture-check', 'v1');
const rows = events => events.map(({ phase, kind }) => [kind, phase]);

function encode(events, header = head) {
  return makeCapture(header, events);
}

function parsed(bytes) {
  const capture = readCapture(bytes);
  return [...capture.events];
}

function change(bytes, mutate) {
  const records = bytes.toString().trimEnd().split('\n').map(line => JSON.parse(line));
  mutate(records);
  return Buffer.from(records.map(row => JSON.stringify(row)).join('\n') + '\n');
}

test('seal totals follow weight and gaps inherit the current phase', () => {
  const data = parsed(encode([
    { kind: 'snapshot', mappings: [map] },
    { kind: 'gap', lostSamples: 0 },
    begin,
    sample('0x60000010', 31, ['0x60000031']),
    { kind: 'gap', lostSamples: 7 },
    end,
  ]));
  assert.deepEqual(rows(data), [
    ['snapshot', null], ['gap', null], ['begin', 'stabilize'], ['sample', 'stabilize'],
    ['gap', 'stabilize'], ['end', 'stabilize'], ['seal', null],
  ]);
  assert.deepEqual(data[3].frames, [{ pc: 0x60000010n, role: 'pc' }, { pc: 0x60000031n, role: 'return' }]);
  assert.equal(data.at(-1).samples, 31);
  assert.equal(data.at(-1).lostSamples, 7);
  assert.equal(data[0].mappings[0].offset, 0x1000n);
});

test('does not accept gaps in the event sequence or records beyond a seal', () => {
  const bytes = encode([begin, sample('0x11', 2), end]);
  const missing = change(bytes, records => records.splice(2, 1));
  const duplicate = change(bytes, records => { records[2].seq = 1; });
  const later = change(bytes, records => records.push({ kind: 'gap', seq: 5, lostSamples: 0 }));
  assert.throws(() => parsed(missing), { code: 'CAPTURE_SEQUENCE', message: /line 3.*expected sequence 2/ });
  assert.throws(() => parsed(duplicate), { code: 'CAPTURE_SEQUENCE', message: /got 1/ });
  assert.throws(() => parsed(later), { code: 'CAPTURE_SEQUENCE', message: /after the seal/ });
});

test('rejects a cut-off, missing or miscounted seal', () => {
  const bytes = encode([begin, sample('0x11', 5), { kind: 'gap', lostSamples: 2 }, end]);
  const cut = bytes.subarray(0, bytes.length - 1);
  const absent = change(bytes, records => records.pop());
  const badCount = change(bytes, records => { records.at(-1).samples = 4; });
  const badLoss = change(bytes, records => { records.at(-1).lostSamples = 9; });
  assert.throws(() => parsed(cut), { code: 'UNSEALED_CAPTURE', message: /newline/ });
  assert.throws(() => parsed(absent), { code: 'UNSEALED_CAPTURE', message: /missing its seal/ });
  for (const probe of [badCount, badLoss]) assert.throws(() => parsed(probe), { code: 'CAPTURE_TOTAL' });
});

test('workload phase order comes from the header and phase close is mandatory', () => {
  const header = makeHeader('capture-check', 'v1', [
    { id: 'spin-up', profile: 'quiet' }, { id: 'stabilize', profile: 'normal' },
  ]);
  assert.throws(() => parsed(encode([begin, end], header)), { code: 'CAPTURE_PHASE', message: /spin-up/ });
  assert.throws(() => parsed(encode([sample('0x0', 1), begin, end])), { code: 'CAPTURE_PHASE', message: /outside/ });
  assert.throws(() => parsed(encode([begin, { kind: 'end', phase: 'spin-up' }])),
    { code: 'CAPTURE_PHASE', message: /closing the wrong phase/ });
  assert.throws(() => parsed(encode([begin, sample('0x10', 1)])), { code: 'CAPTURE_PHASE', message: /seal before/ });
  assert.throws(() => parsed(encode([{ kind: 'gap', lostSamples: 1 }, begin, end])),
    { code: 'CAPTURE_PHASE', message: /weighted loss/ });
});

test('phase declarations and frame structure reject conflicting metadata', () => {
  const duplicate = { ...head, phases: [...head.phases, ...head.phases] };
  const badRole = { kind: 'sample', frames: [frame('0x10', 'return')], weight: 1 };
  const badStack = { kind: 'sample', frames: Array(17).fill(frame('0x10')), weight: 1 };
  const fractional = sample('0x10', 1.25);
  assert.throws(() => parsed(encode([begin, end], duplicate)), /duplicate phase/);
  assert.throws(() => parsed(encode([begin, badRole, end])), /start with the sampled PC/);
  assert.throws(() => parsed(encode([begin, badStack, end])), /frames must contain/);
  assert.throws(() => parsed(encode([begin, fractional, end])), /integer/);
});

test('strict mapping fields preserve alignment, digest and address range', () => {
  for (const [field, value, message] of [
    ['offset', '0x10', /page-aligned/],
    ['start', map.end, /nonempty/],
    ['end', '0x10000000000000000', /hexadecimal/],
    ['start', '0x060000000', /leading zeros/],
    ['image', 'not-a-digest', /SHA-256/],
    ['id', '../another-case', /identifier/],
  ]) {
    const events = [{ kind: 'map', mapping: { ...map, [field]: value } }, begin, end];
    assert.throws(() => parsed(encode(events)), { code: 'INVALID_INPUT', message });
  }
  const extra = [{ kind: 'map', mapping: { ...map, path: '/a/current-name.so' } }, begin, end];
  assert.throws(() => parsed(encode(extra)), /unexpected fields \[path\]/);
});

test('stream record limits and UTF-8 failures are explicit', () => {
  const valid = encode([begin, end]);
  const large = Buffer.concat([valid, Buffer.from('x'.repeat(66000) + '\n')]);
  const badText = Buffer.concat([valid, Buffer.from([0xc0, 0x80, 10])]);
  assert.throws(() => parsed(large), { code: 'INPUT_LIMIT', message: /line limit/ });
  assert.throws(() => parsed(badText), { code: 'INVALID_INPUT', message: /UTF-8/ });
  assert.throws(() => parsed(Buffer.concat([valid, Buffer.from('\n')])), { code: 'INPUT_LIMIT', message: /empty/ });
});

test('inventory ranges are half-open, allowing adjacent executable mappings', () => {
  const second = logicalMap('2'.repeat(64), 0x60001000n, 'aux');
  const events = parsed(encode([{ kind: 'snapshot', mappings: [second, map] }, begin, end]));
  const epochs = new MappingEpochs();
  epochs.accept(events[0]);
  assert.equal(epochs.locate(0x60000fffn).mapping.id, 'main');
  assert.equal(epochs.locate(0x60001000n).mapping.id, 'aux');
  assert.equal(epochs.locate(0x60002000n).reason, 'unmapped');
  assert.deepEqual(epochs.checkpoint().mappings.map(item => item.id), ['main', 'aux']);
  assert.equal(epochs.checkpoint().complete, true);
  assert.equal(epochs.checkpoint().mappings[0].installedAt, 1);
});

test('overlap and duplicates fail without mutating a complete inventory', () => {
  const events = parsed(encode([
    { kind: 'snapshot', mappings: [map] },
    { kind: 'snapshot', mappings: [map, logicalMap(image, 0x60000000n, 'same-page')] },
    { kind: 'map', mapping: logicalMap(image, 0x60001000n) },
    { kind: 'unmap', id: 'never-opened' },
    begin, end,
  ]));
  const epochs = new MappingEpochs();
  epochs.accept(events[0]);
  const before = epochs.checkpoint();
  assert.throws(() => epochs.accept(events[1]), { code: 'MAPPING_CONFLICT', message: /overlaps/ });
  assert.throws(() => epochs.accept(events[2]), { code: 'MAPPING_CONFLICT', message: /repeats/ });
  assert.throws(() => epochs.accept(events[3]), { code: 'MAPPING_CONFLICT', message: /unknown mapping/ });
  assert.deepEqual(epochs.checkpoint(), before);
});

test('gap eliminates prior mappings, explicit loads can recover a range before the next snapshot', () => {
  const next = logicalMap('2'.repeat(64), 0x60000000n);
  const events = parsed(encode([
    { kind: 'snapshot', mappings: [map] },
    begin,
    { kind: 'gap', lostSamples: 2 },
    { kind: 'unmap', id: 'obsolete' },
    { kind: 'map', mapping: next },
    { kind: 'snapshot', mappings: [] },
    end,
  ]));
  const epochs = new MappingEpochs();
  assert.equal(epochs.locate(0x60000010n).reason, 'no-inventory');
  events.slice(0, 3).forEach(event => epochs.accept(event));
  assert.deepEqual(epochs.locate(0x60000010n), { reason: 'map-gap', snapshotAt: null, gapAt: 3 });
  epochs.accept(events[3]);
  epochs.accept(events[4]);
  assert.equal(epochs.locate(0x60000010n).mapping.image, next.image);
  assert.equal(epochs.locate(0x60000010n).mapping.installedAt, 5);
  assert.equal(epochs.locate(0x60001010n).reason, 'map-gap');
  epochs.accept(events[5]);
  assert.deepEqual(epochs.locate(0x60000010n), { reason: 'unmapped', snapshotAt: 6, gapAt: 3 });
});
