import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../common/contracts.js';
import { makeCapture, makeHeader, makePolicy, normalEvents, prepareRig } from './rig.js';

const directory = await mkdtemp(join(tmpdir(), 'airbench-acceptance-'));
try {
  const rig = prepareRig(directory);
  const cli = fileURLToPath(new URL('../bin/airbench.js', import.meta.url));
  const vault = join(directory, 'vault');
  const call = (...args) => JSON.parse(execFileSync(process.execPath, [cli, '--vault', vault, ...args],
    { encoding: 'utf8', timeout: 5000 }));
  const registration = call('register', rig.images[0]);
  assert.equal(registration.arch, 'x86_64');
  const afterDigest = sha256(await readFile(rig.images[1]));
  const base = rig.observe(rig.images[0]);
  const after = rig.observe(rig.images[1]);
  assert.notEqual(base.reading, after.reading);
  const baseline = join(directory, 'baseline.ndjson');
  const candidate = join(directory, 'candidate.ndjson');
  const policy = join(directory, 'policy.json');
  await writeFile(baseline, makeCapture(makeHeader('run-base', 'v1'), normalEvents(base, registration.digest, 3, 17)));
  await writeFile(candidate, makeCapture(makeHeader('run-candidate', 'v2'), normalEvents(after, afterDigest, 12, 8)));
  await writeFile(policy, JSON.stringify(makePolicy()));
  const baseReview = call('commit', 'base', '0', baseline, policy);
  const firstReview = call('commit', 'candidate', '0', candidate, policy);
  assert.equal(baseReview.outcome, 'pass');
  assert.equal(firstReview.outcome, 'hold');
  assert.equal(firstReview.sources[0].available, false);
  const later = call('register', rig.images[1]);
  assert.equal(later.digest, afterDigest);
  assert.notEqual(later.buildId, registration.buildId);
  const previous = call('replay', 'candidate', '1');
  assert.equal(previous.outcome, 'hold');
  const correction = call('commit', 'candidate', '1', candidate, policy);
  assert.equal(correction.outcome, 'fail');
  assert.equal(correction.revision, 2);
  const replay = call('replay', 'candidate', '2');
  assert.equal(replay.receipt, correction.receipt);
  const comparison = call('compare', 'base', '1', 'candidate', '2');
  assert.equal(comparison.outcome, 'regression');
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, 4500);
  const inspection = call('inspect', 'candidate', '2');
  const leaf = inspection.report.qualification.phases[0].leaves.find(item => item.name === 'rig_fuse');
  assert.equal(leaf.example.frames[0].pc, after.fuse);
  assert.equal(leaf.example.frames[1].symbol, 'rig_cycle');
  assert.equal(leaf.example.frames[0].symbolOffset, '0x0');
  const history = call('history', 'candidate').records;
  assert.equal(history[1].parent, history[0].digest);
  console.log(JSON.stringify({
    nativeBuilds: [registration.buildId, later.buildId],
    outcomes: [baseReview.outcome, firstReview.outcome, correction.outcome],
    baselineObserved: baseReview.phases[0].observed,
    candidateObserved: correction.phases[0].observed,
    replayRevisions: [previous.revision, replay.revision],
    watchedDeltaBp: comparison.phases[0].watch[0].minimumDeltaBp,
    comparison: comparison.outcome,
    historicalAbsencePreserved: !previous.sources[0].available,
    sampleEvidence: leaf.example.frames.map(item => ({ symbol: item.symbol, role: item.role, virtual: item.virtual })),
  }, null, 2));
} finally {
  await rm(directory, { recursive: true, force: true });
}
