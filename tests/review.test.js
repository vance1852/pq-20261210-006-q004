import assert from 'node:assert/strict';
import test from 'node:test';
import { compareReleases } from '../review/compare.js';
import { qualify, readPolicy } from '../review/qualification.js';
import { makeHeader, makePolicy } from '../samples/rig.js';

const watched = 'rig_fuse';
const defaultPolicy = makePolicy();
const target = (weight, image = 'a'.repeat(64), start = '0x4010') => ({ name: watched, image, start, weight });

function phase({
  profile = 'rig-standard', observed = 20, lost = 0, resolved = observed,
  completeStacks = resolved, leaves = [target(3)],
} = {}) {
  return {
    id: 'stabilize', profile, observed, lost, resolved, completeStacks, leaves,
    gaps: lost > 0 ? 1 : 0, firstGap: lost > 0 ? 4 : null, unresolvedLeaves: [], partialCallers: [],
  };
}

function trial(run, release, row, policy = defaultPolicy, settings = {}) {
  return {
    header: { ...makeHeader(run, release), ...settings },
    policyDigest: 'pinned-policy-a',
    qualification: qualify({ phases: [row] }, policy),
  };
}

test('quality thresholds apply to their own denominators and withhold approval when evidence fails', () => {
  const policy = makePolicy({ minObserved: 100, maxLostBp: 500, maxUnknownBp: 300, minCompleteStackBp: 9000 });
  const tested = phase({ observed: 40, lost: 10, resolved: 35, completeStacks: 30, leaves: [target(25)] });
  const report = qualify({ phases: [tested] }, policy);
  assert.equal(report.outcome, 'hold');
  assert.deepEqual(report.phases[0].rates, { lostBp: 2000, unknownLeafBp: 1250, completeStackBp: 7500 });
  assert.deepEqual(report.phases[0].reasons, [
    'insufficient-samples', 'loss-over-limit', 'unknown-leaves-over-limit', 'incomplete-stacks',
    'watched-function-over-limit',
  ]);
  assert.equal(report.phases[0].watch[0].outcome, 'exceeds-limit');
});

test('conservative upper share withholds a decision on unresolved sample or gap weight', () => {
  const policy = makePolicy({ maxLostBp: 1000, maxUnknownBp: 2000, minCompleteStackBp: 0 });
  const tested = phase({ observed: 18, lost: 2, resolved: 15, leaves: [target(7)] });
  const report = qualify({ phases: [tested] }, policy);
  const watch = report.phases[0].watch[0];
  assert.equal(watch.minimumWeight, 7);
  assert.equal(watch.maximumWeight, 12);
  assert.equal(watch.minimumShareBp, 3500);
  assert.equal(watch.maximumShareBp, 6000);
  assert.equal(watch.outcome, 'uncertain');
  assert.equal(report.outcome, 'hold');
  assert.deepEqual(report.phases[0].reasons, ['watched-function-unsettled']);
});

test('a threshold printed as equal can be exceeded in exact arithmetic', () => {
  const policy = makePolicy({ maxUnknownBp: 10000, watch: [
    { symbol: watched, maxShareBp: 3333, maxIncreaseBp: 3333 },
  ] });
  const tested = phase({ observed: 300, leaves: [target(100)] });
  const report = qualify({ phases: [tested] }, policy);
  assert.equal(report.phases[0].watch[0].minimumShareBp, 3333);
  assert.equal(report.phases[0].watch[0].outcome, 'exceeds-limit');
  assert.equal(report.outcome, 'fail');
});

test('duplicate watched names from different builds do not become one unqualified bucket', () => {
  const tested = phase({ leaves: [target(3), target(4, 'b'.repeat(64), '0x5000')] });
  const report = qualify({ phases: [tested] }, defaultPolicy);
  assert.equal(report.outcome, 'hold');
  const watch = report.phases[0].watch[0];
  assert.equal(watch.outcome, 'ambiguous');
  assert.equal(watch.minimumWeight, null);
  assert.equal(watch.maximumShareBp, null);
  assert.deepEqual(watch.candidates.map(candidate => candidate.start), ['0x4010', '0x5000']);
});

test('policy must cover exact phase IDs and schema defects are rejected', () => {
  const policy = readPolicy(Buffer.from(JSON.stringify(defaultPolicy)));
  assert.equal(policy.id, defaultPolicy.id);
  assert.equal(policy.schema, defaultPolicy.schema);
  assert.deepEqual(policy.phases.map(({ phase }) => phase), ['stabilize']);
  const other = { ...phase(), id: 'lift-check' };
  assert.throws(() => qualify({ phases: [other] }, policy), { code: 'INVALID_POLICY', message: /exactly/ });
  const duplicate = { ...policy, phases: [policy.phases[0], policy.phases[0]] };
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(duplicate))), /duplicate phase rule/);
  const broken = makePolicy({ watch: [{ symbol: watched, maxShareBp: 10001, maxIncreaseBp: 0 }] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(broken))), /maxShareBp must be/);
  const repeated = makePolicy({ watch: [...policy.phases[0].watch, ...policy.phases[0].watch] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(repeated))), /duplicate watch/);
});

test('empty phases do not produce fabricated zero-valued denominator rates', () => {
  const tested = phase({ observed: 0, leaves: [] });
  const report = qualify({ phases: [tested] }, defaultPolicy);
  const result = report.phases[0];
  assert.equal(result.watch[0].outcome, 'no-evidence');
  assert.equal(result.watch[0].minimumShareBp, null);
  assert.deepEqual(result.rates, { lostBp: null, unknownLeafBp: null, completeStackBp: null });
  assert.equal(report.outcome, 'hold');
});

test('compatible releases compare normalized shares and accept a proved regression from a failing phase', () => {
  const before = trial('run-a', 'r1', phase({ observed: 50, leaves: [target(5)] }));
  const after = trial('run-b', 'r2', phase({ observed: 20, leaves: [target(10, 'b'.repeat(64))] }));
  const comparison = compareReleases(before, after);
  assert.equal(before.qualification.outcome, 'pass');
  assert.equal(after.qualification.outcome, 'fail');
  assert.equal(comparison.outcome, 'regression');
  assert.deepEqual(comparison.releases, { baseline: 'r1', candidate: 'r2' });
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, 4000);
  assert.equal(comparison.phases[0].watch[0].maximumDeltaBp, 4000);
});

test('different policy bytes or rig setup may not produce a comparative recommendation', () => {
  const before = trial('run-a', 'r1', phase());
  const after = trial('run-b', 'r2', phase(), defaultPolicy, { rig: 'ground-b', periodNs: 250000 });
  after.policyDigest = 'pinned-policy-b';
  const comparison = compareReleases(before, after);
  assert.equal(comparison.outcome, 'incomparable');
  assert.deepEqual(comparison.blockers, ['different-review-policy', 'different-rig', 'different-periodNs']);
  assert.deepEqual(comparison.phases, []);
  const profileOnly = trial('run-b', 'r2', phase({ profile: 'warm' }));
  assert.deepEqual(compareReleases(before, profileOnly).phases[0].blockers, ['phase-profile-differs']);
});

test('delta confidence accounts for independent missing weight in both captures', () => {
  const policy = makePolicy({ maxLostBp: 2000, maxUnknownBp: 2000, minCompleteStackBp: 0,
    watch: [{ symbol: watched, maxShareBp: 10000, maxIncreaseBp: 1000 }],
  });
  const before = trial('run-a', 'r1', phase({ observed: 20, resolved: 18, leaves: [target(5)] }), policy);
  const after = trial('run-b', 'r2', phase({ observed: 18, lost: 2, resolved: 18, leaves: [target(7)] }), policy);
  const comparison = compareReleases(before, after);
  assert.equal(comparison.outcome, 'inconclusive');
  assert.equal(comparison.phases[0].watch[0].minimumDeltaBp, 0);
  assert.equal(comparison.phases[0].watch[0].maximumDeltaBp, 2000);
  const unobserved = trial('run-c', 'r3', phase({ leaves: [] }), policy);
  const stillUnobserved = trial('run-d', 'r4', phase({ leaves: [] }), policy);
  assert.equal(compareReleases(unobserved, stillUnobserved).phases[0].watch[0].reason,
    'function-unobserved-in-both-runs');
});
