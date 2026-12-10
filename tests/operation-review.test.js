import assert from 'node:assert/strict';
import test from 'node:test';
import { compareReleases } from '../review/compare.js';
import { qualify, readPolicy } from '../review/qualification.js';
import { makeHeader, makePolicy } from '../samples/rig.js';

const watched = 'rig_fuse';
const image = 'a'.repeat(64);

function operationReview(overrides = {}) {
  return {
    confirmedWeight: 0,
    unassignedWeight: 0,
    unknownWeight: 0,
    operations: [],
    unassigned: [],
    ...overrides,
  };
}

function operation(name, confirmedWeight, unknownWeight, scope = [{ image, start: '0x4010', end: '0x4020' }],
  contributions = []) {
  return {
    operation: name,
    confirmedWeight,
    maximumWeight: confirmedWeight + unknownWeight,
    definitionScope: scope,
    contributions: contributions.length ? contributions : [{
      image, rangeStart: '0x4010', rangeEnd: '0x4020',
      function: 'shared_nav_status', symbolStart: '0x4010', symbolEnd: '0x4030',
      weight: confirmedWeight, example: { seq: 2, pc: '0x60000010', virtual: '0x4010' },
    }],
  };
}

function phase({
  profile = 'rig-standard', observed = 20, lost = 0, resolved = observed,
  completeStacks = resolved, leaves = [{ name: watched, image, start: '0x9000', weight: 1 }],
  review = null,
} = {}) {
  return {
    id: 'stabilize', profile, observed, lost, resolved, completeStacks, leaves,
    gaps: 0, firstGap: null, unresolvedLeaves: [], partialCallers: [],
    operationReview: review,
  };
}

function trial(run, release, row, policy) {
  return {
    header: { ...makeHeader(run, release) },
    policyDigest: 'pinned-policy-a',
    qualification: qualify({ phases: [row] }, policy),
  };
}

const policy = makePolicy({ watch: [{ symbol: watched, maxShareBp: 4000, maxIncreaseBp: 1500 }],
  operations: [
    { operation: 'nav', maxShareBp: 4000, maxIncreaseBp: 1000 },
    { operation: 'status', maxShareBp: 4000, maxIncreaseBp: 1000 },
  ] });

test('operation budgets are assessed independently and never change the function-based verdict', () => {
  const failingWatch = phase({
    observed: 100, leaves: [{ name: watched, image, start: '0x4010', weight: 50 }],
    review: operationReview({
      confirmedWeight: 10, unknownWeight: 0,
      operations: [operation('nav', 10, 0)],
    }),
  });
  const report = qualify({ phases: [failingWatch] }, policy);
  assert.equal(report.outcome, 'fail');
  assert.equal(report.phases[0].reasons.includes('watched-function-over-limit'), true);
  const nav = report.phases[0].operationAssessment.find(item => item.operation === 'nav');
  assert.equal(nav.outcome, 'within-limit');
  assert.equal(nav.maxShareBp, 4000);
  // status has no confirmed hits but a budget exists
  const status = report.phases[0].operationAssessment.find(item => item.operation === 'status');
  assert.equal(status.outcome, 'unobserved');
  assert.equal(status.confirmedWeight, 0);
});

test('an operation ceiling crossing its share budget is uncertain, not a function-level hold', () => {
  const row = phase({
    observed: 20, review: operationReview({
      confirmedWeight: 5, unassignedWeight: 10, unknownWeight: 10,
      operations: [operation('nav', 5, 10)],
    }),
  });
  const report = qualify({ phases: [row] }, policy);
  const nav = report.phases[0].operationAssessment.find(item => item.operation === 'nav');
  assert.equal(nav.confirmedWeight, 5);
  assert.equal(nav.maximumWeight, 15);
  assert.equal(nav.outcome, 'uncertain');
  // phase verdict stays pass: operation uncertainty does not feed the function rules
  assert.equal(report.outcome, 'pass');
  assert.deepEqual(report.phases[0].reasons, []);
});

test('policies without operation contracts remain valid and produce empty assessments', () => {
  const legacy = readPolicy(Buffer.from(JSON.stringify(makePolicy())));
  assert.deepEqual(legacy.phases[0].operations, []);
  const row = phase({ review: operationReview({ operations: [operation('nav', 4, 0)] }) });
  const report = qualify({ phases: [row] }, legacy);
  const nav = report.phases[0].operationAssessment[0];
  assert.equal(nav.outcome, 'no-budget');
  assert.equal(nav.maxShareBp, null);
});

test('malformed operation contracts are rejected with the policy schema', () => {
  const duplicate = makePolicy({ operations: [
    { operation: 'nav', maxShareBp: 100, maxIncreaseBp: 100 },
    { operation: 'nav', maxShareBp: 200, maxIncreaseBp: 200 },
  ] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(duplicate))), /duplicate operation budget/);
  const badBp = makePolicy({ operations: [{ operation: 'nav', maxShareBp: 10001, maxIncreaseBp: 0 }] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(badBp))), /must be an integer/);
  const badName = makePolicy({ operations: [{ operation: 'NAV', maxShareBp: 100, maxIncreaseBp: 100 }] });
  assert.throws(() => readPolicy(Buffer.from(JSON.stringify(badName))), /lowercase identifier/);
});

test('operation delta uses confirmed weights and provable ceilings on both sides', () => {
  const before = trial('run-a', 'r1', phase({
    observed: 50, review: operationReview({
      confirmedWeight: 5, unknownWeight: 5, operations: [operation('nav', 5, 5)],
    }),
  }), policy);
  const after = trial('run-b', 'r2', phase({
    observed: 50, review: operationReview({
      confirmedWeight: 20, unknownWeight: 0, operations: [operation('nav', 20, 0)],
    }),
  }), policy);
  const comparison = compareReleases(before, after);
  const nav = comparison.phases[0].operations.comparisons.find(item => item.operation === 'nav');
  // lower delta = 20 - 10 = 10/50 = 2000bp; upper = 20 - 5 = 15/50 = 3000bp
  assert.equal(nav.minimumDeltaBp, 2000);
  assert.equal(nav.maximumDeltaBp, 3000);
  assert.equal(nav.outcome, 'regression');
  assert.equal(comparison.operationsOutcome, 'regression');
  // function-watch verdict remains its own stream
  assert.equal(comparison.outcome, 'within-limit');
});

test('a delta interval spanning the limit is inconclusive rather than a false regression', () => {
  const before = trial('run-a', 'r1', phase({
    observed: 50, review: operationReview({
      confirmedWeight: 5, unknownWeight: 5, operations: [operation('nav', 5, 5)],
    }),
  }), policy);
  const after = trial('run-b', 'r2', phase({
    observed: 50, review: operationReview({
      confirmedWeight: 9, unknownWeight: 2, operations: [operation('nav', 9, 2)],
    }),
  }), policy);
  const nav = compareReleases(before, after).phases[0].operations.comparisons[0];
  assert.equal(nav.outcome, 'inconclusive');
  assert.equal(nav.reason, 'delta-spans-limit');
});

test('an operation defined on only one side is flagged with its missing scope instead of being matched by name', () => {
  const before = trial('run-a', 'r1', phase({
    observed: 50, review: operationReview({
      confirmedWeight: 5, unknownWeight: 0, operations: [operation('nav', 5, 0)],
    }),
  }), policy);
  const after = trial('run-b', 'r2', phase({
    observed: 50,
    review: operationReview({ confirmedWeight: 0, unknownWeight: 0, operations: [] }),
  }), policy);
  const comparison = compareReleases(before, after);
  const nav = comparison.phases[0].operations.comparisons.find(item => item.operation === 'nav');
  assert.equal(nav.outcome, 'inconclusive');
  assert.equal(nav.candidate.reason, 'operation-undefined-in-catalog');
  assert.deepEqual(nav.baseline.definitionScope, [{ image, start: '0x4010', end: '0x4020' }]);
  assert.deepEqual(nav.candidate.definitionScope, []);
});

test('missing catalog on one side blocks the operation stream without touching watch results', () => {
  const before = trial('run-a', 'r1', phase({
    observed: 50, review: operationReview({ operations: [operation('nav', 5, 0)] }),
  }), policy);
  const after = trial('run-b', 'r2', phase({ observed: 50 }), policy);
  const comparison = compareReleases(before, after);
  assert.deepEqual(comparison.phases[0].operations.blockers, ['candidate-has-no-operations-catalog']);
  assert.equal(comparison.phases[0].operations.outcome, 'inconclusive');
  assert.equal(comparison.operationsOutcome, 'inconclusive');
  assert.equal(comparison.phases[0].watch.length, 1);
});

test('unassigned shared functions are exposed per side so a wrong shared-code mapping is locatable', () => {
  const before = trial('run-a', 'r1', phase({
    observed: 50, review: operationReview({
      unassignedWeight: 12, unknownWeight: 12,
      operations: [operation('nav', 5, 12)],
      unassigned: [{
        image, function: 'shared_nav_status', symbolStart: '0x4010', symbolEnd: '0x4030',
        weight: 12, example: { seq: 3, pc: '0x60000020', virtual: '0x4020' },
      }],
    }),
  }), policy);
  const after = trial('run-b', 'r2', phase({
    observed: 50, review: operationReview({ unassignedWeight: 0, unknownWeight: 0, operations: [] }),
  }), policy);
  const section = compareReleases(before, after).phases[0].operations;
  assert.equal(section.unassigned.baseline.weight, 12);
  assert.equal(section.unassigned.baseline.functions[0].function, 'shared_nav_status');
  assert.equal(section.unassigned.candidate.weight, 0);
});
