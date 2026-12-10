import {
  decode, fields, identifier, integer, orderedText, parseJson, rateBasisPoints,
  requireEvidence, textField,
} from '../common/contracts.js';

export const POLICY_LIMIT = 64 * 1024;
const MAX_WATCHED = 16;
const MAX_WEIGHT = 500000000;
const BASIS = 10000;

function basisPoints(value, label) {
  return integer(value, label, 0, BASIS);
}

export function readPolicy(bytes) {
  const policy = parseJson(decode(bytes, 'review policy'), 'review policy');
  fields(policy, ['schema', 'id', 'phases'], 'review policy');
  requireEvidence(policy.schema === 1, 'INVALID_POLICY', 'unsupported policy schema');
  identifier(policy.id, 'review policy id');
  requireEvidence(Array.isArray(policy.phases) && policy.phases.length > 0 && policy.phases.length <= 32,
    'INVALID_POLICY', 'policy requires one to 32 phase rules');
  const ids = new Set();
  for (const rule of policy.phases) {
    fields(rule, ['phase', 'minObserved', 'maxLostBp', 'maxUnknownBp', 'minCompleteStackBp', 'watch'],
      'phase rule');
    identifier(rule.phase, 'phase rule id');
    requireEvidence(!ids.has(rule.phase), 'INVALID_POLICY', `duplicate phase rule ${rule.phase}`);
    ids.add(rule.phase);
    integer(rule.minObserved, 'minObserved', 1, MAX_WEIGHT);
    basisPoints(rule.maxLostBp, 'maxLostBp');
    basisPoints(rule.maxUnknownBp, 'maxUnknownBp');
    basisPoints(rule.minCompleteStackBp, 'minCompleteStackBp');
    requireEvidence(Array.isArray(rule.watch) && rule.watch.length <= MAX_WATCHED,
      'INVALID_POLICY', `at most ${MAX_WATCHED} watched functions are allowed in a phase`);
    const names = new Set();
    for (const contract of rule.watch) {
      fields(contract, ['symbol', 'maxShareBp', 'maxIncreaseBp'], 'watched function');
      textField(contract.symbol, 'watched symbol', 512);
      requireEvidence(!names.has(contract.symbol), 'INVALID_POLICY', `duplicate watch ${contract.symbol}`);
      names.add(contract.symbol);
      basisPoints(contract.maxShareBp, 'maxShareBp');
      basisPoints(contract.maxIncreaseBp, 'maxIncreaseBp');
    }
  }
  return policy;
}

function above(numerator, denominator, cap) {
  return denominator > 0 && numerator * BASIS > denominator * cap;
}

function below(numerator, denominator, floor) {
  return denominator > 0 && numerator * BASIS < denominator * floor;
}

function assessWatch(watch, phase) {
  const matches = phase.leaves.filter(leaf => leaf.name === watch.symbol);
  const candidates = matches.map(({ image, start, weight }) => ({ image, start, weight }));
  const unknown = phase.observed - phase.resolved + phase.lost;
  const total = phase.observed + phase.lost;
  const unambiguous = matches.length <= 1;
  const weight = unambiguous ? matches[0]?.weight ?? 0 : null;
  const ceiling = unambiguous ? weight + unknown : null;
  let outcome = 'within-limit';
  if (!unambiguous) outcome = 'ambiguous';
  else if (!total) outcome = 'no-evidence';
  else if (above(weight, total, watch.maxShareBp)) outcome = 'exceeds-limit';
  else if (above(ceiling, total, watch.maxShareBp)) outcome = 'uncertain';
  return {
    symbol: watch.symbol,
    maxShareBp: watch.maxShareBp,
    maxIncreaseBp: watch.maxIncreaseBp,
    candidates,
    minimumWeight: weight,
    maximumWeight: ceiling,
    minimumShareBp: weight === null ? null : rateBasisPoints(weight, total),
    maximumShareBp: ceiling === null ? null : rateBasisPoints(ceiling, total),
    outcome,
  };
}

function evaluatePhase(phase, rule) {
  const { observed, lost, resolved, completeStacks } = phase;
  const total = observed + lost;
  const unknown = observed - resolved;
  const reasons = [];
  if (observed < rule.minObserved) reasons.push('insufficient-samples');
  if (above(lost, total, rule.maxLostBp)) reasons.push('loss-over-limit');
  if (above(unknown, observed, rule.maxUnknownBp)) reasons.push('unknown-leaves-over-limit');
  if (below(completeStacks, observed, rule.minCompleteStackBp)) reasons.push('incomplete-stacks');
  const watch = rule.watch.map(contract => assessWatch(contract, phase));
  const canJudge = reasons.length === 0;
  const violation = watch.some(item => item.outcome === 'exceeds-limit');
  const uncertain = watch.some(item => ['ambiguous', 'uncertain', 'no-evidence'].includes(item.outcome));
  if (violation) reasons.push('watched-function-over-limit');
  if (uncertain) reasons.push('watched-function-unsettled');
  let outcome = 'pass';
  if (!canJudge) outcome = 'hold';
  else if (violation) outcome = 'fail';
  else if (uncertain) outcome = 'hold';
  return {
    ...phase,
    outcome,
    reasons,
    rates: {
      lostBp: rateBasisPoints(lost, total),
      unknownLeafBp: rateBasisPoints(unknown, observed),
      completeStackBp: rateBasisPoints(completeStacks, observed),
    },
    watch: watch.sort((a, b) => orderedText(a.symbol, b.symbol)),
  };
}

export function qualify(attribution, policy) {
  const rules = new Map(policy.phases.map(rule => [rule.phase, rule]));
  requireEvidence(attribution.phases.length === rules.size &&
    attribution.phases.every(phase => rules.has(phase.id)), 'INVALID_POLICY',
  'policy must cover exactly the capture phases');
  const phases = attribution.phases.map(phase => evaluatePhase(phase, rules.get(phase.id)));
  const outcome = phases.some(phase => phase.outcome === 'hold') ? 'hold' :
    phases.some(phase => phase.outcome === 'fail') ? 'fail' : 'pass';
  return {
    policy: policy.id,
    outcome,
    phases,
  };
}
