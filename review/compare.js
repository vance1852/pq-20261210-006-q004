import { requireEvidence } from '../common/contracts.js';

function phaseBlockers(base, candidate) {
  const blockers = [];
  if (base.profile !== candidate.profile) blockers.push('phase-profile-differs');
  if (base.outcome === 'hold') blockers.push('baseline-phase-has-insufficient-evidence');
  if (candidate.outcome === 'hold') blockers.push('candidate-phase-has-insufficient-evidence');
  if (base.observed + base.lost === 0) blockers.push('baseline-phase-empty');
  if (candidate.observed + candidate.lost === 0) blockers.push('candidate-phase-empty');
  return blockers;
}

function weight(watch, key) {
  return BigInt(watch[key]);
}

function deltaBasisPoints(numerator, denominator) {
  const scaled = numerator * 10000n;
  const sign = scaled < 0n ? -1n : 1n;
  const absolute = scaled * sign;
  const whole = absolute / denominator;
  const remainder = absolute % denominator;
  const twice = remainder * 2n;
  const roundUp = twice > denominator || (twice === denominator && sign > 0n);
  return Number(sign * (whole + (roundUp ? 1n : 0n)));
}

function compareWatch(base, candidate, baseTotal, candidateTotal) {
  const limits = { symbol: base.symbol, maxIncreaseBp: base.maxIncreaseBp };
  if (base.minimumWeight === null || candidate.minimumWeight === null) {
    return { ...limits, outcome: 'inconclusive', reason: 'ambiguous-function' };
  }
  if (!base.candidates.length && !candidate.candidates.length) {
    return { ...limits, outcome: 'inconclusive', reason: 'function-unobserved-in-both-runs' };
  }
  const baseWeight = BigInt(baseTotal);
  const candidateWeight = BigInt(candidateTotal);
  const denominator = baseWeight * candidateWeight;
  const lower = weight(candidate, 'minimumWeight') * baseWeight - weight(base, 'maximumWeight') * candidateWeight;
  const upper = weight(candidate, 'maximumWeight') * baseWeight - weight(base, 'minimumWeight') * candidateWeight;
  const limit = BigInt(base.maxIncreaseBp) * denominator;
  const outcome = lower * 10000n > limit ? 'regression' : upper * 10000n <= limit ? 'within-limit' : 'inconclusive';
  return {
    ...limits,
    minimumDeltaBp: deltaBasisPoints(lower, denominator),
    maximumDeltaBp: deltaBasisPoints(upper, denominator),
    outcome,
  };
}

function phaseComparison(base, candidate) {
  const blockers = phaseBlockers(base, candidate);
  if (blockers.length) {
    return { phase: base.id, outcome: 'inconclusive', blockers, watch: [] };
  }
  const baseTotal = base.observed + base.lost;
  const candidateTotal = candidate.observed + candidate.lost;
  const candidateWatch = new Map(candidate.watch.map(watch => [watch.symbol, watch]));
  requireEvidence(base.watch.length === candidateWatch.size &&
    base.watch.every(watch => candidateWatch.get(watch.symbol)?.maxIncreaseBp === watch.maxIncreaseBp),
  'EVIDENCE_INTEGRITY', `watch policy disagrees within comparable phase ${base.id}`);
  const watch = base.watch.map(item => compareWatch(item, candidateWatch.get(item.symbol), baseTotal, candidateTotal));
  if (!watch.length) blockers.push('no-shared-watch-contract');
  const outcome = watch.some(item => item.outcome === 'regression') ? 'regression' :
    blockers.length || watch.some(item => item.outcome === 'inconclusive') ? 'inconclusive' : 'within-limit';
  return { phase: base.id, outcome, blockers, watch };
}

export function compareReleases(base, candidate) {
  const blockers = [];
  if (base.header.run === candidate.header.run) blockers.push('same-run');
  if (base.header.release === candidate.header.release) blockers.push('same-release');
  if (base.policyDigest !== candidate.policyDigest) blockers.push('different-review-policy');
  for (const key of ['rig', 'workload', 'arch', 'pageSize', 'periodNs']) {
    if (base.header[key] !== candidate.header[key]) blockers.push(`different-${key}`);
  }
  const basePhases = base.qualification.phases;
  const candidatePhases = candidate.qualification.phases;
  const sameSchedule = basePhases.length === candidatePhases.length &&
    basePhases.every((phase, index) => phase.id === candidatePhases[index].id);
  if (!sameSchedule) blockers.push('different-phase-order');
  const releases = { baseline: base.header.release, candidate: candidate.header.release };
  if (blockers.length) return { releases, outcome: 'incomparable', blockers, phases: [] };
  const phases = basePhases.map((phase, index) => phaseComparison(phase, candidatePhases[index]));
  const outcome = phases.some(phase => phase.outcome === 'regression') ? 'regression' :
    phases.some(phase => phase.outcome === 'inconclusive') ? 'inconclusive' : 'within-limit';
  return { releases, outcome, blockers, phases };
}
