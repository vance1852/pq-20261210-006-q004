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

function assessmentMaps(phase) {
  const reviewed = new Map((phase.operationReview?.operations ?? [])
    .map(item => [item.operation, item]));
  const assessed = new Map((phase.operationAssessment ?? [])
    .map(item => [item.operation, item]));
  return { reviewed, assessed };
}

function operationSide(assessed, reviewed) {
  const entry = assessed.get(reviewed.operation);
  return {
    confirmedWeight: reviewed.confirmedWeight,
    maximumWeight: reviewed.maximumWeight,
    minimumShareBp: entry?.minimumShareBp ?? null,
    maximumShareBp: entry?.maximumShareBp ?? null,
    definitionScope: reviewed.definitionScope,
    contributions: reviewed.contributions,
  };
}

function missingSide(phase, operation, reviewPresent) {
  const assessed = phase.operationAssessment.find(item => item.operation === operation);
  if (!reviewPresent) {
    return {
      confirmedWeight: null,
      maximumWeight: null,
      minimumShareBp: null,
      maximumShareBp: null,
      definitionScope: [],
      contributions: [],
      reason: 'no-operations-evidence',
    };
  }
  return {
    confirmedWeight: 0,
    maximumWeight: assessed?.maximumWeight ?? null,
    minimumShareBp: assessed?.minimumShareBp ?? null,
    maximumShareBp: assessed?.maximumShareBp ?? null,
    definitionScope: [],
    contributions: [],
    reason: 'operation-undefined-in-catalog',
  };
}
function compareOneOperation(operation, basePhase, candidatePhase, baseMaps, candidateMaps,
  baseTotal, candidateTotal) {
  const baseContract = baseMaps.assessed.get(operation);
  const candidateContract = candidateMaps.assessed.get(operation);
  const baseReview = baseMaps.reviewed.get(operation);
  const candidateReview = candidateMaps.reviewed.get(operation);
  const record = { operation };
  if (baseContract?.maxIncreaseBp !== candidateContract?.maxIncreaseBp) {
    requireEvidence(baseContract === undefined || candidateContract === undefined,
      'EVIDENCE_INTEGRITY', `operation budget disagrees within comparable phase ${basePhase.id}`);
  }
  record.maxIncreaseBp = baseContract?.maxIncreaseBp ?? candidateContract?.maxIncreaseBp ?? null;
  const baseline = baseReview
    ? operationSide(baseMaps.assessed, baseReview)
    : missingSide(basePhase, operation, basePhase.operationReview != null);
  const candidate = candidateReview
    ? operationSide(candidateMaps.assessed, candidateReview)
    : missingSide(candidatePhase, operation, candidatePhase.operationReview != null);
  record.baseline = baseline;
  record.candidate = candidate;
  if (baseline.confirmedWeight === null || candidate.confirmedWeight === null) {
    record.outcome = 'inconclusive';
    record.reason = baseline.reason ?? candidate.reason;
    return record;
  }
  if (baseline.reason === 'operation-undefined-in-catalog' ||
    candidate.reason === 'operation-undefined-in-catalog') {
    record.outcome = 'inconclusive';
    record.reason = 'operation-undefined-in-catalog';
    return record;
  }
  if (!baseline.contributions.length && !candidate.contributions.length) {
    record.outcome = 'inconclusive';
    record.reason = 'operation-unobserved-in-both-runs';
    return record;
  }
  const baseWeight = BigInt(baseTotal);
  const candidateWeight = BigInt(candidateTotal);
  const denominator = baseWeight * candidateWeight;
  const lower = BigInt(candidate.confirmedWeight) * baseWeight -
    BigInt(baseline.maximumWeight) * candidateWeight;
  const upper = BigInt(candidate.maximumWeight) * baseWeight -
    BigInt(baseline.confirmedWeight) * candidateWeight;
  record.minimumDeltaBp = deltaBasisPoints(lower, denominator);
  record.maximumDeltaBp = deltaBasisPoints(upper, denominator);
  if (record.maxIncreaseBp === null) {
    record.outcome = 'inconclusive';
    record.reason = 'no-shared-operation-budget';
    return record;
  }
  const limit = BigInt(record.maxIncreaseBp) * denominator;
  record.outcome = lower * 10000n > limit ? 'regression' :
    upper * 10000n <= limit ? 'within-limit' : 'inconclusive';
  if (record.outcome === 'inconclusive') record.reason = 'delta-spans-limit';
  return record;
}

function compareOperations(base, candidate, baseTotal, candidateTotal) {
  const blockers = [];
  const baseMaps = assessmentMaps(base);
  const candidateMaps = assessmentMaps(candidate);
  const basePresent = base.operationReview != null;
  const candidatePresent = candidate.operationReview != null;
  if (!basePresent && !candidatePresent) {
    return { blockers: [], outcome: 'no-operation-evidence', comparisons: [], unassigned: null };
  }
  if (!basePresent) blockers.push('baseline-has-no-operations-catalog');
  if (!candidatePresent) blockers.push('candidate-has-no-operations-catalog');
  const names = new Set([
    ...baseMaps.reviewed.keys(), ...candidateMaps.reviewed.keys(),
    ...baseMaps.assessed.keys(), ...candidateMaps.assessed.keys(),
  ]);
  const comparisons = [...names].sort()
    .map(operation => compareOneOperation(operation, base, candidate, baseMaps, candidateMaps,
      baseTotal, candidateTotal));
  const outcome = comparisons.some(item => item.outcome === 'regression') ? 'regression' :
    blockers.length || comparisons.some(item => item.outcome === 'inconclusive') ? 'inconclusive' :
    'within-limit';
  return {
    blockers,
    outcome,
    comparisons,
    unassigned: {
      baseline: base.operationReview
        ? { weight: base.operationReview.unassignedWeight, functions: base.operationReview.unassigned }
        : null,
      candidate: candidate.operationReview
        ? { weight: candidate.operationReview.unassignedWeight, functions: candidate.operationReview.unassigned }
        : null,
    },
  };
}

function phaseComparison(base, candidate) {
  const blockers = phaseBlockers(base, candidate);
  if (blockers.length) {
    return { phase: base.id, outcome: 'inconclusive', blockers, watch: [], operations: null };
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
  const operations = compareOperations(base, candidate, baseTotal, candidateTotal);
  return { phase: base.id, outcome, blockers, watch, operations };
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
  if (blockers.length) return { releases, outcome: 'incomparable', blockers, phases: [], operationsOutcome: null };
  const phases = basePhases.map((phase, index) => phaseComparison(phase, candidatePhases[index]));
  const outcome = phases.some(phase => phase.outcome === 'regression') ? 'regression' :
    phases.some(phase => phase.outcome === 'inconclusive') ? 'inconclusive' : 'within-limit';
  const operationPhases = phases.map(phase => phase.operations).filter(Boolean);
  const operationsOutcome = operationPhases.every(section => section.outcome === 'no-operation-evidence')
    ? 'no-operation-evidence'
    : operationPhases.some(section => section.outcome === 'regression') ? 'regression'
      : operationPhases.some(section => section.outcome === 'inconclusive') ? 'inconclusive'
        : 'within-limit';
  return { releases, outcome, blockers, phases, operationsOutcome };
}
