import { hex, MAX_ADDRESS, orderedText, requireEvidence } from '../common/contracts.js';
import { MappingEpochs } from '../capture/epochs.js';
import { readCapture } from '../capture/protocol.js';
import { OperationIndex, validateOperations } from './operations.js';

const MAX_PHASE_SYMBOLS = 4096;
const MAX_CAPTURE_SYMBOLS = 8192;
const MAX_PHASE_OPERATIONS = 4096;
const MAX_CONTRIBUTION_ROWS = 4096;
const MAX_UNASSIGNED_ROWS = 4096;

function linkAddress(image, mapping, lookup, pageSize) {
  const page = BigInt(pageSize);
  const fileOffset = mapping.offset + lookup - mapping.start;
  if (fileOffset > MAX_ADDRESS) return { reason: 'outside-file-code' };
  const candidates = new Map();
  for (const segment of image.loads) {
    if (segment.offset % page !== segment.address % page ||
      fileOffset < segment.offset || fileOffset >= segment.offset + segment.length) continue;
    const virtual = segment.address + (fileOffset - segment.offset);
    const slide = lookup - virtual;
    if (slide % page !== 0n || (image.type === 'exec' && slide !== 0n)) continue;
    candidates.set(virtual, segment.index);
  }
  if (!candidates.size) return { reason: 'outside-file-code' };
  if (candidates.size > 1) return { reason: 'ambiguous-segment' };
  const [virtual, segment] = candidates.entries().next().value;
  return { virtual, segment, fileOffset };
}

async function resolveFrame(frame, header, epochs, images) {
  const pc = hex(frame.pc);
  const { role } = frame;
  if (role === 'return' && frame.pc === 0n) return { pc, role, reason: 'invalid-return' };
  const lookup = role === 'return' ? frame.pc - 1n : frame.pc;
  const location = epochs.locate(lookup);
  const evidence = { pc, role, lookup: hex(lookup), snapshotAt: location.snapshotAt, gapAt: location.gapAt };
  if (!location.mapping) return { ...evidence, reason: location.reason };
  const { mapping } = location;
  evidence.image = mapping.image;
  evidence.mapping = mapping.id;
  evidence.installedAt = mapping.installedAt;
  const image = await images.lookup(mapping.image);
  if (!image) return { ...evidence, reason: 'image-unavailable' };
  evidence.buildId = image.buildId;
  if (image.arch !== header.arch) return { ...evidence, reason: 'wrong-machine' };
  const link = linkAddress(image, mapping, lookup, header.pageSize);
  if (link.reason) return { ...evidence, reason: link.reason };
  evidence.segment = link.segment;
  evidence.virtual = hex(link.virtual);
  evidence.fileOffset = hex(link.fileOffset);
  const symbol = image.symbolAt(link.virtual);
  if (symbol.reason) return { ...evidence, reason: symbol.reason };
  return {
    ...evidence,
    symbol: symbol.name,
    symbolStart: symbol.start,
    symbolEnd: symbol.end,
    symbolOffset: symbol.offset,
  };
}

export async function resolveFrames(frames, header, epochs, images) {
  const evidence = [];
  for (const frame of frames) evidence.push(await resolveFrame(frame, header, epochs, images));
  return evidence;
}

function collect(map, reason, weight, example) {
  const existing = map.get(reason);
  if (existing) existing.weight += weight;
  else map.set(reason, { reason, weight, example });
}

function breakdown(map) {
  return [...map.values()].sort((a, b) => orderedText(a.reason, b.reason));
}

class OperationReview {
  #index;
  #validRanges;
  #confirmed = new Map();
  #unassigned = new Map();
  #unassignedWeight = 0;
  #distinctOperations = 0;
  #contributionRows = 0;
  #unassignedRows = 0;

  constructor(index, validRanges) {
    this.#index = index;
    this.#validRanges = validRanges;
  }

  #isConfirmed(image, range) {
    return this.#validRanges.has(`${image}/${hex(range.start)}:${hex(range.end)}`);
  }

  #operation(operation) {
    let entry = this.#confirmed.get(operation);
    if (entry) return entry;
    requireEvidence(this.#distinctOperations < MAX_PHASE_OPERATIONS, 'INPUT_LIMIT',
      'phase exceeds the distinct confirmed-operation limit');
    entry = {
      operation,
      confirmedWeight: 0,
      contributions: new Map(),
    };
    this.#confirmed.set(operation, entry);
    this.#distinctOperations += 1;
    return entry;
  }

  #addContribution(entry, leaf, range, weight, event) {
    const key = `${leaf.image}/${range.start.toString()}:${range.end.toString()}`;
    let row = entry.contributions.get(key);
    if (!row) {
      requireEvidence(this.#contributionRows < MAX_CONTRIBUTION_ROWS, 'INPUT_LIMIT',
        'phase exceeds the confirmed operation contribution limit');
      row = {
        image: leaf.image,
        rangeStart: hex(range.start),
        rangeEnd: hex(range.end),
        function: leaf.symbol,
        symbolStart: leaf.symbolStart,
        symbolEnd: leaf.symbolEnd,
        weight: 0,
        example: { seq: event.seq, pc: leaf.pc, virtual: leaf.virtual },
      };
      entry.contributions.set(key, row);
      this.#contributionRows += 1;
    }
    row.weight += weight;
  }

  #addUnassigned(leaf, weight, event) {
    this.#unassignedWeight += weight;
    const key = `${leaf.image}/${leaf.symbolStart}`;
    let row = this.#unassigned.get(key);
    if (!row) {
      requireEvidence(this.#unassignedRows < MAX_UNASSIGNED_ROWS, 'INPUT_LIMIT',
        'phase exceeds the unassigned operation function limit');
      row = {
        image: leaf.image,
        function: leaf.symbol,
        symbolStart: leaf.symbolStart,
        symbolEnd: leaf.symbolEnd,
        weight: 0,
        example: { seq: event.seq, pc: leaf.pc, virtual: leaf.virtual },
      };
      this.#unassigned.set(key, row);
      this.#unassignedRows += 1;
    }
    row.weight += weight;
  }

  // A resolved sample is counted exactly once: a validated confirmed range
  // credits its operation; every other resolved address (including hits on
  // ranges that could not be validated against an ELF) stays in the shared
  // unassigned pool and is never charged wholesale to a single operation.
  addResolvedSample(leaf, weight, event) {
    if (this.#index === null) return;
    const range = this.#index.lookup(leaf.image, BigInt(leaf.virtual));
    if (!range || !this.#isConfirmed(leaf.image, range)) {
      this.#addUnassigned(leaf, weight, event);
      return;
    }
    const entry = this.#operation(range.operation);
    entry.confirmedWeight += weight;
    this.#addContribution(entry, leaf, range, weight, event);
  }

  summarize(observed, lost, resolved, scope) {
    if (this.#index === null) return null;
    const unresolved = observed - resolved;
    const unknownWeight = this.#unassignedWeight + unresolved + lost;
    const operations = [...this.#confirmed.values()]
      .map(entry => ({
        operation: entry.operation,
        confirmedWeight: entry.confirmedWeight,
        maximumWeight: entry.confirmedWeight + unknownWeight,
        contributions: [...entry.contributions.values()].sort((a, b) =>
          b.weight - a.weight || orderedText(a.image, b.image) || orderedText(a.rangeStart, b.rangeStart)),
      }))
      .sort((a, b) => b.confirmedWeight - a.confirmedWeight || orderedText(a.operation, b.operation));
    const scopeByName = new Map(scope.map(item => [item.operation, item.definitionScope]));
    for (const item of operations) item.definitionScope = scopeByName.get(item.operation) ?? [];
    return {
      confirmedWeight: operations.reduce((total, item) => total + item.confirmedWeight, 0),
      unassignedWeight: this.#unassignedWeight,
      unknownWeight,
      operations,
      unassigned: [...this.#unassigned.values()].sort((a, b) =>
        b.weight - a.weight || orderedText(a.function, b.function) || orderedText(a.image, b.image)),
    };
  }
}

class PhaseEvidence {
  #observed = 0;
  #lost = 0;
  #resolved = 0;
  #completeStacks = 0;
  #gaps = 0;
  #firstGap = null;
  #leafReasons = new Map();
  #callerReasons = new Map();
  #symbols = new Map();
  #operationReview;

  constructor(operationIndex, validRanges) {
    this.#operationReview = operationIndex === null
      ? null
      : new OperationReview(operationIndex, validRanges);
  }

  addGap(event) {
    this.#lost += event.lostSamples;
    this.#gaps += 1;
    this.#firstGap ??= event.seq;
  }

  addSample(event, frames) {
    const { weight, seq } = event;
    const leaf = frames[0];
    this.#observed += weight;
    const blocked = frames.findIndex(frame => frame.reason);
    if (blocked === -1) this.#completeStacks += weight;
    if (blocked > 0) {
      const failed = frames[blocked];
      collect(this.#callerReasons, failed.reason, weight, { seq, index: blocked, frame: failed, leaf });
    }
    if (leaf.reason) {
      collect(this.#leafReasons, leaf.reason, weight, { seq, frame: leaf });
      return 0;
    }
    this.#resolved += weight;
    this.#operationReview?.addResolvedSample(leaf, weight, event);
    const identity = `${leaf.image}/${leaf.symbolStart}`;
    const known = this.#symbols.get(identity);
    if (known) {
      known.weight += weight;
      return 0;
    }
    requireEvidence(this.#symbols.size < MAX_PHASE_SYMBOLS, 'INPUT_LIMIT',
      'phase exceeds the distinct leaf-function limit');
    this.#symbols.set(identity, {
      name: leaf.symbol,
      image: leaf.image,
      start: leaf.symbolStart,
      weight,
      example: { seq, frames },
    });
    return 1;
  }

  summarize(scope) {
    return {
      observed: this.#observed,
      lost: this.#lost,
      resolved: this.#resolved,
      completeStacks: this.#completeStacks,
      gaps: this.#gaps,
      firstGap: this.#firstGap,
      unresolvedLeaves: breakdown(this.#leafReasons),
      partialCallers: breakdown(this.#callerReasons),
      leaves: [...this.#symbols.values()].sort((a, b) => b.weight - a.weight ||
        orderedText(a.name, b.name) || orderedText(a.image, b.image) || orderedText(a.start, b.start)),
      operationReview: this.#operationReview === null
        ? null
        : this.#operationReview.summarize(this.#observed, this.#lost, this.#resolved, scope),
    };
  }
}

export async function attributeCapture(bytes, images, operationsCatalog = null) {
  const { header, events } = readCapture(bytes);
  const operationIndex = operationsCatalog === null ? null : new OperationIndex(operationsCatalog);
  // First pass: drive mapping epochs and resolve every frame so the image
  // availability index is complete and catalog ranges can be validated against
  // the actual ELFs before any sample is credited to an operation.
  const scoutEpochs = new MappingEpochs();
  const scoutEvents = [];
  for (const event of events) {
    scoutEpochs.accept(event);
    if (event.kind === 'sample') await resolveFrames(event.frames, header, scoutEpochs, images);
    scoutEvents.push(event);
  }
  const sources = images.evidence();
  let operationValidation = null;
  let operationScope = [];
  let validRanges = new Set();
  if (operationIndex !== null) {
    operationValidation = await validateOperations(operationIndex, images, sources);
    operationScope = operationIndex.scope(sources.map(source => source.digest));
    for (const imageValidation of operationValidation) {
      for (const range of imageValidation.ranges) {
        if (range.status === 'valid') {
          validRanges.add(`${imageValidation.image}/${range.start}:${range.end}`);
        }
      }
    }
  }
  const epochs = new MappingEpochs();
  const phases = new Map(header.phases.map(phase =>
    [phase.id, new PhaseEvidence(operationIndex, validRanges)]));
  let distinct = 0;
  let seal = null;
  for (const event of scoutEvents) {
    epochs.accept(event);
    if (event.kind === 'sample') {
      const frames = await resolveFrames(event.frames, header, epochs, images);
      distinct += phases.get(event.phase).addSample(event, frames);
      requireEvidence(distinct <= MAX_CAPTURE_SYMBOLS, 'INPUT_LIMIT',
        'capture exceeds the distinct phase and function limit');
    } else if (event.kind === 'gap' && event.phase) {
      phases.get(event.phase).addGap(event);
    } else if (event.kind === 'seal') {
      seal = { sequence: event.seq, observed: event.samples, lost: event.lostSamples };
    }
  }
  return {
    header,
    seal,
    sources,
    operations: operationsCatalog === null ? null : {
      catalogId: operationsCatalog.id,
      validation: operationValidation,
    },
    phases: header.phases.map(phase => ({
      ...phase,
      ...phases.get(phase.id).summarize(operationScope),
    })),
  };
}
