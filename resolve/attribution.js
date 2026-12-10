import { hex, MAX_ADDRESS, orderedText, requireEvidence } from '../common/contracts.js';
import { MappingEpochs } from '../capture/epochs.js';
import { readCapture } from '../capture/protocol.js';

const MAX_PHASE_SYMBOLS = 4096;
const MAX_CAPTURE_SYMBOLS = 8192;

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

  summarize() {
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
    };
  }
}

export async function attributeCapture(bytes, images) {
  const { header, events } = readCapture(bytes);
  const epochs = new MappingEpochs();
  const phases = new Map(header.phases.map(phase => [phase.id, new PhaseEvidence()]));
  let distinct = 0;
  let seal = null;
  for (const event of events) {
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
    sources: images.evidence(),
    phases: header.phases.map(phase => ({
      ...phase,
      ...phases.get(phase.id).summarize(),
    })),
  };
}
