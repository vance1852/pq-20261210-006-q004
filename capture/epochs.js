import { hex, requireEvidence } from '../common/contracts.js';
import { MAX_MAPS } from './protocol.js';

function firstStartAfter(entries, pc) {
  let low = 0;
  let high = entries.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (entries[middle].start <= pc) low = middle + 1;
    else high = middle;
  }
  return low;
}

class ActiveMappings {
  #byStart = [];
  #byId = new Map();

  get size() {
    return this.#byStart.length;
  }

  entries() {
    return this.#byStart.map(mapping => ({
      id: mapping.id,
      start: hex(mapping.start),
      end: hex(mapping.end),
      offset: hex(mapping.offset),
      image: mapping.image,
      installedAt: mapping.installedAt,
    }));
  }

  add(mapping, seq) {
    requireEvidence(this.size < MAX_MAPS && !this.#byId.has(mapping.id), 'MAPPING_CONFLICT',
      `sequence ${seq} repeats mapping ${mapping.id} or exceeds the active mapping limit`);
    const index = firstStartAfter(this.#byStart, mapping.start);
    const before = this.#byStart[index - 1];
    const after = this.#byStart[index];
    requireEvidence((!before || before.end <= mapping.start) && (!after || mapping.end <= after.start),
      'MAPPING_CONFLICT', `sequence ${seq} overlaps an active mapping at ${mapping.id}`);
    const entry = { ...mapping, installedAt: seq };
    this.#byStart.splice(index, 0, entry);
    this.#byId.set(entry.id, entry);
  }

  remove(id) {
    const entry = this.#byId.get(id);
    if (!entry) return false;
    this.#byId.delete(id);
    const index = firstStartAfter(this.#byStart, entry.start) - 1;
    this.#byStart.splice(index, 1);
    return true;
  }

  at(pc) {
    const entry = this.#byStart[firstStartAfter(this.#byStart, pc) - 1];
    return entry && pc < entry.end ? entry : null;
  }
}

export class MappingEpochs {
  #active = new ActiveMappings();
  #snapshotAt = null;
  #lastGap = null;
  #phase = null;

  checkpoint() {
    return {
      phase: this.#phase,
      complete: this.#snapshotAt !== null,
      snapshotAt: this.#snapshotAt,
      gapAt: this.#lastGap,
      mappings: this.#active.entries(),
    };
  }

  locate(pc) {
    const mapping = this.#active.at(pc);
    if (mapping) return { mapping, snapshotAt: this.#snapshotAt, gapAt: this.#lastGap };
    if (this.#snapshotAt === null) {
      const reason = this.#lastGap === null ? 'no-inventory' : 'map-gap';
      return { reason, snapshotAt: null, gapAt: this.#lastGap };
    }
    return { reason: 'unmapped', snapshotAt: this.#snapshotAt, gapAt: this.#lastGap };
  }

  accept(event) {
    const { kind, seq } = event;
    switch (kind) {
      case 'snapshot': {
        const replacement = new ActiveMappings();
        for (const mapping of event.mappings) replacement.add(mapping, seq);
        this.#active = replacement;
        this.#snapshotAt = seq;
        break;
      }
      case 'map':
        this.#active.add(event.mapping, seq);
        break;
      case 'unmap': {
        const removed = this.#active.remove(event.id);
        requireEvidence(removed || this.#snapshotAt === null, 'MAPPING_CONFLICT',
          `sequence ${seq} unloads unknown mapping ${event.id} under a complete inventory`);
        break;
      }
      case 'gap':
        this.#active = new ActiveMappings();
        this.#snapshotAt = null;
        this.#lastGap = seq;
        break;
      case 'begin':
        this.#phase = event.phase;
        break;
      case 'end':
        this.#phase = null;
        break;
      case 'sample':
        requireEvidence(event.phase === this.#phase && this.#phase !== null, 'CAPTURE_PHASE',
          `sequence ${seq} cannot be joined to an active phase`);
        break;
    }
  }
}
