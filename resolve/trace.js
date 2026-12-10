import { hex, integer, requireEvidence } from '../common/contracts.js';
import { MappingEpochs } from '../capture/epochs.js';
import { MAX_RECORDS, readCapture } from '../capture/protocol.js';
import { resolveFrames } from './attribution.js';

const MAX_SLICE = 128;

function archivedMapping(mapping) {
  return {
    id: mapping.id,
    image: mapping.image,
    start: hex(mapping.start),
    end: hex(mapping.end),
    offset: hex(mapping.offset),
  };
}

async function explain(event, header, epochs, images) {
  const position = { sequence: event.seq, phase: event.phase, kind: event.kind };
  switch (event.kind) {
    case 'map':
      return { ...position, added: archivedMapping(event.mapping) };
    case 'unmap':
      return { ...position, removed: event.id };
    case 'snapshot':
      return { ...position, mappings: event.mappings.map(archivedMapping) };
    case 'gap':
      return { ...position, lostSamples: event.lostSamples, invalidatesActiveInventory: true };
    case 'sample': {
      const frames = await resolveFrames(event.frames, header, epochs, images);
      return {
        ...position,
        weight: event.weight,
        leafAttributed: !frames[0].reason,
        completeStack: frames.every(frame => !frame.reason),
        frames,
      };
    }
    case 'seal':
      return { ...position, observed: event.samples, lost: event.lostSamples };
    default:
      return position;
  }
}

export async function traceWindow(bytes, images, first, last) {
  integer(first, 'first sequence', 1, MAX_RECORDS);
  integer(last, 'last sequence', first, MAX_RECORDS);
  requireEvidence(last - first < MAX_SLICE, 'INPUT_LIMIT', `trace permits at most ${MAX_SLICE} records`);
  const { header, events } = readCapture(bytes);
  const epochs = new MappingEpochs();
  const records = [];
  let before = null;
  let after = null;
  let seal = null;
  for (const event of events) {
    if (event.seq === first) before = epochs.checkpoint();
    epochs.accept(event);
    if (event.seq >= first && event.seq <= last) records.push(await explain(event, header, epochs, images));
    if (event.seq === last) after = epochs.checkpoint();
    if (event.kind === 'seal') seal = event.seq;
  }
  requireEvidence(last <= seal, 'SEQUENCE_NOT_FOUND', `trace ends at ${last}, beyond sealed sequence ${seal}`);
  return {
    run: header.run,
    interval: { first, last, sealedAt: seal },
    before,
    records,
    after,
  };
}
