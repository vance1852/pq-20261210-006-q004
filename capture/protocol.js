import {
  address, decode, digestId, EvidenceError, fields, identifier, integer, MIB,
  parseJson, requireEvidence, textField,
} from '../common/contracts.js';

export const CAPTURE_LIMIT = 24 * MIB;
export const MAX_RECORDS = 50000;
export const MAX_MAPS = 256;
export const MAX_PHASES = 32;
export const MAX_FRAMES = 16;
export const MAX_SAMPLE_WEIGHT = 10000;
const ARCHITECTURES = ['x86_64', 'aarch64'];
const PAGE_SIZES = [4096, 16384, 65536];
const MAX_LINE_BYTES = 64 * 1024;

function list(value, min, max, label) {
  requireEvidence(Array.isArray(value) && value.length >= min && value.length <= max,
    'INVALID_INPUT', `${label} must contain ${min} to ${max} items`);
  return value;
}

function checkHeader(row) {
  fields(row, ['kind', 'schema', 'run', 'release', 'rig', 'workload', 'arch', 'pageSize', 'periodNs', 'phases'],
    'capture header');
  requireEvidence(row.kind === 'capture' && row.schema === 1, 'INVALID_INPUT', 'expected a v1 capture header');
  for (const key of ['run', 'release', 'rig', 'workload']) identifier(row[key], key);
  requireEvidence(ARCHITECTURES.includes(row.arch), 'INVALID_INPUT', 'unsupported architecture');
  requireEvidence(PAGE_SIZES.includes(row.pageSize), 'INVALID_INPUT', 'unsupported mapping page size');
  integer(row.periodNs, 'periodNs', 1, 1000000000);
  const phaseNames = new Set();
  for (const phase of list(row.phases, 1, MAX_PHASES, 'phases')) {
    fields(phase, ['id', 'profile'], 'phase declaration');
    identifier(phase.id, 'phase id');
    textField(phase.profile, 'phase profile');
    requireEvidence(!phaseNames.has(phase.id), 'INVALID_INPUT', `duplicate phase ${phase.id}`);
    phaseNames.add(phase.id);
  }
  return row;
}

function mapping(value, pageSize) {
  fields(value, ['id', 'start', 'end', 'offset', 'image'], 'mapping');
  const start = address(value.start, 'mapping start');
  const end = address(value.end, 'mapping end');
  const offset = address(value.offset, 'mapping offset');
  const page = BigInt(pageSize);
  requireEvidence(start < end && start % page === 0n && end % page === 0n && offset % page === 0n,
    'INVALID_INPUT', 'mapping range and file offset must be page-aligned and nonempty');
  return { id: identifier(value.id, 'mapping id'), start, end, offset, image: digestId(value.image, 'image') };
}

function frame(value, index) {
  fields(value, ['pc', 'role'], 'frame');
  requireEvidence(value.role === (index === 0 ? 'pc' : 'return'), 'INVALID_INPUT',
    'a stack must start with the sampled PC and then list return addresses');
  return { pc: address(value.pc, 'frame pc'), role: value.role };
}

const eventFields = {
  begin: ['phase'],
  end: ['phase'],
  map: ['mapping'],
  unmap: ['id'],
  snapshot: ['mappings'],
  sample: ['weight', 'frames'],
  gap: ['lostSamples'],
  seal: ['samples', 'lostSamples'],
};

function checkEvent(row, header, expected) {
  const keys = row && Object.hasOwn(eventFields, row.kind) ? eventFields[row.kind] : null;
  requireEvidence(keys, 'INVALID_INPUT', 'unsupported capture event');
  fields(row, ['kind', 'seq', ...keys], row.kind);
  requireEvidence(row.seq === expected, 'CAPTURE_SEQUENCE',
    `expected sequence ${expected}, got ${row.seq}`);
  switch (row.kind) {
    case 'begin':
    case 'end':
      identifier(row.phase, 'phase');
      break;
    case 'map':
      row.mapping = mapping(row.mapping, header.pageSize);
      break;
    case 'unmap':
      identifier(row.id, 'mapping id');
      break;
    case 'snapshot':
      row.mappings = list(row.mappings, 0, MAX_MAPS, 'snapshot mappings')
        .map(item => mapping(item, header.pageSize));
      break;
    case 'sample':
      integer(row.weight, 'sample weight', 1, MAX_SAMPLE_WEIGHT);
      row.frames = list(row.frames, 1, MAX_FRAMES, 'frames').map(frame);
      break;
    case 'gap':
      integer(row.lostSamples, 'lost sample weight', 0, MAX_RECORDS * MAX_SAMPLE_WEIGHT);
      break;
    case 'seal':
      integer(row.samples, 'sealed sample weight', 0, MAX_RECORDS * MAX_SAMPLE_WEIGHT);
      integer(row.lostSamples, 'sealed loss weight', 0, MAX_RECORDS * MAX_SAMPLE_WEIGHT);
      break;
  }
  return row;
}

function* rows(bytes) {
  requireEvidence(bytes.length <= CAPTURE_LIMIT, 'INPUT_LIMIT', 'capture exceeds the byte limit');
  requireEvidence(bytes.length > 0 && bytes[bytes.length - 1] === 10,
    'UNSEALED_CAPTURE', 'capture must finish with a complete newline-terminated seal');
  let start = 0;
  let line = 0;
  while (start < bytes.length) {
    const end = bytes.indexOf(10, start);
    line += 1;
    requireEvidence(line <= MAX_RECORDS + 1, 'INPUT_LIMIT', 'capture exceeds the record limit');
    requireEvidence(end - start > 0 && end - start <= MAX_LINE_BYTES, 'INPUT_LIMIT',
      `capture line ${line} is empty or exceeds the line limit`);
    const context = `capture line ${line}`;
    yield { line, row: parseJson(decode(bytes.subarray(start, end), context), context) };
    start = end + 1;
  }
}

function contextualize(error, line) {
  if (!(error instanceof EvidenceError)) return error;
  return new EvidenceError(error.code, `capture line ${line}: ${error.message}`, { cause: error });
}

export function readCapture(bytes) {
  const iterator = rows(bytes);
  const first = iterator.next();
  const header = checkHeader(first.value.row);
  const phases = header.phases.map(phase => phase.id);
  function* events() {
    let current = null;
    let index = 0;
    let sealed = false;
    let samples = 0;
    let lostSamples = 0;
    for (const { line, row } of iterator) {
      try {
        requireEvidence(!sealed, 'CAPTURE_SEQUENCE', 'unexpected record after the seal');
        const event = checkEvent(row, header, line - 1);
        switch (event.kind) {
          case 'begin':
            requireEvidence(current === null && event.phase === phases[index], 'CAPTURE_PHASE',
              `expected declared phase ${phases[index] ?? '(none)'} after the previous phase closes`);
            current = event.phase;
            break;
          case 'end':
            requireEvidence(current === event.phase, 'CAPTURE_PHASE', 'closing the wrong phase');
            current = null;
            index += 1;
            break;
          case 'sample':
            requireEvidence(current !== null, 'CAPTURE_PHASE', 'sample outside a declared phase');
            samples += event.weight;
            break;
          case 'gap':
            requireEvidence(current !== null || event.lostSamples === 0, 'CAPTURE_PHASE',
              'weighted loss cannot be assigned outside a phase');
            lostSamples += event.lostSamples;
            requireEvidence(lostSamples <= MAX_RECORDS * MAX_SAMPLE_WEIGHT, 'CAPTURE_TOTAL',
              'loss weight exceeds the capture limit');
            break;
          case 'seal':
            requireEvidence(current === null && index === phases.length, 'CAPTURE_PHASE',
              'seal before all declared phases closed');
            requireEvidence(event.samples === samples && event.lostSamples === lostSamples,
              'CAPTURE_TOTAL', 'seal totals disagree with sample and gap weights');
            sealed = true;
            break;
        }
        yield { ...event, phase: event.phase ?? current };
      } catch (error) {
        throw contextualize(error, line);
      }
    }
    requireEvidence(sealed, 'UNSEALED_CAPTURE', 'capture is missing its seal');
  }
  return { header, events: events() };
}
