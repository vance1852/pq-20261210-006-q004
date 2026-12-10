import {
  address, decode, digestId, fields, hex, identifier, orderedText, parseJson,
  requireEvidence,
} from '../common/contracts.js';

export const OPERATIONS_LIMIT = 64 * 1024;
const MAX_OPERATION_IMAGES = 64;
const MAX_RANGES_PER_IMAGE = 1024;
const MAX_OPERATION_NAMES = 1024;

export function readOperationsCatalog(bytes) {
  const catalog = parseJson(decode(bytes, 'operations catalog'), 'operations catalog');
  fields(catalog, ['schema', 'id', 'images'], 'operations catalog');
  requireEvidence(catalog.schema === 1, 'INVALID_OPERATIONS', 'unsupported operations catalog schema');
  identifier(catalog.id, 'operations catalog id');
  requireEvidence(Array.isArray(catalog.images) && catalog.images.length >= 1 &&
    catalog.images.length <= MAX_OPERATION_IMAGES, 'INVALID_OPERATIONS',
  `operations catalog must contain 1 to ${MAX_OPERATION_IMAGES} images`);
  const names = new Set();
  const images = [];
  const seenImages = new Set();
  for (const entry of catalog.images) {
    fields(entry, ['image', 'definitions'], 'operations image entry');
    const image = digestId(entry.image, 'operations image digest');
    requireEvidence(!seenImages.has(image), 'INVALID_OPERATIONS',
      `operations catalog lists image ${image} more than once`);
    seenImages.add(image);
    requireEvidence(Array.isArray(entry.definitions) && entry.definitions.length >= 1 &&
      entry.definitions.length <= MAX_RANGES_PER_IMAGE, 'INVALID_OPERATIONS',
      `operations for ${image} must contain 1 to ${MAX_RANGES_PER_IMAGE} ranges`);
    const ranges = entry.definitions.map(definition => {
      fields(definition, ['operation', 'start', 'end'], 'operation definition');
      identifier(definition.operation, 'operation name');
      const start = address(definition.start, 'operation range start');
      const end = address(definition.end, 'operation range end');
      requireEvidence(start < end, 'INVALID_OPERATIONS',
        'operation range must be a nonempty half-open interval');
      names.add(definition.operation);
      requireEvidence(names.size <= MAX_OPERATION_NAMES, 'INVALID_OPERATIONS',
        'operations catalog exceeds the distinct operation limit');
      return { operation: definition.operation, start, end };
    });
    ranges.sort((a, b) => a.start < b.start ? -1 : a.start > b.start ? 1 : 0);
    for (let index = 1; index < ranges.length; index += 1) {
      requireEvidence(ranges[index - 1].end <= ranges[index].start, 'INVALID_OPERATIONS',
        `operation ranges overlap inside image ${image}`);
    }
    images.push({ image, ranges });
  }
  return { schema: 1, id: catalog.id, images };
}

export class OperationIndex {
  #byImage = new Map();

  constructor(catalog) {
    for (const entry of catalog.images) this.#byImage.set(entry.image, entry.ranges);
  }

  get images() {
    return [...this.#byImage.keys()];
  }

  rangesFor(image) {
    return this.#byImage.get(image) ?? [];
  }

  lookup(image, virtual) {
    const ranges = this.#byImage.get(image);
    if (!ranges) return null;
    let low = 0;
    let high = ranges.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (ranges[middle].start <= virtual) low = middle + 1;
      else high = middle;
    }
    const range = ranges[low - 1];
    return range && range.start <= virtual && virtual < range.end ? range : null;
  }

  // Definitions restricted to images actually observed by this capture: the
  // provable applicability scope of the catalog for the case at hand.
  scope(observedDigests) {
    const scopes = new Map();
    for (const digest of observedDigests) {
      for (const range of this.rangesFor(digest)) {
        const entries = scopes.get(range.operation) ?? [];
        entries.push({ image: digest, start: range.start, end: range.end });
        scopes.set(range.operation, entries);
      }
    }
    return [...scopes.entries()]
      .sort((a, b) => orderedText(a[0], b[0]))
      .map(([operation, entries]) => ({
        operation,
        definitionScope: entries
          .sort((a, b) => orderedText(a.image, b.image) ||
            (a.start < b.start ? -1 : a.start > b.start ? 1 : 0))
          .map(range => ({ image: range.image, start: hex(range.start), end: hex(range.end) })),
      }));
  }
}

// A confirmed definition must lie inside executable file-backed code and inside
// the extent of exactly one sized function symbol. Ranges outside executable
// segments are provably wrong; ranges lacking a unique containing function are
// unvalidatable and can never produce confirmed hits until better evidence lands.
export async function validateOperations(index, images, observedSources) {
  const availability = new Map(observedSources.map(source => [source.digest, source]));
  const validation = [];
  for (const digest of index.images) {
    const source = availability.get(digest);
    if (!source) {
      validation.push({ image: digest, status: 'not-observed', ranges: [] });
      continue;
    }
    if (!source.available) {
      validation.push({ image: digest, status: 'unvalidatable', reason: 'image-unavailable', ranges: [] });
      continue;
    }
    const elf = await images.lookup(digest);
    const ranges = [];
    for (const range of index.rangesFor(digest)) {
      if (!insideExecutableLoad(elf, range.start, range.end)) {
        throw new RangeValidationError(digest, range, 'range-outside-executable-segment');
      }
      const start = elf.symbolAt(range.start);
      const end = elf.symbolAt(range.end - 1n);
      let status = 'valid';
      let symbol = null;
      let reason = null;
      if (start.reason || end.reason) {
        status = 'unvalidatable';
        reason = start.reason ?? end.reason;
      } else if (start.name !== end.name || start.start !== end.start) {
        status = 'unvalidatable';
        reason = 'range-spans-functions';
      } else {
        symbol = { name: start.name, start: start.start, end: start.end };
      }
      ranges.push({
        operation: range.operation,
        start: hex(range.start),
        end: hex(range.end),
        status,
        reason,
        symbol,
      });
    }
    validation.push({ image: digest, status: 'validated', ranges });
  }
  return validation;
}

export class RangeValidationError extends Error {
  constructor(image, range, reason) {
    super(`operation ${range.operation} range ${hex(range.start)}-${hex(range.end)} in ${image}: ${reason}`);
    this.code = 'INVALID_OPERATIONS';
    this.image = image;
    this.reason = reason;
  }
}

function insideExecutableLoad(image, start, end) {
  return image.loads.some(segment =>
    start >= segment.address && end <= segment.address + segment.length);
}
