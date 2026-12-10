import { join } from 'node:path';
import { boundedRead, digestId, hex, MIB, requireEvidence } from '../common/contracts.js';
import { fetchObject, storeObject } from '../vault/files.js';
import { inspectElf } from './elf.js';

export const IMAGE_LIMIT = 32 * MIB;
export const MAX_CAPTURE_IMAGES = 64;
const MAX_CACHED_IMAGE_BYTES = 96 * MIB;
const MAX_CACHED_IMAGES = 12;

function describe(digest, image) {
  return {
    digest,
    arch: image.arch,
    type: image.type,
    buildId: image.buildId,
    symbolCount: image.symbolCount,
    executableLoads: image.loads.map(segment => ({
      index: segment.index,
      offset: hex(segment.offset),
      address: hex(segment.address),
      length: hex(segment.length),
    })),
  };
}

export class ImageCatalog {
  #directory;

  constructor(root) {
    this.#directory = join(root, 'objects', 'images');
  }

  async register(path) {
    const bytes = await boundedRead(path, IMAGE_LIMIT, 'ELF image');
    const image = inspectElf(bytes);
    const digest = await storeObject(this.#directory, bytes, IMAGE_LIMIT, 'registered ELF image');
    return describe(digest, image);
  }

  async read(digest) {
    digestId(digest, 'image digest');
    const bytes = await fetchObject(this.#directory, digest, IMAGE_LIMIT, 'registered ELF image');
    if (bytes === null) return null;
    return { image: inspectElf(bytes), size: bytes.length };
  }

  view(pins = null) {
    return new CaptureImages(this, pins);
  }
}

class CaptureImages {
  #catalog;
  #pins;
  #seen = new Map();
  #cache = new Map();
  #bytes = 0;

  constructor(catalog, pins) {
    this.#catalog = catalog;
    this.#pins = pins === null ? null : new Map(pins.map(pin => [pin.digest, pin]));
  }

  #retain(digest, entry) {
    const existing = this.#cache.get(digest);
    if (existing) {
      this.#cache.delete(digest);
      this.#cache.set(digest, existing);
      return;
    }
    while (this.#cache.size &&
      (this.#cache.size >= MAX_CACHED_IMAGES || this.#bytes + entry.size > MAX_CACHED_IMAGE_BYTES)) {
      const first = this.#cache.keys().next().value;
      this.#bytes -= this.#cache.get(first).size;
      this.#cache.delete(first);
    }
    this.#cache.set(digest, entry);
    this.#bytes += entry.size;
  }

  async lookup(digest) {
    const seen = this.#seen.get(digest);
    if (seen?.available === false) return null;
    if (seen) {
      const cached = this.#cache.get(digest);
      if (cached) {
        this.#retain(digest, cached);
        return cached.image;
      }
    } else {
      requireEvidence(this.#seen.size < MAX_CAPTURE_IMAGES, 'INPUT_LIMIT',
        'capture references too many sampled ELF images');
    }
    const pin = this.#pins?.get(digest);
    requireEvidence(this.#pins === null || pin, 'EVIDENCE_INTEGRITY',
      `replay is missing an availability decision for image ${digest}`);
    const entry = pin?.available === false ? null : await this.#catalog.read(digest);
    if (seen?.available || pin?.available) {
      requireEvidence(entry, 'EVIDENCE_INTEGRITY', `pinned image ${digest} is unavailable`);
    }
    const actual = { digest, available: entry !== null, buildId: entry?.image.buildId ?? null };
    if (pin) {
      requireEvidence(pin.available === actual.available && pin.buildId === actual.buildId,
        'EVIDENCE_INTEGRITY', `pinned image ${digest} identity changed`);
    }
    this.#seen.set(digest, actual);
    if (entry === null) return null;
    this.#retain(digest, entry);
    return entry.image;
  }

  evidence() {
    requireEvidence(this.#pins === null || this.#pins.size === this.#seen.size, 'EVIDENCE_INTEGRITY',
      'replay availability index contains unused pinned images');
    return [...this.#seen.values()].sort((a, b) => a.digest.localeCompare(b.digest, 'en'));
  }
}
