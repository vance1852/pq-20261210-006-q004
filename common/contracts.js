import { createHash } from 'node:crypto';
import { open } from 'node:fs/promises';
import { TextDecoder } from 'node:util';

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
export const MAX_ADDRESS = (1n << 64n) - 1n;
export const MIB = 1024 * 1024;

export class EvidenceError extends Error {
  constructor(code, detail, options) {
    super(detail, options);
    this.code = code;
  }
}

export function requireEvidence(condition, code, detail) {
  if (!condition) throw new EvidenceError(code, detail);
}

export function fields(value, keys, context) {
  requireEvidence(value !== null && typeof value === 'object' && !Array.isArray(value),
    'INVALID_INPUT', `${context} must be an object`);
  const unknown = Object.keys(value).filter(key => !keys.includes(key));
  const missing = keys.filter(key => !Object.hasOwn(value, key));
  requireEvidence(!unknown.length && !missing.length, 'INVALID_INPUT',
    `${context} has unexpected fields [${unknown}] or missing fields [${missing}]`);
  return value;
}

export function integer(value, label, min, max) {
  requireEvidence(Number.isSafeInteger(value) && value >= min && value <= max,
    'INVALID_INPUT', `${label} must be an integer in [${min}, ${max}]`);
  return value;
}

export function identifier(value, label) {
  requireEvidence(typeof value === 'string' && /^[a-z0-9][a-z0-9_-]{0,47}$/.test(value),
    'INVALID_INPUT', `${label} must be a lowercase identifier`);
  return value;
}

export function digestId(value, label = 'digest') {
  requireEvidence(typeof value === 'string' && /^[0-9a-f]{64}$/.test(value),
    'INVALID_INPUT', `${label} must be a lowercase SHA-256 digest`);
  return value;
}

export function textField(value, label, max = 160) {
  requireEvidence(typeof value === 'string' && value.length > 0 && value.length <= max &&
    !/[\x00-\x1f\x7f]/.test(value), 'INVALID_INPUT', `${label} must be printable text`);
  return value;
}

export function address(value, label) {
  requireEvidence(typeof value === 'string' && /^0x(?:0|[1-9a-f][0-9a-f]{0,15})$/.test(value),
    'INVALID_INPUT', `${label} must be lowercase hexadecimal without leading zeros`);
  return BigInt(value);
}

export const hex = value => `0x${value.toString(16)}`;

export function decode(bytes, label) {
  try {
    return utf8.decode(bytes);
  } catch (error) {
    throw new EvidenceError('INVALID_INPUT', `${label} is not valid UTF-8`, { cause: error });
  }
}

export function parseJson(text, label) {
  try {
    return JSON.parse(text);
  } catch (error) {
    throw new EvidenceError('INVALID_INPUT', `${label} is not valid JSON`, { cause: error });
  }
}

export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const members = Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonical(value[key])}`);
  return `{${members.join(',')}}`;
}

export const jsonBytes = value => Buffer.from(canonical(value) + '\n');
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

export async function boundedRead(path, limit, label) {
  const handle = await open(path, 'r');
  try {
    const stat = await handle.stat();
    requireEvidence(stat.isFile(), 'INVALID_INPUT', `${label} must be a regular file`);
    requireEvidence(stat.size <= limit, 'INPUT_LIMIT', `${label} exceeds ${limit} bytes`);
    const bytes = Buffer.alloc(stat.size);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
      requireEvidence(bytesRead > 0, 'INPUT_CHANGED', `${label} shrank during reading`);
      offset += bytesRead;
    }
    const extra = await handle.read(Buffer.alloc(1), 0, 1, bytes.length);
    requireEvidence(extra.bytesRead === 0, 'INPUT_CHANGED', `${label} grew during reading`);
    return bytes;
  } finally {
    await handle.close();
  }
}

export function rateBasisPoints(numerator, denominator) {
  return denominator ? Math.round(numerator * 10000 / denominator) : null;
}

export function orderedText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}
