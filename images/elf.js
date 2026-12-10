import { hex, MAX_ADDRESS, requireEvidence } from '../common/contracts.js';

const ELF_HEADER = 64;
const PROGRAM_HEADER = 56;
const SECTION_HEADER = 64;
const SYMBOL_ENTRY = 24;
const PT_LOAD = 1;
const PT_NOTE = 4;
const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_NOTE = 7;
const SHT_NOBITS = 8;
const SHT_DYNSYM = 11;
const MAX_HEADERS = 4096;
const MAX_EXECUTABLE_LOADS = 128;
const MAX_SYMBOLS = 100000;
const MAX_NOTE_BYTES = 64 * 1024;
const MACHINES = new Map([[62, 'x86_64'], [183, 'aarch64']]);
const utf8Symbols = new TextDecoder('utf-8', { fatal: true });

function expect(condition, detail) {
  requireEvidence(condition, 'INVALID_ELF', detail);
}

function range(offset, size, total, label) {
  expect(offset >= 0n && size >= 0n && offset + size <= BigInt(total), `${label} extends outside the ELF file`);
  return Number(offset);
}

function header(bytes) {
  expect(bytes.length >= ELF_HEADER && bytes.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])),
    'expected an ELF header');
  expect(bytes[4] === 2 && bytes[5] === 1 && bytes[6] === 1 &&
    bytes.readUInt32LE(20) === 1 && bytes.readUInt16LE(52) === ELF_HEADER,
  'expected ELF64 little-endian version 1');
  const type = bytes.readUInt16LE(16);
  expect(type === 2 || type === 3, 'ELF must be an executable or shared object');
  const arch = MACHINES.get(bytes.readUInt16LE(18));
  expect(arch, 'unsupported ELF machine');
  return {
    arch,
    type: type === 2 ? 'exec' : 'dyn',
    programOffset: bytes.readBigUInt64LE(32),
    programSize: bytes.readUInt16LE(54),
    programCount: bytes.readUInt16LE(56),
    sectionOffset: bytes.readBigUInt64LE(40),
    sectionSize: bytes.readUInt16LE(58),
    sectionCount: bytes.readUInt16LE(60),
  };
}

function table(bytes, offset, count, size, minimum, label) {
  if (count === 0) return [];
  expect(count <= MAX_HEADERS && offset >= BigInt(ELF_HEADER) && size === minimum,
    `unsupported ${label} table layout`);
  const base = range(offset, BigInt(count * size), bytes.length, label);
  return Array.from({ length: count }, (_, index) => base + index * size);
}

function isPowerOfTwo(value) {
  return value > 0n && (value & (value - 1n)) === 0n;
}

function programs(bytes, info) {
  const loads = [];
  const notes = [];
  for (const location of table(bytes, info.programOffset, info.programCount,
    info.programSize, PROGRAM_HEADER, 'program header')) {
    const type = bytes.readUInt32LE(location);
    if (type !== PT_LOAD && type !== PT_NOTE) continue;
    const offset = bytes.readBigUInt64LE(location + 8);
    const length = bytes.readBigUInt64LE(location + 32);
    const start = range(offset, length, bytes.length, type === PT_LOAD ? 'load segment' : 'program note');
    if (type === PT_NOTE) {
      notes.push({ start, size: Number(length) });
      continue;
    }
    const address = bytes.readBigUInt64LE(location + 16);
    const memorySize = bytes.readBigUInt64LE(location + 40);
    const align = bytes.readBigUInt64LE(location + 48);
    expect(length <= memorySize && address + memorySize <= MAX_ADDRESS + 1n, 'invalid load segment extent');
    expect(align <= 1n || (isPowerOfTwo(align) && offset % align === address % align),
      'load segment offset and address disagree at the declared alignment');
    if (bytes.readUInt32LE(location + 4) & 1) {
      expect(loads.length < MAX_EXECUTABLE_LOADS, 'ELF exceeds the executable-segment limit');
      loads.push({ index: loads.length, offset, address, length });
    }
  }
  expect(loads.some(segment => segment.length > 0n), 'ELF has no file-backed executable segment');
  return { loads, notes };
}

function sections(bytes, info) {
  expect(info.sectionCount || info.sectionOffset === 0n, 'extended section counts are outside this ELF profile');
  return table(bytes, info.sectionOffset, info.sectionCount,
    info.sectionSize, SECTION_HEADER, 'section header').map(location => {
    const type = bytes.readUInt32LE(location + 4);
    const offset = bytes.readBigUInt64LE(location + 24);
    const size = bytes.readBigUInt64LE(location + 32);
    return {
      type,
      flags: bytes.readBigUInt64LE(location + 8),
      address: bytes.readBigUInt64LE(location + 16),
      start: type === SHT_NOBITS ? null : range(offset, size, bytes.length, 'section content'),
      size,
      link: bytes.readUInt32LE(location + 40),
      entrySize: bytes.readBigUInt64LE(location + 56),
    };
  });
}

function noteAligned(size) {
  return Math.ceil(size / 4) * 4;
}

function readBuildIds(bytes, note) {
  const found = new Set();
  expect(note.size <= MAX_NOTE_BYTES, 'ELF note area exceeds the supported size');
  const end = note.start + note.size;
  let position = note.start;
  while (position < end) {
    expect(position + 12 <= end, 'truncated ELF note header');
    const nameSize = bytes.readUInt32LE(position);
    const descriptionSize = bytes.readUInt32LE(position + 4);
    const type = bytes.readUInt32LE(position + 8);
    position += 12;
    const description = position + noteAligned(nameSize);
    const next = description + noteAligned(descriptionSize);
    expect(next <= end, 'truncated ELF note body');
    if (type === 3 && nameSize === 4 && bytes.subarray(position, position + 4).equals(Buffer.from('GNU\0'))) {
      expect(descriptionSize >= 4 && descriptionSize <= 64, 'unsupported GNU build ID length');
      found.add(bytes.subarray(description, description + descriptionSize).toString('hex'));
    }
    position = next;
  }
  return found;
}

function buildIdentity(bytes, programNotes, sectionTable) {
  const noteAreas = [...programNotes];
  for (const section of sectionTable) {
    if (section.type === SHT_NOTE) noteAreas.push({ start: section.start, size: Number(section.size) });
  }
  const visited = new Set();
  const identities = new Set();
  for (const note of noteAreas) {
    const key = `${note.start}:${note.size}`;
    if (visited.has(key)) continue;
    visited.add(key);
    for (const id of readBuildIds(bytes, note)) identities.add(id);
  }
  expect(identities.size <= 1, 'ELF contains conflicting GNU build IDs');
  return identities.values().next().value ?? null;
}

function symbolName(bytes, table, offset) {
  const start = table.start + offset;
  const end = table.start + Number(table.size);
  expect(start < end, 'function symbol name is outside its string table');
  const terminator = bytes.subarray(start, Math.min(end, start + 513)).indexOf(0);
  expect(terminator >= 0, 'function symbol name is unbounded or too long');
  try {
    const name = utf8Symbols.decode(bytes.subarray(start, start + terminator));
    return name && !/[\x00-\x1f\x7f]/.test(name) ? name : null;
  } catch {
    return null;
  }
}

function functionSymbols(bytes, sectionTable, loads) {
  const groups = new Map();
  let entries = 0;
  for (const section of sectionTable) {
    if (section.type !== SHT_SYMTAB && section.type !== SHT_DYNSYM) continue;
    const strings = sectionTable[section.link];
    expect(strings?.type === SHT_STRTAB && strings.size > 0n && section.entrySize === BigInt(SYMBOL_ENTRY)
      && section.size % section.entrySize === 0n, 'invalid ELF symbol or string table');
    entries += Number(section.size) / SYMBOL_ENTRY;
    expect(entries <= MAX_SYMBOLS, 'ELF exceeds the symbol entry limit');
    const end = section.start + Number(section.size);
    for (let offset = section.start; offset < end; offset += SYMBOL_ENTRY) {
      const attributes = bytes[offset + 4];
      if ((attributes & 15) !== 2) continue;
      const target = sectionTable[bytes.readUInt16LE(offset + 6)];
      const start = bytes.readBigUInt64LE(offset + 8);
      const size = bytes.readBigUInt64LE(offset + 16);
      if (!target || (target.flags & 4n) === 0n || !size) continue;
      const end = start + size;
      if (start < target.address || end > target.address + target.size) continue;
      if (!loads.some(segment => start >= segment.address && end <= segment.address + segment.length)) continue;
      const name = symbolName(bytes, strings, bytes.readUInt32LE(offset));
      if (!name) continue;
      const key = `${start}:${end}`;
      const group = groups.get(key) ?? { start, end, aliases: new Map() };
      const rank = (attributes >>> 4) === 1 ? 0 : (attributes >>> 4) === 2 ? 1 : 2;
      group.aliases.set(name, Math.min(rank, group.aliases.get(name) ?? rank));
      groups.set(key, group);
    }
  }
  return [...groups.values()].map(group => {
    const aliases = [...group.aliases].sort(([a, rankA], [b, rankB]) => rankA - rankB || (a < b ? -1 : a > b ? 1 : 0))
      .map(([name]) => name);
    return { start: group.start, end: group.end, name: aliases[0], aliases };
  });
}

function symbolRegions(symbols) {
  const edges = symbols.flatMap(symbol => [
    { point: symbol.start, begin: true, symbol },
    { point: symbol.end, begin: false, symbol },
  ]).sort((a, b) => a.point < b.point ? -1 : a.point > b.point ? 1 : 0);
  const active = new Set();
  const regions = [];
  for (let index = 0; index < edges.length;) {
    const start = edges[index].point;
    do {
      const { begin, symbol } = edges[index++];
      if (begin) active.add(symbol);
      else active.delete(symbol);
    } while (index < edges.length && edges[index].point === start);
    if (index < edges.length && active.size) {
      regions.push({
        start,
        end: edges[index].point,
        symbol: active.size === 1 ? active.values().next().value : null,
      });
    }
  }
  return regions;
}

function regionAt(regions, virtualAddress) {
  let low = 0;
  let high = regions.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (regions[middle].start <= virtualAddress) low = middle + 1;
    else high = middle;
  }
  const region = regions[low - 1];
  return region && virtualAddress < region.end ? region : null;
}

export function inspectElf(bytes) {
  const info = header(bytes);
  const { loads, notes } = programs(bytes, info);
  const sectionTable = sections(bytes, info);
  const buildId = buildIdentity(bytes, notes, sectionTable);
  const symbols = functionSymbols(bytes, sectionTable, loads);
  const regions = symbolRegions(symbols);
  return {
    arch: info.arch,
    type: info.type,
    buildId,
    loads,
    symbolCount: symbols.length,
    symbolAt(virtualAddress) {
      const region = regionAt(regions, virtualAddress);
      if (!region) return { reason: 'no-symbol' };
      if (region.symbol === null) return { reason: 'ambiguous-symbol' };
      const { start, end, name, aliases } = region.symbol;
      return { name, aliases, start: hex(start), end: hex(end), offset: hex(virtualAddress - start) };
    },
  };
}
