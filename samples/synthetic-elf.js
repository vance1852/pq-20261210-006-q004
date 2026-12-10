const sectionStart = 0x400;
const sectionLength = 64;
const stringStart = 0x200;
const symbolStart = 0x300;
const codeStart = 0x1000;
const codeAddress = 0x4000n;

function writeSection(bytes, index, props) {
  const offset = sectionStart + index * sectionLength;
  bytes.writeUInt32LE(props.type, offset + 4);
  bytes.writeBigUInt64LE(BigInt(props.flags ?? 0), offset + 8);
  bytes.writeBigUInt64LE(BigInt(props.address ?? 0), offset + 16);
  bytes.writeBigUInt64LE(BigInt(props.start), offset + 24);
  bytes.writeBigUInt64LE(BigInt(props.size), offset + 32);
  bytes.writeUInt32LE(props.link ?? 0, offset + 40);
  bytes.writeBigUInt64LE(BigInt(props.entry ?? 0), offset + 56);
}

export const locations = { sectionStart, symbolStart, codeStart, codeAddress };

export function elfBytes({
  machine = 62,
  type = 3,
  identity = 0xab,
  customSymbols = [
    { name: 'rig_fuse', offset: 16, size: 16 },
    { name: 'rig_trim', offset: 32, size: 16 },
    { name: 'rig_cycle', offset: 48, size: 16 },
  ],
} = {}) {
  const bytes = Buffer.alloc(codeStart + 0x100);
  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
  bytes.writeUInt16LE(type, 16);
  bytes.writeUInt16LE(machine, 18);
  bytes.writeUInt32LE(1, 20);
  bytes.writeBigUInt64LE(64n, 32);
  bytes.writeBigUInt64LE(BigInt(sectionStart), 40);
  bytes.writeUInt16LE(64, 52);
  bytes.writeUInt16LE(56, 54);
  bytes.writeUInt16LE(2, 56);
  bytes.writeUInt16LE(64, 58);
  bytes.writeUInt16LE(4, 60);
  bytes.writeUInt32LE(1, 64);
  bytes.writeUInt32LE(5, 68);
  bytes.writeBigUInt64LE(BigInt(codeStart), 72);
  bytes.writeBigUInt64LE(codeAddress, 80);
  bytes.writeBigUInt64LE(0x100n, 96);
  bytes.writeBigUInt64LE(0x140n, 104);
  bytes.writeBigUInt64LE(0x1000n, 112);
  bytes.writeUInt32LE(4, 120);
  bytes.writeBigUInt64LE(0x180n, 128);
  bytes.writeBigUInt64LE(32n, 152);
  bytes.writeUInt32LE(4, 0x180);
  bytes.writeUInt32LE(16, 0x184);
  bytes.writeUInt32LE(3, 0x188);
  bytes.write('GNU\0', 0x18c);
  bytes.fill(identity, 0x190, 0x1a0);
  let next = 1;
  for (const [index, symbol] of customSymbols.entries()) {
    const offset = symbolStart + (index + 1) * 24;
    bytes.writeUInt32LE(next, offset);
    bytes[offset + 4] = ((symbol.bind ?? 1) << 4) + (symbol.type ?? 2);
    bytes.writeUInt16LE(symbol.section ?? 1, offset + 6);
    bytes.writeBigUInt64LE(codeAddress + BigInt(symbol.offset), offset + 8);
    bytes.writeBigUInt64LE(BigInt(symbol.size), offset + 16);
    next += bytes.write(symbol.name, stringStart + next) + 1;
  }
  writeSection(bytes, 1, { type: 1, flags: 6, address: codeAddress, start: codeStart, size: 0x100 });
  writeSection(bytes, 2, { type: 3, start: stringStart, size: next });
  writeSection(bytes, 3, { type: 2, start: symbolStart, size: (customSymbols.length + 1) * 24, link: 2, entry: 24 });
  return bytes;
}

export function logicalMap(image, base = 0x60000000n, id = 'main') {
  return {
    image,
    id,
    start: `0x${base.toString(16)}`,
    end: `0x${(base + 0x1000n).toString(16)}`,
    offset: '0x1000',
  };
}

export function logicalPc(offset, base = 0x60000000n) {
  return `0x${(base + BigInt(offset)).toString(16)}`;
}
