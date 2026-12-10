import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = fileURLToPath(new URL('../fixtures/native/', import.meta.url));
const flags = ['-O2', '-Wall', '-Wextra', '-Werror'];

export function prepareRig(directory) {
  const observer = join(directory, 'observe-rig');
  const images = [join(directory, 'rig-before.so'), join(directory, 'rig-after.so')];
  execFileSync('clang', [...flags, join(source, 'observer.c'), '-ldl', '-o', observer]);
  for (const [index, image] of images.entries()) {
    execFileSync('clang', [...flags, '-fPIC', '-shared', '-Wl,--build-id=sha1', `-DBUILD_VARIANT=${index + 1}`,
      join(source, 'control.c'), '-o', image]);
  }
  return {
    images,
    observe(image) {
      return JSON.parse(execFileSync(observer, [image], { encoding: 'utf8', timeout: 5000 }));
    },
  };
}

export function makeHeader(run, release, phases = [{ id: 'stabilize', profile: 'rig-standard' }]) {
  return {
    kind: 'capture',
    schema: 1,
    run,
    release,
    rig: 'ground-a',
    workload: 'controller-sweep',
    arch: process.arch === 'arm64' ? 'aarch64' : 'x86_64',
    pageSize: 4096,
    periodNs: 500000,
    phases,
  };
}

export function makeCapture(header, events) {
  const records = [header, ...events.map((event, index) => ({ ...event, seq: index + 1 }))];
  const observed = events.filter(event => event.kind === 'sample').reduce((total, event) => total + event.weight, 0);
  const lost = events.filter(event => event.kind === 'gap').reduce((total, event) => total + event.lostSamples, 0);
  records.push({ kind: 'seal', seq: events.length + 1, samples: observed, lostSamples: lost });
  return Buffer.from(records.map(record => JSON.stringify(record)).join('\n') + '\n');
}

export function makePolicy(overrides = {}, phase = 'stabilize') {
  return {
    schema: 1,
    id: 'release-screen',
    phases: [{
      phase,
      minObserved: 10,
      maxLostBp: 1000,
      maxUnknownBp: 1000,
      minCompleteStackBp: 8000,
      watch: [{ symbol: 'rig_fuse', maxShareBp: 4000, maxIncreaseBp: 1500 }],
      ...overrides,
    }],
  };
}

export function frame(pc, role = 'pc') {
  return { pc, role };
}

export function sample(pc, weight, callers = []) {
  return { kind: 'sample', frames: [frame(pc), ...callers.map(address => frame(address, 'return'))], weight };
}

export function observedMapping(observed, image, id = 'rig-code') {
  return { ...observed.mapping, id, image };
}

export function normalEvents(observed, digest, fuseWeight, trimWeight) {
  const returnAddress = `0x${(BigInt(observed.cycle) + 1n).toString(16)}`;
  return [
    { kind: 'snapshot', mappings: [observedMapping(observed, digest)] },
    { kind: 'begin', phase: 'stabilize' },
    sample(observed.fuse, fuseWeight, [returnAddress]),
    sample(observed.trim, trimWeight, [returnAddress]),
    { kind: 'end', phase: 'stabilize' },
  ];
}
