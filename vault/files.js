import { randomUUID } from 'node:crypto';
import { dirname, join } from 'node:path';
import { link, mkdir, open, unlink } from 'node:fs/promises';
import { boundedRead, requireEvidence, sha256 } from '../common/contracts.js';

async function syncDirectory(directory) {
  if (process.platform === 'win32') return;
  const handle = await open(directory, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

export async function ensureDirectory(directory) {
  const first = await mkdir(directory, { recursive: true });
  if (first && process.platform !== 'win32') {
    let parent = dirname(directory);
    for (;;) {
      await syncDirectory(parent);
      if (parent === dirname(first)) break;
      parent = dirname(parent);
    }
  }
}

export async function readMaybe(path, limit, label) {
  try {
    return await boundedRead(path, limit, label);
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

export async function publishFile(path, bytes) {
  const directory = dirname(path);
  await ensureDirectory(directory);
  const scratch = join(directory, `.stage-${randomUUID()}`);
  const handle = await open(scratch, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(bytes);
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await link(scratch, path);
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
      await syncDirectory(directory);
      return false;
    }
    await syncDirectory(directory);
    return true;
  } finally {
    await unlink(scratch);
  }
}

export async function storeObject(directory, bytes, limit, label) {
  const digest = sha256(bytes);
  const path = join(directory, digest);
  const created = await publishFile(path, bytes);
  if (!created) await fetchObject(directory, digest, limit, label);
  return digest;
}

export async function fetchObject(directory, digest, limit, label) {
  const bytes = await readMaybe(join(directory, digest), limit, label);
  if (bytes === null) return null;
  requireEvidence(sha256(bytes) === digest, 'EVIDENCE_INTEGRITY', `${label} ${digest} has different bytes`);
  return bytes;
}
