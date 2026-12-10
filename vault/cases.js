import { readdir } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import {
  boundedRead, decode, digestId, fields, identifier, integer, jsonBytes, MIB,
  parseJson, requireEvidence, sha256,
} from '../common/contracts.js';
import { CAPTURE_LIMIT } from '../capture/protocol.js';
import { ImageCatalog } from '../images/catalog.js';
import { attributeCapture } from '../resolve/attribution.js';
import { OPERATIONS_LIMIT, readOperationsCatalog } from '../resolve/operations.js';
import { traceWindow } from '../resolve/trace.js';
import { compareReleases } from '../review/compare.js';
import { POLICY_LIMIT, qualify, readPolicy } from '../review/qualification.js';
import { fetchObject, publishFile, readMaybe, storeObject } from './files.js';

const RESULT_LIMIT = 48 * MIB;
const RECEIPT_LIMIT = 2048;
export const MAX_REVISIONS = 1000;
const layout = {
  capture: [CAPTURE_LIMIT, 'raw capture'],
  policy: [POLICY_LIMIT, 'review policy'],
  operations: [OPERATIONS_LIMIT, 'operations catalog'],
  result: [RESULT_LIMIT, 'attribution and review'],
};

function receiptName(number) {
  return `${String(number).padStart(4, '0')}.json`;
}

function decodeJson(bytes, label) {
  return parseJson(decode(bytes, label), label);
}

function checkReceipt(bytes, caseId, revision, parent) {
  const receipt = fields(decodeJson(bytes, 'case receipt'),
    ['schema', 'caseId', 'revision', 'parent', 'run', 'release', 'capture', 'policy', 'operations', 'result'],
    'case receipt');
  requireEvidence(receipt.schema === 1 && receipt.caseId === caseId &&
    receipt.revision === revision && receipt.parent === parent &&
    bytes.equals(jsonBytes(receipt)), 'EVIDENCE_INTEGRITY',
  `receipt ${caseId}/${revision} disagrees with its place in history`);
  identifier(receipt.run, 'receipt run');
  identifier(receipt.release, 'receipt release');
  for (const type of ['capture', 'policy', 'result']) digestId(receipt[type], `receipt ${type}`);
  if (receipt.operations !== null) digestId(receipt.operations, 'receipt operations');
  return { ...receipt, digest: sha256(bytes) };
}

function equivalent(receipt, candidate) {
  return receipt.capture === candidate.capture && receipt.policy === candidate.policy &&
    receipt.operations === candidate.operations && receipt.result === candidate.result;
}

export function reviewSummary(record, report) {
  return {
    caseId: record.caseId,
    revision: record.revision,
    receipt: record.digest,
    run: record.run,
    release: record.release,
    outcome: report.qualification.outcome,
    operationsOutcome: operationsOutcome(report),
    sources: report.sources,
    phases: report.qualification.phases.map(phase => ({
      id: phase.id,
      profile: phase.profile,
      outcome: phase.outcome,
      reasons: phase.reasons,
      observed: phase.observed,
      lost: phase.lost,
      resolved: phase.resolved,
      completeStacks: phase.completeStacks,
      rates: phase.rates,
      watch: phase.watch,
      operationAssessment: phase.operationAssessment,
    })),
  };
}

function operationsOutcome(report) {
  const sections = report.qualification.phases
    .map(phase => phase.operationReview)
    .filter(Boolean);
  if (!sections.length) return null;
  return sections.every(section => section.operations.length === 0) ? 'no-confirmed-operations'
    : 'reviewed';
}

export class CaseVault {
  #root;
  #catalog;

  constructor(root) {
    this.#root = resolve(root);
    this.#catalog = new ImageCatalog(this.#root);
  }

  register(path) {
    return this.#catalog.register(path);
  }

  #case(caseId) {
    identifier(caseId, 'case id');
    return join(this.#root, 'cases', caseId);
  }

  #objects(type) {
    return join(this.#root, 'objects', type);
  }

  async #analysis(captureBytes, policyBytes, operationsCatalog = null, pins = null) {
    const policy = readPolicy(policyBytes);
    const attribution = await attributeCapture(
      captureBytes, this.#catalog.view(pins), operationsCatalog);
    return {
      schema: 1,
      header: attribution.header,
      seal: attribution.seal,
      sources: attribution.sources,
      operations: attribution.operations,
      policyDigest: sha256(policyBytes),
      qualification: qualify(attribution, policy),
    };
  }

  async #get(type, digest) {
    const [limit, label] = layout[type];
    const bytes = await fetchObject(this.#objects(type), digest, limit, label);
    requireEvidence(bytes !== null, 'EVIDENCE_INTEGRITY', `receipt references missing ${label} ${digest}`);
    return bytes;
  }

  async #put(type, bytes) {
    const [limit, label] = layout[type];
    requireEvidence(bytes.length <= limit, 'INPUT_LIMIT', `${label} exceeds ${limit} bytes`);
    return storeObject(this.#objects(type), bytes, limit, label);
  }

  async history(caseId) {
    const directory = this.#case(caseId);
    let names;
    try {
      names = await readdir(directory);
    } catch (error) {
      if (error.code === 'ENOENT') return [];
      throw error;
    }
    const revisions = names.filter(name => !name.startsWith('.stage-')).sort();
    requireEvidence(revisions.length <= MAX_REVISIONS, 'EVIDENCE_INTEGRITY', 'case exceeds the revision limit');
    const records = [];
    for (const [index, name] of revisions.entries()) {
      const revision = index + 1;
      requireEvidence(name === receiptName(revision), 'EVIDENCE_INTEGRITY',
        `case ${caseId} has a missing or unexpected revision at ${name}`);
      const bytes = await readMaybe(join(directory, name), RECEIPT_LIMIT, 'case receipt');
      requireEvidence(bytes, 'EVIDENCE_INTEGRITY', `case receipt ${name} disappeared during reading`);
      const parent = records[index - 1]?.digest ?? null;
      const record = checkReceipt(bytes, caseId, revision, parent);
      if (records.length) {
        const first = records[0];
        requireEvidence(first.run === record.run && first.release === record.release, 'EVIDENCE_INTEGRITY',
          `case ${caseId} changes run or release identity mid-history`);
      }
      records.push(record);
    }
    return records;
  }

  async #receipt(caseId, revision) {
    const records = await this.history(caseId);
    if (revision !== null) integer(revision, 'revision', 1, MAX_REVISIONS);
    const record = revision === null ? records.at(-1) : records[revision - 1];
    requireEvidence(record, 'CASE_NOT_FOUND', `case ${caseId} has no requested revision`);
    return record;
  }

  async #loadReport(record) {
    const bytes = await this.#get('result', record.result);
    const report = decodeJson(bytes, 'case analysis');
    requireEvidence(report.schema === 1 && report.header.run === record.run &&
      report.header.release === record.release && report.policyDigest === record.policy,
    'EVIDENCE_INTEGRITY', 'case analysis disagrees with the receipt identity');
    return report;
  }

  async commit(caseId, expectedRevision, capturePath, policyPath, operationsPath = null) {
    integer(expectedRevision, 'expected revision', 0, MAX_REVISIONS);
    const directory = this.#case(caseId);
    const [captureBytes, policyBytes] = await Promise.all([
      boundedRead(capturePath, CAPTURE_LIMIT, 'raw capture'),
      boundedRead(policyPath, POLICY_LIMIT, 'review policy'),
    ]);
    const operationsBytes = operationsPath === null
      ? null
      : await boundedRead(operationsPath, OPERATIONS_LIMIT, 'operations catalog');
    const operationsCatalog = operationsBytes === null
      ? null
      : readOperationsCatalog(operationsBytes);
    const report = await this.#analysis(captureBytes, policyBytes, operationsCatalog);
    const resultBytes = jsonBytes(report);
    const candidate = {
      schema: 1,
      caseId,
      run: report.header.run,
      release: report.header.release,
      capture: sha256(captureBytes),
      policy: sha256(policyBytes),
      operations: operationsBytes === null ? null : sha256(operationsBytes),
      result: sha256(resultBytes),
    };
    const records = await this.history(caseId);
    const latest = records.at(-1);
    if (latest) {
      requireEvidence(latest.run === candidate.run && latest.release === candidate.release,
        'CASE_IDENTITY', 'a correction must retain the original run and release');
      if ((expectedRevision === latest.revision || expectedRevision === latest.revision - 1) &&
        equivalent(latest, candidate)) {
        return { reused: true, ...reviewSummary(latest, await this.#loadReport(latest)) };
      }
    }
    requireEvidence(records.length === expectedRevision, 'STALE_REVISION',
      `expected revision ${expectedRevision}, current revision is ${records.length}`);
    requireEvidence(records.length < MAX_REVISIONS, 'INPUT_LIMIT', 'case already has the maximum revisions');
    await this.#put('capture', captureBytes);
    await this.#put('policy', policyBytes);
    if (operationsBytes !== null) await this.#put('operations', operationsBytes);
    await this.#put('result', resultBytes);
    const revision = expectedRevision + 1;
    const parent = latest?.digest ?? null;
    const receipt = { ...candidate, revision, parent };
    const receiptBytes = jsonBytes(receipt);
    const created = await publishFile(join(directory, receiptName(revision)), receiptBytes);
    if (!created) {
      const actual = await this.#receipt(caseId, revision);
      requireEvidence(actual.parent === parent && equivalent(actual, candidate), 'STALE_REVISION',
        `another capture or policy committed at revision ${revision}`);
      return { reused: true, ...reviewSummary(actual, await this.#loadReport(actual)) };
    }
    return { reused: false, ...reviewSummary({ ...receipt, digest: sha256(receiptBytes) }, report) };
  }

  async read(caseId, revision = null) {
    const receipt = await this.#receipt(caseId, revision);
    return { receipt, report: await this.#loadReport(receipt) };
  }

  async replay(caseId, revision = null) {
    const { receipt, report } = await this.read(caseId, revision);
    const [captureBytes, policyBytes] = await Promise.all([
      this.#get('capture', receipt.capture),
      this.#get('policy', receipt.policy),
    ]);
    const operationsBytes = receipt.operations === null
      ? null
      : await this.#get('operations', receipt.operations);
    const operationsCatalog = operationsBytes === null
      ? null
      : readOperationsCatalog(operationsBytes);
    const replayed = await this.#analysis(captureBytes, policyBytes, operationsCatalog, report.sources);
    requireEvidence(sha256(jsonBytes(replayed)) === receipt.result, 'EVIDENCE_INTEGRITY',
      'recomputed evidence differs from the recorded review');
    return { replayed: true, ...reviewSummary(receipt, replayed) };
  }

  async trace(caseId, revision, first, last) {
    const { receipt, report } = await this.read(caseId, revision);
    const capture = await this.#get('capture', receipt.capture);
    const timeline = await traceWindow(capture, this.#catalog.view(report.sources), first, last);
    requireEvidence(timeline.run === receipt.run && timeline.interval.sealedAt === report.seal.sequence,
      'EVIDENCE_INTEGRITY', 'trace window belongs to a different sealed capture');
    return { caseId, revision: receipt.revision, receipt: receipt.digest, ...timeline };
  }

  async compare(baseCase, baseRevision, candidateCase, candidateRevision) {
    const [base, candidate] = await Promise.all([
      this.read(baseCase, baseRevision),
      this.read(candidateCase, candidateRevision),
    ]);
    return {
      baseline: { caseId: baseCase, revision: base.receipt.revision, receipt: base.receipt.digest },
      candidate: { caseId: candidateCase, revision: candidate.receipt.revision, receipt: candidate.receipt.digest },
      ...compareReleases(base.report, candidate.report),
    };
  }
}
