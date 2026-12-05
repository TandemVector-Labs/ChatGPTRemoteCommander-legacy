// Private Commander delivery metadata. Never stores chat transcripts, credentials or raw tool arguments.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { gzipSync, gunzipSync } from 'node:zlib';
import { expandPathValue } from './platform.mjs';

export const OPAQUE_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export const DELIVERY_STATES = Object.freeze(['COMPLETED_UNDELIVERED', 'DELIVERY_PENDING', 'DELIVERED', 'TRANSPORT_RECEIPT', 'DEAD_LETTER']);
const KINDS = new Set(['COMPLETED', 'FAILED', 'UNCERTAIN', 'WAITING_INPUT', 'BLOCKED', 'EXHAUSTED', 'CANCELLED', 'PAUSED']);
const SOURCE_KINDS = new Set(['tool', 'operation', 'project']);
const MAX_ARTIFACT_BYTES = 16 * 1024 * 1024;
const MAX_CHUNK_BYTES = 16 * 1024;
const MAX_DELIVERY_ATTEMPTS = 10;
const WORKER_ID = /^cw_[a-f0-9]{64}$/;
const WORKER_KEY_ID = /^[a-f0-9]{64}$/;
const fail = code => { throw Object.assign(new Error(code), { deliveryCode: code }); };
function trustedWorkerIdentity(input) {
  if (input === null || input === undefined) return null;
  if (!input || typeof input !== 'object' || Array.isArray(input)
    || Object.getPrototypeOf(input) !== Object.prototype
    || Reflect.ownKeys(input).length !== 3)
    fail('DELIVERY_INVALID_WORKER_IDENTITY');
  const read = key => {
    const d = Object.getOwnPropertyDescriptor(input,key);
    if (!d || !d.enumerable || !Object.hasOwn(d,'value'))
      fail('DELIVERY_INVALID_WORKER_IDENTITY');
    return d.value;
  };
  const workerId=read('workerId'),workerKeyId=read('workerKeyId');
  const workerGrantRevision=read('workerGrantRevision');
  if (typeof workerId !== 'string' || !WORKER_ID.test(workerId)
    || typeof workerKeyId !== 'string' || !WORKER_KEY_ID.test(workerKeyId)
    || !Number.isSafeInteger(workerGrantRevision) || workerGrantRevision < 1)
    fail('DELIVERY_INVALID_WORKER_IDENTITY');
  return Object.freeze({workerId,workerKeyId,workerGrantRevision});
}

// Exact, source-only V1-05 root-lease scope carried across V1-06 receipts.
// A syntactically valid scope is not authority: the original Host must compare
// it against a live WorkflowStore lease before signing and publishing a receipt.
const ID=/^[a-z][a-z0-9_-]{0,63}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const SHA=/^[a-f0-9]{64}$/;
const FIELDS=Object.freeze([
  'workflowId','stepId','operationId','rootFingerprint',
  'revision','leaseId','fencingToken'
]);
const invalidScope=()=>fail('DELIVERY_WORKFLOW_SCOPE_INVALID');
export function trustedWorkflowScope(input){
  if(!input||typeof input!=='object'||Array.isArray(input)
    ||Object.getPrototypeOf(input)!==Object.prototype
    ||Reflect.ownKeys(input).length!==FIELDS.length)invalidScope();
  const output={};
  for(const key of FIELDS){
    const descriptor=Object.getOwnPropertyDescriptor(input,key);
    if(!descriptor||descriptor.enumerable!==true
      ||!Object.hasOwn(descriptor,'value'))invalidScope();
    output[key]=descriptor.value;
  }
  if(!ID.test(output.workflowId)||!ID.test(output.stepId)
    ||!UUID.test(output.operationId)
    ||!SHA.test(output.rootFingerprint)||!SHA.test(output.leaseId)
    ||!Number.isSafeInteger(output.revision)||output.revision<1
    ||!Number.isSafeInteger(output.fencingToken)||output.fencingToken<1)invalidScope();
  return Object.freeze(output);
}

export function opaqueId(value) {
  if (typeof value !== 'string' || !OPAQUE_ID.test(value)) fail('DELIVERY_INVALID_ID');
  return value;
}
export function stableJson(value) {
  if (Array.isArray(value)) return '[' + value.map(v => stableJson(v) ?? 'null').join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().filter(k => value[k] !== undefined)
      .map(k => JSON.stringify(k) + ':' + stableJson(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}
export const digest = value => createHash('sha256').update(value).digest('hex');
const integer = (value, fallback, min, max) => {
  const n = value === undefined ? fallback : value;
  if (!Number.isSafeInteger(n) || n < min || n > max) fail('DELIVERY_INVALID_LIMIT');
  return n;
};
function noLinks(target) {
  let cursor = path.parse(target).root;
  for (const part of path.resolve(target).slice(cursor.length).split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, part);
    try {
      if (fs.lstatSync(cursor).isSymbolicLink()) fail('DELIVERY_STATE_ALIAS');
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
}
function regular(target) {
  noLinks(target);
  const stat = fs.lstatSync(target);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) fail('DELIVERY_STATE_ALIAS');
  return stat;
}
// Security-sensitive reads must retain the full 64-bit filesystem identity.
// Number-based ino/dev and millisecond timestamps can alias on Windows NTFS
// and miss a same-content file replacement between the path/FD checks.
function regularPinned(target) {
  noLinks(target);
  const stat = fs.lstatSync(target, {bigint:true});
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n) fail('DELIVERY_STATE_ALIAS');
  return stat;
}
function samePinned(a,b) {
  return a.isFile() && a.nlink === 1n && a.dev === b.dev && a.ino === b.ino
    && a.size === b.size && a.mode === b.mode
    && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}
// Validate the open descriptor and the current pathname before returning bytes.
// A separate lstat + readFile(path) can follow a substituted file or FIFO.
function readPinnedArtifactFile(target, maxBytes, {allowMissing = false} = {}) {
  let fd;
  try {
    const flags=fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0)|(fs.constants.O_NONBLOCK??0);
    try { fd=fs.openSync(target,flags); }
    catch(error) {
      if(allowMissing&&error?.code==='ENOENT')return null;
      throw error;
    }
    const opened=fs.fstatSync(fd,{bigint:true}),first=regularPinned(target);
    if(opened.size<1n||opened.size>BigInt(maxBytes)||!samePinned(opened,first))
      fail('DELIVERY_ARTIFACT_CHANGED');
    const bytes=Buffer.alloc(Number(opened.size));
    let offset=0;
    while(offset<bytes.length){
      const count=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);
      if(!count)break;
      offset+=count;
    }
    const after=fs.fstatSync(fd,{bigint:true}),current=regularPinned(target);
    if(offset!==bytes.length||!samePinned(after,opened)||!samePinned(current,opened))
      fail('DELIVERY_ARTIFACT_CHANGED');
    return bytes;
  }catch(error){
    if(error?.deliveryCode)throw error;
    fail('DELIVERY_ARTIFACT_CHANGED');
  }finally{if(fd!==undefined)fs.closeSync(fd);}
}
function within(root, target) {
  const relative = path.relative(root, target);
  return relative === '' || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative));
}
export function stableDeliveryScope(config, profileOverride) {
  const profile = String(profileOverride ?? config.instance?.profile ?? config.capabilityProfile?.id ?? 'default');
  const deviceName = String(config.deviceName ?? os.hostname());
  return digest(stableJson({ deviceName, profile }));
}
export function deliveryLocation(config, configPath) {
  const legacyScope = digest(stableJson({ configPath: path.resolve(configPath), profile: config.instance?.profile ?? 'default' }));
  const configuredScope = config.durableDelivery?.scope;
  const scope = configuredScope === undefined ? legacyScope : opaqueId(configuredScope);
  const configured = config.durableDelivery?.directory;
  // Delivery metadata is intentionally not colocated with project/workflow/operation
  // directories. Those may be project-owned or portable. Candidate builders pin the
  // active production directory + scope explicitly so route/config-path rotation does
  // not split durable state; legacy ad-hoc configs keep path-derived isolation.
  const base = configured ? path.resolve(expandPathValue(configured))
    : path.join(os.homedir(), '.chatgpt-remote-commander', 'delivery', scope);
  return { directory: base, scope, legacyScope, forbiddenRoots: config.allowedRoots ?? [] };
}

export class DeliveryStore {
  constructor({ directory, scope = 'default', forbiddenRoots = [] }) {
    opaqueId(scope);
    if (typeof directory !== 'string' || !path.isAbsolute(directory) || /^(?:\\\\|\/\/)/.test(directory)) {
      fail('DELIVERY_PRIVATE_LOCAL_DIRECTORY_REQUIRED');
    }
    noLinks(directory);
    for (const root of forbiddenRoots) {
      if (within(path.resolve(root), path.resolve(directory))) fail('DELIVERY_STORE_INSIDE_PROJECT');
    }
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.directory = fs.realpathSync.native(directory);
    this.scope = scope;
    this.closed = false;
    const location = path.join(this.directory, 'delivery.sqlite');
    for (const suffix of ['', '-journal', '-wal', '-shm']) {
      if (fs.existsSync(location + suffix)) regular(location + suffix);
    }
    this.db = new DatabaseSync(location, { allowExtension: false });
    fs.chmodSync(location, 0o600);
    this.db.exec('PRAGMA busy_timeout=3000; PRAGMA trusted_schema=OFF; PRAGMA synchronous=EXTRA;');
    if (this.db.prepare('PRAGMA journal_mode').get().journal_mode !== 'delete') {
      this.db.close();
      fail('DELIVERY_JOURNAL_MODE');
    }
    const version = this.db.prepare('PRAGMA user_version').get().user_version;
    if (version > 1) { this.db.close(); fail('DELIVERY_SCHEMA_TOO_NEW'); }
    this.db.exec(`CREATE TABLE IF NOT EXISTS deliveries (
      seq INTEGER PRIMARY KEY AUTOINCREMENT,
      scope TEXT NOT NULL,
      id TEXT NOT NULL,
      event_key TEXT NOT NULL,
      correlation TEXT NOT NULL,
      payload TEXT NOT NULL,
      result_hash TEXT NOT NULL,
      state TEXT NOT NULL,
      attempt TEXT,
      lease_until INTEGER,
      attempts INTEGER NOT NULL DEFAULT 0,
      receipt TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      UNIQUE(scope,id),
      UNIQUE(scope,event_key));
      CREATE INDEX IF NOT EXISTS delivery_inbox ON deliveries(scope,correlation,seq);
      CREATE TABLE IF NOT EXISTS requests (
      scope TEXT NOT NULL,
      request_id TEXT NOT NULL,
      job_id TEXT NOT NULL,
      correlation TEXT NOT NULL,
      input_hash TEXT NOT NULL,
      tool TEXT NOT NULL,
      status TEXT NOT NULL,
      owner_pid INTEGER NOT NULL,
      deadline INTEGER NOT NULL,
      delivery_id TEXT,
      created_at TEXT NOT NULL,
      PRIMARY KEY(scope,request_id),
      UNIQUE(scope,job_id));
      PRAGMA user_version=1;`);
  }
  close() {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      try { this.db.exec('ROLLBACK'); } catch {}
      throw error;
    }
  }
  decode(row) {
    if (!row) fail('DELIVERY_NOT_FOUND');
    return {
      deliveryId: row.id, cursor: row.seq, ...JSON.parse(row.payload), resultHash: row.result_hash,
      state: row.state, attemptId: row.attempt, leaseUntil: row.lease_until, attempts: row.attempts,
      receiptId: row.receipt, createdAt: row.created_at, updatedAt: row.updated_at
    };
  }
  get(deliveryId, correlationId) {
    opaqueId(deliveryId);
    if (correlationId !== undefined) opaqueId(correlationId);
    const item = this.decode(this.db.prepare('SELECT * FROM deliveries WHERE scope=? AND id=?').get(this.scope, deliveryId));
    if (correlationId !== undefined && item.correlationId !== correlationId) fail('DELIVERY_CORRELATION_MISMATCH');
    return item;
  }
  publish({ eventKey, correlationId, source, sourceId, kind, code = kind, artifact = null, bindingId = null, originReceiptHash = null, workerIdentity = null, workflowScope = null }) {
    opaqueId(eventKey); opaqueId(correlationId); opaqueId(sourceId); opaqueId(code);
    if (!SOURCE_KINDS.has(source) || !KINDS.has(kind)) fail('DELIVERY_INVALID_EVENT');
    if (bindingId !== null && (typeof bindingId !== 'string' || !/^[a-f0-9]{32,64}$/.test(bindingId)))
      fail('DELIVERY_INVALID_CONSENT_EPOCH');
    if (originReceiptHash !== null && (typeof originReceiptHash !== 'string' || !/^[a-f0-9]{64}$/.test(originReceiptHash)))
      fail('DELIVERY_INVALID_ORIGIN_RECEIPT_HASH');
    const verifiedWorkerIdentity = trustedWorkerIdentity(workerIdentity);
    const verifiedWorkflowScope=workflowScope===null?null:trustedWorkflowScope(workflowScope);
    if(verifiedWorkflowScope!==null && originReceiptHash===null)
      fail('DELIVERY_WORKFLOW_SCOPE_REQUIRES_ORIGIN_RECEIPT');
    if (originReceiptHash !== null && !verifiedWorkerIdentity)
      fail('DELIVERY_WORKER_IDENTITY_REQUIRED');
    if (originReceiptHash === null && verifiedWorkerIdentity)
      fail('DELIVERY_WORKER_IDENTITY_REQUIRES_ORIGIN_RECEIPT');
    if (artifact && (
      !/^[a-f0-9]{64}$/.test(artifact.id) || !/^[a-f0-9]{64}$/.test(artifact.sha256) ||
      artifact.id !== artifact.sha256 || !Number.isSafeInteger(artifact.bytes) ||
      artifact.bytes < 0 || artifact.bytes > MAX_ARTIFACT_BYTES
    )) fail('DELIVERY_INVALID_ARTIFACT');
    const payload = stableJson({
      correlationId, source, sourceId, kind, code,
      ...(bindingId === null ? {} : { bindingEpochHash:digest(bindingId) }),
      ...(originReceiptHash === null ? {} : { originReceiptHash }),
      ...(verifiedWorkerIdentity === null ? {} : { workerIdentity:verifiedWorkerIdentity }),
      ...(verifiedWorkflowScope === null ? {} : {workflowScope:verifiedWorkflowScope}),
      artifact: artifact ? { id: artifact.id, sha256: artifact.sha256, bytes: artifact.bytes } : null
    });
    const resultHash = digest(payload), now = new Date().toISOString();
    this.db.prepare(`INSERT OR IGNORE INTO deliveries(
      scope,id,event_key,correlation,payload,result_hash,state,created_at,updated_at)
      VALUES(?,?,?,?,?,?,'COMPLETED_UNDELIVERED',?,?)`)
      .run(this.scope, randomUUID(), eventKey, correlationId, payload, resultHash, now, now);
    const row = this.db.prepare('SELECT * FROM deliveries WHERE scope=? AND event_key=?').get(this.scope, eventKey);
    if (row.result_hash !== resultHash) fail('DELIVERY_EVENT_CONFLICT');
    return this.decode(row);
  }
  list({ after = 0, limit = 20, correlationId, includeDelivered = false, bindingEpochHash } = {}) {
    integer(after, 0, 0, Number.MAX_SAFE_INTEGER); integer(limit, 20, 1, 50);
    if (correlationId !== undefined) opaqueId(correlationId);
    if (bindingEpochHash !== undefined && (typeof bindingEpochHash !== 'string'
      || !/^[a-f0-9]{64}$/.test(bindingEpochHash))) fail('DELIVERY_INVALID_CONSENT_EPOCH');
    const rows = this.db.prepare(`SELECT * FROM deliveries WHERE scope=? AND seq>?
      AND (? IS NULL OR correlation=?)
      AND (? IS NULL OR json_extract(payload,'$.bindingEpochHash')=?)
      AND (?=1 OR state NOT IN ('DELIVERED','TRANSPORT_RECEIPT')) ORDER BY seq LIMIT ?`)
      .all(this.scope, after, correlationId ?? null, correlationId ?? null,
        bindingEpochHash ?? null, bindingEpochHash ?? null, includeDelivered ? 1 : 0, limit + 1);
    const items = rows.slice(0, limit).map(row => this.decode(row));
    return { items, nextCursor: rows.length > limit ? items.at(-1)?.cursor ?? null : null };
  }
  claim({ deliveryId, correlationId, attemptId, leaseMs = 60000 }) {
    opaqueId(correlationId); opaqueId(attemptId); integer(leaseMs, 60000, 1000, 300000);
    return this.transaction(() => {
      const item = this.get(deliveryId, correlationId);
      if (item.state === 'DELIVERED') {
        if (item.attemptId !== attemptId) fail('DELIVERY_ATTEMPT_CONFLICT');
        return { ...item, claimed: false, alreadyDelivered: true };
      }
      if (item.state === 'TRANSPORT_RECEIPT') return { ...item, claimed: false, transportReceipt: true };
      if (item.state === 'DEAD_LETTER') return { ...item, claimed: false };
      if (item.attemptId === attemptId) return { ...item, claimed: true };
      if (item.state === 'DELIVERY_PENDING' && item.leaseUntil > Date.now()) fail('DELIVERY_CLAIM_BUSY');
      if (item.attempts >= MAX_DELIVERY_ATTEMPTS) {
        this.db.prepare("UPDATE deliveries SET state='DEAD_LETTER',updated_at=? WHERE scope=? AND id=?")
          .run(new Date().toISOString(), this.scope, deliveryId);
        return { ...this.get(deliveryId, correlationId), claimed: false };
      }
      this.db.prepare(`UPDATE deliveries
        SET state='DELIVERY_PENDING',attempt=?,lease_until=?,attempts=attempts+1,updated_at=?
        WHERE scope=? AND id=?`)
        .run(attemptId, Date.now() + leaseMs, new Date().toISOString(), this.scope, deliveryId);
      return { ...this.get(deliveryId, correlationId), claimed: true };
    });
  }
  ack({ deliveryId, correlationId, attemptId }) {
    opaqueId(correlationId); opaqueId(attemptId);
    return this.transaction(() => {
      const item = this.get(deliveryId, correlationId);
      if (item.attemptId !== attemptId) fail('DELIVERY_ATTEMPT_CONFLICT');
      if (item.state === 'DELIVERED') return item;
      if (item.state !== 'DELIVERY_PENDING') fail('DELIVERY_NOT_CLAIMED');
      this.db.prepare(`UPDATE deliveries
        SET state='DELIVERED',receipt=?,lease_until=NULL,updated_at=?
        WHERE scope=? AND id=?`)
        .run(randomUUID(), new Date().toISOString(), this.scope, deliveryId);
      return this.get(deliveryId, correlationId);
    });
  }
  artifactPaths(id) {
    if (!/^[a-f0-9]{64}$/.test(id)) fail('DELIVERY_INVALID_ARTIFACT');
    const dir = path.join(this.directory, 'artifacts', this.scope);
    noLinks(dir); fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    return {
      plain: path.join(dir, id + '.json'),
      archive: path.join(dir, id + '.json.gz')
    };
  }
  artifactPath(id) {
    return this.artifactPaths(id).plain;
  }
  readArchivedArtifact(target, ref) {
    let bytes;
    try { bytes = gunzipSync(readPinnedArtifactFile(target, MAX_ARTIFACT_BYTES + 1024 * 1024),
      { maxOutputLength: MAX_ARTIFACT_BYTES + 1 }); }
    catch { fail('DELIVERY_ARTIFACT_CHANGED'); }
    if (bytes.length !== ref.bytes || digest(bytes) !== ref.sha256) fail('DELIVERY_ARTIFACT_CHANGED');
    return bytes;
  }
  writeArtifact(result) {
    const bytes = Buffer.from(JSON.stringify(result) ?? 'null');
    if (bytes.length > MAX_ARTIFACT_BYTES) fail('DELIVERY_ARTIFACT_TOO_LARGE');
    const sha256 = digest(bytes), targets = this.artifactPaths(sha256);
    const existing = readPinnedArtifactFile(targets.plain, MAX_ARTIFACT_BYTES, {allowMissing: true});
    if (existing !== null) {
      if (existing.length !== bytes.length || digest(existing) !== sha256) fail('DELIVERY_ARTIFACT_CHANGED');
      return { id: sha256, sha256, bytes: bytes.length };
    }
    if (fs.existsSync(targets.archive)) {
      this.readArchivedArtifact(targets.archive, { bytes: bytes.length, sha256 });
      return { id: sha256, sha256, bytes: bytes.length };
    }
    let fd;
    try {
      fd = fs.openSync(targets.plain, 'wx', 0o600);
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;
      const existing = readPinnedArtifactFile(targets.plain, MAX_ARTIFACT_BYTES);
      if (existing.length !== bytes.length || digest(existing) !== sha256) fail('DELIVERY_ARTIFACT_CHANGED');
      return { id: sha256, sha256, bytes: bytes.length };
    }
    try { fs.writeFileSync(fd, bytes); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    if (process.platform !== 'win32') {
      const parent = fs.openSync(path.dirname(targets.plain), 'r');
      try { fs.fsyncSync(parent); } finally { fs.closeSync(parent); }
    }
    const stat = regular(targets.plain);
    if (stat.size !== bytes.length || digest(readPinnedArtifactFile(targets.plain, MAX_ARTIFACT_BYTES)) !== sha256) fail('DELIVERY_ARTIFACT_CHANGED');
    return { id: sha256, sha256, bytes: bytes.length };
  }
  readArtifact({ deliveryId, correlationId, offset = 0, maxBytes = MAX_CHUNK_BYTES }) {
    opaqueId(correlationId); integer(offset, 0, 0, Number.MAX_SAFE_INTEGER);
    integer(maxBytes, MAX_CHUNK_BYTES, 1, MAX_CHUNK_BYTES);
    const item = this.get(deliveryId, correlationId), ref = item.artifact;
    if (!ref) fail('DELIVERY_NO_ARTIFACT');
    const targets = this.artifactPaths(ref.id);
    let fd;
    try {
      fd = fs.openSync(targets.plain, fs.constants.O_RDONLY
        | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    if (fd !== undefined) {
      try {
        const opened = fs.fstatSync(fd,{bigint:true}), before = regularPinned(targets.plain);
        if(!samePinned(opened,before))fail('DELIVERY_STATE_ALIAS');
        if(opened.size!==BigInt(ref.bytes))fail('DELIVERY_ARTIFACT_CHANGED');
        const length = Math.min(maxBytes, Math.max(0, ref.bytes - offset)), chunk = Buffer.alloc(length);
        const count = length ? fs.readSync(fd, chunk, 0, length, offset) : 0;
        const after = fs.fstatSync(fd,{bigint:true}), current = regularPinned(targets.plain);
        if (count !== length || after.size !== BigInt(ref.bytes)
          || !samePinned(after,opened) || !samePinned(current,after))
          fail('DELIVERY_ARTIFACT_CHANGED');
        return {
          deliveryId, artifactId: ref.id, sha256: ref.sha256, bytes: ref.bytes, offset,
          encoding: 'base64', data: chunk.toString('base64'), chunkSha256: digest(chunk),
          nextOffset: offset + count < ref.bytes ? offset + count : null
        };
      } finally { fs.closeSync(fd); }
    }
    if (!fs.existsSync(targets.archive)) fail('DELIVERY_ARTIFACT_CHANGED');
    const bytes = this.readArchivedArtifact(targets.archive, ref);
    const end = Math.min(bytes.length, offset + maxBytes), chunk = bytes.subarray(offset, end);
    return {
      deliveryId, artifactId: ref.id, sha256: ref.sha256, bytes: ref.bytes, offset,
      encoding: 'base64', data: chunk.toString('base64'), chunkSha256: digest(chunk),
      nextOffset: end < bytes.length ? end : null, archived: true
    };
  }
  artifactStorage() {
    const dir = path.join(this.directory, 'artifacts', this.scope);
    let plainBytes = 0, archivedBytes = 0, plainCount = 0, archivedCount = 0;
    try {
      noLinks(dir);
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        const target = path.join(dir, entry.name);
        const info = regular(target);
        if (/^[a-f0-9]{64}\.json$/.test(entry.name)) { plainBytes += info.size; plainCount += 1; }
        else if (/^[a-f0-9]{64}\.json\.gz$/.test(entry.name)) { archivedBytes += info.size; archivedCount += 1; }
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    let databaseBytes = 0;
    for (const suffix of ['', '-journal', '-wal', '-shm']) {
      const target = path.join(this.directory, 'delivery.sqlite' + suffix);
      try { databaseBytes += regular(target).size; }
      catch (error) { if (error?.code !== 'ENOENT') throw error; }
    }
    const oldest = this.db.prepare(
      "SELECT min(created_at) AS created_at FROM deliveries WHERE scope=? AND state IN ('COMPLETED_UNDELIVERED','DELIVERY_PENDING')"
    ).get(this.scope).created_at ?? null;
    const rows = this.db.prepare(
      "SELECT payload,state FROM deliveries WHERE scope=? AND state IN ('COMPLETED_UNDELIVERED','DELIVERED','TRANSPORT_RECEIPT')"
    ).all(this.scope);
    const candidates = new Map();
    for (const row of rows) {
      const payload = JSON.parse(row.payload);
      if (payload.kind === 'COMPLETED' && payload.artifact) candidates.set(payload.artifact.id, payload.artifact.bytes);
    }
    let archiveCandidateBytes = 0;
    for (const [id, bytes] of candidates) {
      const plain = path.join(dir, id + '.json');
      if (fs.existsSync(plain)) archiveCandidateBytes += bytes;
    }
    return {
      databaseBytes, plainArtifactBytes: plainBytes, archivedArtifactBytes: archivedBytes,
      plainArtifacts: plainCount, archivedArtifacts: archivedCount,
      oldestPendingCreatedAt: oldest, archiveCandidateBytes
    };
  }
  compact({ minAgeMs = 24 * 60 * 60 * 1000, limit = 50 } = {}) {
    integer(minAgeMs, 24 * 60 * 60 * 1000, 0, 365 * 24 * 60 * 60 * 1000);
    integer(limit, 50, 1, 100);
    const cutoff = new Date(Date.now() - minAgeMs).toISOString();
    const rows = this.db.prepare(
      "SELECT * FROM deliveries WHERE scope=? AND state IN ('COMPLETED_UNDELIVERED','DELIVERED','TRANSPORT_RECEIPT') AND created_at<=? AND payload LIKE ? ORDER BY seq LIMIT ?"
    ).all(this.scope, cutoff, '%"kind":"COMPLETED"%', Math.min(10000, limit * 100));
    const seen = new Set();
    let scanned = 0, archived = 0, alreadyArchived = 0, bytesBefore = 0, bytesAfter = 0;
    for (const row of rows) {
      const item = this.decode(row);
      if (item.kind !== 'COMPLETED' || !item.artifact || seen.has(item.artifact.id)) continue;
      seen.add(item.artifact.id);
      const ref = item.artifact, targets = this.artifactPaths(ref.id);
      if (!fs.existsSync(targets.plain)) {
        if (fs.existsSync(targets.archive)) {
          this.readArchivedArtifact(targets.archive, ref);
          alreadyArchived += 1;
        }
        continue;
      }
      if (scanned >= limit) break;
      scanned += 1;
      const before = regular(targets.plain);
      if (before.size !== ref.bytes) fail('DELIVERY_ARTIFACT_CHANGED');
      const bytes = readPinnedArtifactFile(targets.plain, MAX_ARTIFACT_BYTES);
      if (digest(bytes) !== ref.sha256) fail('DELIVERY_ARTIFACT_CHANGED');
      const compressed = gzipSync(bytes, { level: 9 });
      const temp = targets.archive + '.tmp-' + process.pid + '-' + randomUUID();
      const fd = fs.openSync(temp, 'wx', 0o600);
      try { fs.writeFileSync(fd, compressed); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      try {
        const verify = gunzipSync(fs.readFileSync(temp), { maxOutputLength: MAX_ARTIFACT_BYTES + 1 });
        if (verify.length !== ref.bytes || digest(verify) !== ref.sha256) fail('DELIVERY_ARTIFACT_CHANGED');
        if (fs.existsSync(targets.archive)) {
          this.readArchivedArtifact(targets.archive, ref);
          fs.rmSync(temp, { force: true });
        } else {
          fs.renameSync(temp, targets.archive);
          this.readArchivedArtifact(targets.archive, ref);
        }
        bytesBefore += before.size;
        bytesAfter += regular(targets.archive).size;
        fs.rmSync(targets.plain);
        archived += 1;
      } catch (error) {
        try { fs.rmSync(temp, { force: true }); } catch {}
        throw error;
      }
    }
    return {
      scanned, archived, alreadyArchived,
      bytesBefore, bytesAfter, reclaimedBytes: Math.max(0, bytesBefore - bytesAfter),
      logicalStateChanged: false, acknowledgementSynthesized: false
    };
  }
  reserve({ requestId, correlationId = requestId, tool, inputHash, durationMs = 3600000 }) {
    opaqueId(requestId); opaqueId(correlationId); opaqueId(tool);
    integer(durationMs, 3600000, 1000, 24 * 60 * 60 * 1000);
    if (!/^[a-f0-9]{64}$/.test(inputHash)) fail('DELIVERY_INVALID_HASH');
    return this.transaction(() => {
      const previous = this.db.prepare('SELECT * FROM requests WHERE scope=? AND request_id=?').get(this.scope, requestId);
      if (previous) {
        if (previous.input_hash !== inputHash || previous.correlation !== correlationId || previous.tool !== tool) fail('REQUEST_ID_CONFLICT');
        return { ...this.request(requestId), duplicate: true };
      }
      this.db.prepare("INSERT INTO requests VALUES(?,?,?,?,?,?,'RUNNING',?,?,NULL,?)")
        .run(this.scope, requestId, randomUUID(), correlationId, inputHash, tool, process.pid,
          Date.now() + durationMs, new Date().toISOString());
      return { ...this.request(requestId), duplicate: false };
    });
  }
  request(requestId) {
    opaqueId(requestId);
    const row = this.db.prepare('SELECT * FROM requests WHERE scope=? AND request_id=?').get(this.scope, requestId);
    if (!row) fail('DELIVERY_REQUEST_NOT_FOUND');
    return {
      requestId: row.request_id, jobId: row.job_id, correlationId: row.correlation,
      tool: row.tool, status: row.status, deliveryId: row.delivery_id
    };
  }
  finish(requestId, result, kind = 'COMPLETED') {
    const request = this.request(requestId);
    if (request.status === 'COMPLETED' || request.status === 'UNCERTAIN') {
      return request.deliveryId ? this.get(request.deliveryId, request.correlationId) : null;
    }
    const artifact = this.writeArtifact(result);
    return this.transaction(() => {
      const event = this.publish({
        eventKey: 'tool:' + request.jobId + ':final',
        correlationId: request.correlationId, source: 'tool', sourceId: request.jobId, kind, artifact
      });
      this.db.prepare("UPDATE requests SET status='COMPLETED',delivery_id=? WHERE scope=? AND request_id=?")
        .run(event.deliveryId, this.scope, requestId);
      return event;
    });
  }
  recover(limit = 50) {
    integer(limit, 50, 1, 100);
    const rows = this.db.prepare("SELECT * FROM requests WHERE scope=? AND status='RUNNING' ORDER BY created_at LIMIT ?")
      .all(this.scope, limit);
    let recovered = 0;
    for (const row of rows) {
      let alive = true;
      try { process.kill(row.owner_pid, 0); } catch (error) { if (error.code === 'ESRCH') alive = false; }
      if (alive && Date.now() < row.deadline) continue;
      this.transaction(() => {
        const event = this.publish({
          eventKey: 'tool:' + row.job_id + ':uncertain',
          correlationId: row.correlation, source: 'tool', sourceId: row.job_id,
          kind: 'UNCERTAIN', code: 'RECONCILE_BEFORE_NEW_REQUEST'
        });
        this.db.prepare(`UPDATE requests SET status='UNCERTAIN',delivery_id=?
          WHERE scope=? AND request_id=? AND status='RUNNING'`)
          .run(event.deliveryId, this.scope, row.request_id);
      });
      recovered += 1;
    }
    return { recovered };
  }
  reclassifyTransportReceipts({ limit = 1000 } = {}) {
    integer(limit, 1000, 1, 10000);
    const rows = this.db.prepare(`SELECT * FROM deliveries
      WHERE scope=? AND state='COMPLETED_UNDELIVERED' AND attempts=0
        AND correlation LIKE 'transport-%' AND event_key LIKE 'operation:%'
      ORDER BY seq LIMIT ?`).all(this.scope, limit);
    let scanned = 0, reclassified = 0;
    const now = new Date().toISOString();
    this.transaction(() => {
      for (const row of rows) {
        scanned += 1;
        let item;
        try { item = this.decode(row); } catch { continue; }
        if (item.source !== 'operation') continue;
        if (!/^transport-[a-f0-9]{64}$/.test(item.correlationId ?? '')) continue;
        if (!String(row.event_key ?? '').startsWith('operation:')) continue;
        const changed = this.db.prepare(`UPDATE deliveries
          SET state='TRANSPORT_RECEIPT',updated_at=?
          WHERE scope=? AND id=? AND state='COMPLETED_UNDELIVERED' AND attempts=0`)
          .run(now, this.scope, item.deliveryId).changes;
        reclassified += Number(changed ?? 0);
      }
    });
    return {
      scanned, reclassified, pendingAfter: this.summary().pending,
      logicalStateChanged: reclassified > 0, acknowledgementSynthesized: false, artifactsDeleted: 0
    };
  }
  pendingIdentityCounts() {
    // Epoch-bound means only that the publisher recorded an immutable consent
    // epoch. It does NOT imply that the epoch is the currently authorized one.
    // Keep legacy/unbound backlog visible without making it replay-eligible.
    const counts=this.db.prepare(`SELECT
      COALESCE(SUM(CASE WHEN json_type(payload,'$.bindingEpochHash') IS NULL THEN 1 ELSE 0 END),0) AS unbound,
      COALESCE(SUM(CASE WHEN json_type(payload,'$.bindingEpochHash')='text' THEN 1 ELSE 0 END),0) AS epochBound
      FROM deliveries WHERE scope=? AND state IN ('COMPLETED_UNDELIVERED','DELIVERY_PENDING')`)
      .get(this.scope);
    return Object.freeze({unbound:counts.unbound,epochBound:counts.epochBound});
  }
  beacon(limit = 5) {
    integer(limit, 5, 1, 10);
    const items = this.db.prepare(`SELECT * FROM deliveries
      WHERE scope=? AND state NOT IN ('DELIVERED','TRANSPORT_RECEIPT')
      ORDER BY seq DESC LIMIT ?`).all(this.scope, limit).map(row => {
        const item = this.decode(row);
        return {
          deliveryId: item.deliveryId,
          cursor: item.cursor,
          correlationId: item.correlationId,
          source: item.source,
          sourceId: item.sourceId,
          kind: item.kind,
          code: item.code,
          state: item.state,
          artifact: item.artifact ? { bytes: item.artifact.bytes, sha256: item.artifact.sha256 } : null,
          createdAt: item.createdAt,
          updatedAt: item.updatedAt
        };
      });
    const counts = Object.fromEntries(
      this.db.prepare('SELECT state,count(*) AS n FROM deliveries WHERE scope=? GROUP BY state')
        .all(this.scope).map(row => [row.state, row.n])
    );
    return {
      pending: (counts.COMPLETED_UNDELIVERED ?? 0) + (counts.DELIVERY_PENDING ?? 0),
      transportReceipts: counts.TRANSPORT_RECEIPT ?? 0,
      pendingByBinding: this.pendingIdentityCounts(),
      deadLetter: counts.DEAD_LETTER ?? 0,
      items,
      hostWakeAvailable: false,
      identityBoundary: 'TRUSTED_PROFILE_NOT_AUTHENTICATED_CHAT'
    };
  }
  summary() {
    const counts = Object.fromEntries(
      this.db.prepare('SELECT state,count(*) AS n FROM deliveries WHERE scope=? GROUP BY state')
        .all(this.scope).map(row => [row.state, row.n])
    );
    return {
      durable: true, schema: 1, scope: this.scope, counts,
      pending: (counts.COMPLETED_UNDELIVERED ?? 0) + (counts.DELIVERY_PENDING ?? 0),
      transportReceipts: counts.TRANSPORT_RECEIPT ?? 0,
      pendingByBinding: this.pendingIdentityCounts(),
      deadLetter: counts.DEAD_LETTER ?? 0,
      unfinishedRequests: this.db.prepare("SELECT count(*) AS n FROM requests WHERE scope=? AND status='RUNNING'")
        .get(this.scope).n,
      identityBoundary: 'TRUSTED_PROFILE_NOT_AUTHENTICATED_CHAT',
      rawArgumentsStored: false, maxArtifactBytes: MAX_ARTIFACT_BYTES, maxChunkBytes: MAX_CHUNK_BYTES
    };
  }
  health() {
    // Aggregate metadata only: never disclose correlation IDs, result text, or
    // artifact content in an unscoped global health response.
    const pending = "WHERE scope=? AND state IN ('COMPLETED_UNDELIVERED','DELIVERY_PENDING')";
    const byKind = Object.fromEntries(this.db.prepare(
      `SELECT coalesce(json_extract(payload,'$.kind'),'UNKNOWN') AS value,count(*) AS n
       FROM deliveries ${pending} GROUP BY value`
    ).all(this.scope).map(row => [row.value, row.n]));
    const bySource = Object.fromEntries(this.db.prepare(
      `SELECT coalesce(json_extract(payload,'$.source'),'UNKNOWN') AS value,count(*) AS n
       FROM deliveries ${pending} GROUP BY value`
    ).all(this.scope).map(row => [row.value, row.n]));
    const attempted = this.db.prepare(
      `SELECT count(*) AS n FROM deliveries ${pending} AND attempts>0`
    ).get(this.scope).n;
    return {
      ...this.summary(), storage: this.artifactStorage(),
      pendingBreakdown: { byKind, bySource, attempted }
    };
  }
}
