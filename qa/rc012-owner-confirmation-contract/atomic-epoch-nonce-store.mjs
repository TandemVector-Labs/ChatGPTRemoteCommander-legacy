// ISOLATED ISSUE #704 QA ONLY. No authenticator, grant issuer, Worker authority,
// protected display, permission to enroll, or production-ready custody.
import { DatabaseSync } from 'node:sqlite';
import { existsSync } from 'node:fs';

const TRUST_FIELDS = [
  'issuer','keyId','ownerAccountId','deviceId','hostId','profileId',
  'chatPrincipal','capabilityDigest','policyDigest','operationDigest',
  'revocationEpoch','status','transactionReviewAssurance','publicKey'
];
const CHALLENGE_FIELDS = TRUST_FIELDS.slice(0, 10);
const REVIEW_MARKER = 'EXTERNAL_PROTECTED_DISPLAY_ATTESTED'; // test fixture, NOT proof
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
function openFixture(file) {
  if (!existsSync(file)) throw new Error('QA_STORE_MISSING');
  const db = new DatabaseSync(file, { timeout: 5000 });
  db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL;');
  return db;
}
function immediate(db, callback) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = callback();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    if (db.isTransaction) try { db.exec('ROLLBACK'); } catch { /* preserve original */ }
    throw error;
  }
}
function selectTrust(db, ownerAccountId, deviceId) {
  return db.prepare('SELECT * FROM qa_owner_state WHERE ownerAccountId=? AND deviceId=?')
    .get(ownerAccountId, deviceId);
}
export function seedQaOnly(file, authority) {
  const db = new DatabaseSync(file, { timeout: 5000 });
  try {
    db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;');
    db.exec('CREATE TABLE IF NOT EXISTS qa_owner_state('+
      'issuer TEXT NOT NULL, keyId TEXT NOT NULL,'+
      'ownerAccountId TEXT NOT NULL, deviceId TEXT NOT NULL,'+
      'hostId TEXT NOT NULL, profileId TEXT NOT NULL, chatPrincipal TEXT NOT NULL,'+
      'capabilityDigest TEXT NOT NULL, policyDigest TEXT NOT NULL,'+
      'operationDigest TEXT NOT NULL, revocationEpoch INTEGER NOT NULL CHECK(revocationEpoch>=1),'+
      'status TEXT NOT NULL, transactionReviewAssurance TEXT NOT NULL,'+
      'publicKey TEXT NOT NULL, PRIMARY KEY(ownerAccountId,deviceId))');
    db.exec('CREATE TABLE IF NOT EXISTS qa_nonce_spent('+
      'issuer TEXT NOT NULL, nonce TEXT NOT NULL, challengeHash TEXT NOT NULL,'+
      'revocationEpoch INTEGER NOT NULL, ownerAccountId TEXT NOT NULL,'+
      'PRIMARY KEY (issuer,nonce))');
    return immediate(db, () => {
      const row = TRUST_FIELDS.map(k => authority[k]);
      if (row.some(v => v === null || v === undefined)) throw new Error('QA_FIXTURE_INCOMPLETE');
      const sql = 'INSERT INTO qa_owner_state (' + TRUST_FIELDS.join(',') + ') VALUES (' +
        TRUST_FIELDS.map(() => '?').join(',') + ')';
      db.prepare(sql).run(...row);
      return true;
    });
  } finally { db.close(); }
}
/**
 * QA-only commit-time decision: the same SQLite BEGIN IMMEDIATE transaction
 * verifies expected trust, nonce uniqueness, and revocation epoch.
 * The record is already signature-checked by the separate QA verifier.
 * This only records a synthetic "spent" row, never a permission/grant.
 */
export function consumeQaOnly(file, record, nowMs) {
  if (!record || !HEX32.test(record.nonce) || !HEX64.test(record.challengeHash) ||
      !Number.isSafeInteger(nowMs) || !Number.isSafeInteger(record.expiresAtMs) ||
      nowMs >= record.expiresAtMs || !Number.isSafeInteger(record.revocationEpoch) ||
      record.revocationEpoch < 1) return false;
  const db = openFixture(file);
  try {
    return immediate(db, () => {
      const row = selectTrust(db, record.ownerAccountId, record.deviceId);
      if (!row || row.status !== 'ACTIVE' ||
          row.transactionReviewAssurance !== REVIEW_MARKER ||
          row.revocationEpoch !== record.revocationEpoch) return false;
      for (const key of CHALLENGE_FIELDS) if (row[key] !== record[key]) return false;
      if (row.publicKey !== record.publicKey) return false;
      const inserted = db.prepare(
        'INSERT OR IGNORE INTO qa_nonce_spent(issuer,nonce,challengeHash,revocationEpoch,ownerAccountId) VALUES (?,?,?,?,?)'
      ).run(record.issuer, record.nonce, record.challengeHash,
        record.revocationEpoch, record.ownerAccountId);
      return inserted.changes === 1;
    });
  } finally { db.close(); }
}
/** A protected-authority fixture read. No signer and no live owner. */
export function readQaOnly(file, ownerAccountId, deviceId, nowMs) {
  const db = openFixture(file);
  try {
    const row = selectTrust(db, ownerAccountId, deviceId);
    if (!row) throw new Error('QA_TRUST_NOT_FOUND');
    return {
      expected: Object.fromEntries([...CHALLENGE_FIELDS,'revocationEpoch'].map(k => [k,row[k]])),
      enrollment: Object.fromEntries([
        'keyId','ownerAccountId','deviceId','revocationEpoch','status',
        'transactionReviewAssurance','publicKey'
      ].map(k => [k,row[k]])),
      nowMs
    };
  } finally { db.close(); }
}
export function revokeQaOnly(file, ownerAccountId, deviceId) {
  const db = openFixture(file);
  try {
    return immediate(db, () => {
      const r = db.prepare(
        "UPDATE qa_owner_state SET revocationEpoch=revocationEpoch+1,status='REVOKED' WHERE ownerAccountId=? AND deviceId=?"
      ).run(ownerAccountId,deviceId);
      if (r.changes !== 1) throw new Error('QA_REVOKE_TARGET_NOT_FOUND');
      return true;
    });
  } finally { db.close(); }
}
export function rotatePolicyQaOnly(file, ownerAccountId, deviceId, newDigest) {
  if (!HEX64.test(newDigest)) throw new Error('QA_BAD_DIGEST');
  const db = openFixture(file);
  try {
    return immediate(db, () => {
      const r=db.prepare(
        'UPDATE qa_owner_state SET policyDigest=? WHERE ownerAccountId=? AND deviceId=?'
      ).run(newDigest,ownerAccountId,deviceId);
      if (r.changes !== 1) throw new Error('QA_POLICY_TARGET_NOT_FOUND');
      return true;
    });
  } finally { db.close(); }
}
export function spentCountQaOnly(file) {
  const db = openFixture(file);
  try { return Number(db.prepare('SELECT COUNT(*) AS n FROM qa_nonce_spent').get().n); }
  finally { db.close(); }
}
