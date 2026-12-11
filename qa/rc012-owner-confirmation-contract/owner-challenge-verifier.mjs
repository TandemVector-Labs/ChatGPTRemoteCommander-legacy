// QA-only verifier for a separately trusted device's one-time owner-confirmation challenge.
// NOT a WebAuthn/CTAP authenticator, trusted-display implementation, grant issuer,
// persistent authorization mechanism, or production-ready security boundary.
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { isProxy } from 'node:util/types';

export const CHALLENGE_SCHEMA = 'rc012-owner-confirmation-qa/1';
const FIELDS = Object.freeze([
  'schema', 'nonce', 'issuer', 'keyId', 'ownerAccountId', 'deviceId',
  'hostId', 'profileId', 'chatPrincipal', 'capabilityDigest', 'policyDigest',
  'operationDigest', 'revocationEpoch', 'issuedAtMs', 'expiresAtMs'
]);
const CONTEXT_FIELDS = FIELDS.slice(2, 12);
const LATEST_EXPECTED_FIELDS = Object.freeze([...CONTEXT_FIELDS, 'revocationEpoch']);
const LATEST_ENROLLMENT_FIELDS = Object.freeze([
  'keyId', 'ownerAccountId', 'deviceId', 'revocationEpoch', 'status',
  'transactionReviewAssurance', 'publicKey'
]);
const HEX64 = /^[0-9a-f]{64}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const SAFE_ID = /^[a-zA-Z0-9][a-zA-Z0-9_.:@/-]{0,127}$/;
const MAX_BYTES = 4096;
const MAX_LIFETIME_MS = 120_000;

function deny(code) {
  const error = new Error(code);
  error.code = code;
  throw error;
}
function ownData(object, key) {
  const d = Object.getOwnPropertyDescriptor(object, key);
  if (!d || !Object.hasOwn(d, 'value')) deny('OWNER_QA_NONDATA_FIELD');
  return d.value;
}
function exactRecord(value, fields) {
  if (!value || typeof value !== 'object' || isProxy(value) ||
      Object.getPrototypeOf(value) !== Object.prototype ||
      Reflect.ownKeys(value).length !== fields.length ||
      !fields.every(k => Object.hasOwn(value, k))) deny('OWNER_QA_SCHEMA_INVALID');
  const obj = Object.create(null);
  for (const key of fields) obj[key] = ownData(value, key);
  return obj;
}
function validateChallenge(value) {
  const c = exactRecord(value, FIELDS);
  if (c.schema !== CHALLENGE_SCHEMA || !HEX32.test(c.nonce) ||
      !HEX64.test(c.capabilityDigest) || !HEX64.test(c.policyDigest) ||
      !HEX64.test(c.operationDigest) ||
      !CONTEXT_FIELDS.slice(0, 7).every(k => SAFE_ID.test(c[k])) ||
      !Number.isSafeInteger(c.revocationEpoch) || c.revocationEpoch < 1 ||
      !Number.isSafeInteger(c.issuedAtMs) || !Number.isSafeInteger(c.expiresAtMs) ||
      !Object.is(c.issuedAtMs, Math.trunc(c.issuedAtMs)) ||
      c.issuedAtMs < 0 || c.expiresAtMs <= c.issuedAtMs ||
      c.expiresAtMs - c.issuedAtMs > MAX_LIFETIME_MS) deny('OWNER_QA_CHALLENGE_INVALID');
  return c;
}
function normalized(value) {
  const c = validateChallenge(value);
  return JSON.stringify(Object.fromEntries(FIELDS.map(k => [k, c[k]])));
}
/** Produce strictly ordered UTF-8 bytes for fixture challenges. No signing authority. */
export function canonicalChallenge(value) {
  return normalized(value);
}
/**
 * Verify only an isolated synthetic confirmation with already trusted dependencies.
 * Enrollment MUST originate from an independent, protected registration store;
 * expected MUST originate from an authenticated local authority;
 * consumeNonce MUST be an atomic durable compare-and-set and must enforce
 * revocation at its linearization point. readCurrentTrust MUST fetch fresh
 * protected authority state after nonce consumption; a cached snapshot is
 * insufficient. This QA contract cannot itself prove atomic enrollment/nonce
 * semantics, protected review or cross-process durability. Caller inputs or UI
 * text may never act as those trust anchors. This function issues no grant.
 */
export async function verifyOwnerConfirmation({
  challengeJson, signature, enrollment, expected, nowMs, consumeNonce, readCurrentTrust
} = {}) {
  if (typeof challengeJson !== 'string' || Buffer.byteLength(challengeJson) > MAX_BYTES ||
      Buffer.byteLength(challengeJson) < 20) deny('OWNER_QA_CHALLENGE_ENCODING');
  let parsed;
  try { parsed = JSON.parse(challengeJson); } catch { deny('OWNER_QA_CHALLENGE_ENCODING'); }
  const c = validateChallenge(parsed);
  if (challengeJson !== normalized(parsed)) deny('OWNER_QA_NONCANONICAL_CHALLENGE');
  if (!Number.isSafeInteger(nowMs) || nowMs < c.issuedAtMs || nowMs >= c.expiresAtMs)
    deny('OWNER_QA_CHALLENGE_EXPIRED');
  if (!expected || typeof expected !== 'object' || isProxy(expected) ||
      Object.getPrototypeOf(expected) !== Object.prototype ||
      !enrollment || typeof enrollment !== 'object' || isProxy(enrollment) ||
      Object.getPrototypeOf(enrollment) !== Object.prototype)
    deny('OWNER_QA_TRUST_ANCHOR_MISSING');
  for (const key of ['issuer','keyId','ownerAccountId','deviceId','hostId',
    'profileId','chatPrincipal','capabilityDigest','policyDigest','operationDigest']) {
    if (ownData(expected, key) !== c[key]) deny('OWNER_QA_SCOPE_MISMATCH');
  }
  if (ownData(expected, 'revocationEpoch') !== c.revocationEpoch ||
      ownData(enrollment,'revocationEpoch') !== c.revocationEpoch)
    deny('OWNER_QA_REVOKED');
  for (const key of ['keyId', 'ownerAccountId', 'deviceId']) {
    if (ownData(enrollment, key) !== c[key]) deny('OWNER_QA_ENROLLMENT_MISMATCH');
  }
  if (ownData(enrollment, 'status') !== 'ACTIVE' ||
      ownData(enrollment, 'transactionReviewAssurance') !== 'EXTERNAL_PROTECTED_DISPLAY_ATTESTED')
    deny('OWNER_QA_PROTECTED_REVIEW_UNAVAILABLE');
  if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature))
    deny('OWNER_QA_SIGNATURE_INVALID');
  const sig = Buffer.from(signature, 'base64url');
  if (sig.length !== 64 || sig.toString('base64url') !== signature)
    deny('OWNER_QA_SIGNATURE_INVALID');
  let key;
  try { key = createPublicKey(ownData(enrollment, 'publicKey')); }
  catch { deny('OWNER_QA_TRUST_KEY_INVALID'); }
  if (key.asymmetricKeyType !== 'ed25519' ||
      !verifySignature(null, Buffer.from(challengeJson, 'utf8'), key, sig))
    deny('OWNER_QA_SIGNATURE_INVALID');
  if (typeof consumeNonce !== 'function') deny('OWNER_QA_DURABLE_NONCE_STORE_MISSING');
  if (typeof readCurrentTrust !== 'function') deny('OWNER_QA_LIVE_RECHECK_REQUIRED');
  const originalPublicKey = ownData(enrollment, 'publicKey');
  const challengeHash = createHash('sha256').update(challengeJson).digest('hex');
  let consumed = false;
  try { consumed = await consumeNonce(Object.freeze({
    nonce: c.nonce, issuer: c.issuer, challengeHash, expiresAtMs: c.expiresAtMs
  })); } catch { deny('OWNER_QA_NONCE_CONSUME_UNCERTAIN'); }
  if (consumed !== true) deny('OWNER_QA_NONCE_REPLAY_OR_UNAVAILABLE');
  // A correct backend must also enforce the revocation epoch in the same
  // atomic nonce-consumption transaction. The second read prevents this
  // detached QA model from returning success after an observed async drift.
  let latest;
  try { latest = await readCurrentTrust(); }
  catch { deny('OWNER_QA_LIVE_RECHECK_UNAVAILABLE'); }
  try {
    const current = exactRecord(latest, ['expected', 'enrollment', 'nowMs']);
    const liveExpected = exactRecord(current.expected, LATEST_EXPECTED_FIELDS);
    const liveEnrollment = exactRecord(current.enrollment, LATEST_ENROLLMENT_FIELDS);
    if (!Number.isSafeInteger(current.nowMs) || current.nowMs < c.issuedAtMs ||
        current.nowMs >= c.expiresAtMs) deny('OWNER_QA_POSTCONSUME_CHANGED');
    for (const field of LATEST_EXPECTED_FIELDS) {
      if (liveExpected[field] !== c[field]) deny('OWNER_QA_POSTCONSUME_CHANGED');
    }
    for (const field of ['keyId', 'ownerAccountId', 'deviceId']) {
      if (liveEnrollment[field] !== c[field]) deny('OWNER_QA_POSTCONSUME_CHANGED');
    }
    if (liveEnrollment.revocationEpoch !== c.revocationEpoch ||
        liveEnrollment.status !== 'ACTIVE' ||
        liveEnrollment.transactionReviewAssurance !== 'EXTERNAL_PROTECTED_DISPLAY_ATTESTED' ||
        liveEnrollment.publicKey !== originalPublicKey)
      deny('OWNER_QA_POSTCONSUME_CHANGED');
  } catch {
    deny('OWNER_QA_POSTCONSUME_CHANGED');
  }
  return Object.freeze({status: 'QA_CRYPTOGRAPHIC_CHECK_ONLY', challengeHash,
    expiresAtMs: c.expiresAtMs, revocationEpoch: c.revocationEpoch});
}
