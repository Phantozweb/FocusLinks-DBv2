#!/usr/bin/env node
/**
 * Ingest a password_reset event into FocusLinks-DBv2 (credential + recovery rotation).
 *
 * Called by .github/workflows/db-ingest.yml with $PAYLOAD_JSON (env) or file arg.
 * ONE tool run handles EXACTLY ONE event (exactly one key):
 *   passwordReset: { "v": 1, "source": "focuslinks-web",
 *                    "passwordReset": {
 *                      "id": "doc-…",                        // registered user id
 *                      "proof": "<sha256(oldSalt + code)>",  // must equal the stored recovery.hash
 *                      "credential": { "algo": "bcrypt", "cost": 12, "hash": "$2b$12$…" },
 *                      "recovery":   { "algo": "sha256", "salt": "<12 hex>", "hash": "<64 hex>" }
 *                    } }
 *
 * Gates: registered id; the usr record MUST have a recovery on file (a user
 * without one cannot reset); proof must EXACTLY equal the stored recovery.hash
 * (plain string compare — it is sha256(salt+code) of a high-entropy code; the
 * proof itself reveals nothing reusable); credential must be a bcrypt cost-12
 * hash. REPLAY PROTECTION: the new recovery MUST rotate the salt (the forgot
 * flow mints a fresh code; the change-password flow re-derives the hash under
 * a new salt for the same held code), so a captured proof is dead after the
 * first use. A plaintext password or recovery code is REJECTED.
 *
 * On success both blocks are overwritten with rotatedAt=now, the usr record's
 * updatedAt is bumped, and the manifest is refreshed (version bump included).
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  fail, COST, loadJSON, saveJSON, refreshManifest, emitSummary, validWritePubKey,
} from './lib/dbkit.js';

const BCRYPT_RE = /^\$2[aby]\$12\$[./A-Za-z0-9]{53}$/;
const SALT_RE = /^[0-9a-f]{12}$/;
const SHA_RE = /^[0-9a-f]{64}$/;
const DOC_RE = /^doc-[0-9a-f]{8}$/;
const USER_FILE_RE = /^usr_[0-9a-f]{8}\.json$/;

/* ------------------------------ load payload ----------------------------- */

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');

const EVENT_KEYS = ['passwordReset', 'writeKeyEnroll'];
const present = EVENT_KEYS.filter((k) => payload[k] !== undefined);
if (present.length === 0) fail(`missing event key (exactly one of: ${EVENT_KEYS.join(', ')})`);
if (present.length > 1) fail(`exactly one event key allowed, got: ${present.join(', ')}`);
const event = payload[present[0]];
if (!event || typeof event !== 'object' || Array.isArray(event)) fail(`missing ${present[0]} object`);

/* ---------------------- policy: nothing secret transits ------------------- */

if ('password' in event || 'code' in event) {
  fail('plaintext password/code received — send only hashes (bcrypt credential, sha256 recovery)');
}

/* ------------------------- actor + stored recovery ------------------------ */

const id = String(event.id ?? '').trim();
if (!DOC_RE.test(id)) fail('id must match doc-<8 hex>');
const index = loadJSON('users/index.json');
const entry = Object.values(index).find((e) => e?.id === id);
if (!entry) fail(`id ${id} is not a registered user`);
if (!USER_FILE_RE.test(String(entry.file ?? ''))) fail(`user index entry for ${id} is malformed`);
const rel = path.posix.join('users', entry.file);
const record = loadJSON(rel);
if (!record || record.id !== id) fail(`user record ${rel} does not match id ${id}`);

const stored = record.recovery;
if (!stored || typeof stored !== 'object' || Array.isArray(stored) || !stored.salt || !stored.hash) {
  fail('no recovery code on file — reset impossible');
}

/* --------------------------- recovery proof gate -------------------------- */

// Exact string compare (no trimming/case-folding) against the stored digest.
if (typeof event.proof !== 'string' || event.proof !== stored.hash) {
  fail('recovery proof does not match the code on file — reset denied');
}

/* ------------------- writekey_enroll (device activation) ------------------ */

if (present[0] === 'writeKeyEnroll') {
  // Device activation / re-key: registers the PUBLIC half of the acting
  // device's ECDSA P-256 write key (tools/lib/dbkit.js requireWriteSig then
  // enforces signatures on every identity-bearing write). Proof-gated by the
  // SAME recovery digest as a reset, but the code is NOT consumed — no
  // rotation — so enrollment is idempotent per key and a replayed enrollment
  // is a harmless no-op. Password resets rotate the key automatically when
  // the resetting device includes its new public half in the reset envelope.
  const wpk = event.writePubKey;
  if (!wpk || typeof wpk !== 'object' || Array.isArray(wpk) || !validWritePubKey(wpk)) {
    fail('writePubKey must be an EC P-256 PUBLIC JWK (x/y, never a private "d")');
  }
  const changed = JSON.stringify(record.writePubKey ?? null) !== JSON.stringify(wpk);
  record.writePubKey = { kty: wpk.kty, crv: wpk.crv, x: wpk.x, y: wpk.y };
  record.updatedAt = new Date().toISOString();
  saveJSON(rel, record);
  const version = refreshManifest(rel, 1);
  emitSummary(`writekey_enroll user=${id} ${changed ? 'device key registered' : 'device key unchanged (replay no-op)'} version=${version}`);
  process.exit(0);
}

/* ------------------------------ new credential ---------------------------- */

const cred = event.credential;
if (!cred || cred.algo !== 'bcrypt' || cred.cost !== COST || !BCRYPT_RE.test(String(cred.hash ?? ''))) {
  fail('credential must be a bcrypt cost-12 hash ($2b$12$…, 60 chars)');
}

/* --------------------------------- new recovery --------------------------- */

const rec = event.recovery;
if (!rec || typeof rec !== 'object' || Array.isArray(rec)
  || rec.algo !== 'sha256'
  || !SALT_RE.test(String(rec.salt ?? ''))
  || !SHA_RE.test(String(rec.hash ?? ''))) {
  fail('recovery must be { algo: "sha256", salt: <12 lowercase hex>, hash: <64 lowercase hex> }');
}
// Replay protection: EVERY password_reset must rotate the recovery salt —
// sha256(salt+code) is a bearer credential, and writing the block back
// unchanged would let one captured proof reset the password forever.
if (String(rec.salt) === String(stored.salt)) {
  fail('recovery salt must rotate on every password_reset — replay protection');
}
if (String(rec.hash) === String(stored.hash)) {
  fail('recovery hash must change on every password_reset — replay protection');
}

/* --------------------------- rotate + write record ------------------------ */

const now = new Date().toISOString();
record.credential = { algo: 'bcrypt', cost: COST, hash: String(cred.hash), rotatedAt: now };
record.recovery = { algo: 'sha256', salt: String(rec.salt), hash: String(rec.hash), rotatedAt: now };
// The resetting device is the one proving account ownership — enroll its
// write key in the same commit, so the device that just reset the password is
// immediately signature-activated (no separate enrollment step needed).
if (event.writePubKey !== undefined && event.writePubKey !== null) {
  const wpk = event.writePubKey;
  if (!wpk || typeof wpk !== 'object' || Array.isArray(wpk) || !validWritePubKey(wpk)) {
    fail('writePubKey must be an EC P-256 PUBLIC JWK (x/y, never a private "d")');
  }
  record.writePubKey = { kty: wpk.kty, crv: wpk.crv, x: wpk.x, y: wpk.y };
}
record.updatedAt = now;
saveJSON(rel, record);

/* --------------------------- refresh the manifest ------------------------- */

const version = refreshManifest(rel, 1);

/* --------------------------------- report --------------------------------- */

emitSummary(`password_reset user=${id} credential rotated recovery rotated version=${version}`);
