#!/usr/bin/env node
/**
 * Ingest a web registration into FocusLinks-DBv2 (the GitHub Action write bridge).
 *
 * Called by .github/workflows/ingest-registration.yml with the dispatch payload
 * in $PAYLOAD_JSON (or with a file argument for local testing):
 *
 *   node tools/ingest-registration.js registration-envelope.json
 *
 * Envelope (sent by the app's src/lib/db/writeBridge.ts):
 *   {
 *     "v": 1,
 *     "source": "focuslinks-web",
 *     "registration": {
 *       "id": "doc-1a2b3c4d",            // optional, app-generated profile id
 *       "emailDomain": "clinic.org",     // DOMAIN ONLY — the raw email never leaves the device
 *       "emailSha": "<sha256(lower(email))>",
 *       "displayName": "Dr. Sarah Jenkins, OD",
 *       "roleId": "optometrist",         // one of taxonomy/ecosystem-roles.json, or null
 *       "membershipId": "FL-1234-OD",    // optional
 *       "avatar": null,
 *       "credential": { "algo": "bcrypt", "cost": 12, "hash": "$2b$12$…", "rotatedAt": "…" },
 *       "recovery"?:  { "algo": "sha256", "salt": "<12 hex>", "hash": "<64 hex>" },
 *                     // optional; hash = sha256(salt + recovery code). The code
 *                     // itself never transits — a `code` or other plaintext-looking
 *                     // field is REJECTED. Absent → nothing is stored.
 *       "createdAt": "2026-12-03T…"
 *     }
 *   }
 *
 * Hard gates: anti-tempmail domain blocklist (taxonomy/disposable-email-domains.json),
 * bcrypt cost-12 hash format, sha256 email keying, id/membership uniqueness, and a
 * strict no-raw-email / no-plaintext-password policy (a payload containing a
 * `password` or `email` field is REJECTED).
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const USERS = path.join(ROOT, 'users');
const COST = 12;

const fail = (msg) => {
  console.error(`ingest rejected: ${msg}`);
  process.exit(1);
};

/* ------------------------------ load payload ----------------------------- */

const argPath = process.argv[2];
const raw = argPath
  ? fs.readFileSync(argPath, 'utf-8')
  : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');

let payload;
try {
  payload = JSON.parse(raw);
} catch {
  fail('payload is not valid JSON');
}

if (payload?.v !== 1) fail('unsupported envelope version (expected v:1)');
if (payload.source !== 'focuslinks-web') fail(`unknown source "${payload?.source}"`);
const reg = payload.registration;
if (!reg || typeof reg !== 'object' || Array.isArray(reg)) fail('missing registration object');

/* --------------------- policy: nothing secret transits -------------------- */

if ('password' in reg) fail('plaintext password received — send only the bcrypt credential hash');
if ('email' in reg) fail('raw email received — send only emailDomain + emailSha (addresses never transit or store)');

/* --------------------------------- email --------------------------------- */

const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const emailDomain = String(reg.emailDomain ?? '').trim().toLowerCase().replace(/\.$/, '');
if (!reg.emailSha) fail('missing emailSha');
const emailSha = String(reg.emailSha).trim().toLowerCase();
if (!/^[0-9a-f]{64}$/.test(emailSha)) fail('emailSha must be a lowercase sha256 hex digest');
if (!emailDomain || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(emailDomain)) {
  fail(`emailDomain "${emailDomain}" is not a valid domain`);
}
if (emailDomain.length > 253) fail('emailDomain too long');

/* ------------------------- anti-tempmail hard gate ------------------------ */

const blocklistPath = path.join(ROOT, 'taxonomy', 'disposable-email-domains.json');
let blocklist = { domains: [], patterns: [] };
try {
  blocklist = JSON.parse(fs.readFileSync(blocklistPath, 'utf-8'));
} catch {
  fail('anti-tempmail blocklist unreadable — refusing to ingest without it');
}
const exact = new Set(blocklist.domains.map((d) => d.toLowerCase()));
const labels = emailDomain.split('.');
let blocked = exact.has(emailDomain);
for (let i = 1; i < labels.length && !blocked; i++) blocked = exact.has(labels.slice(i).join('.'));
if (!blocked) {
  for (const p of blocklist.patterns ?? []) {
    try {
      if (new RegExp(p, 'i').test(emailDomain)) { blocked = true; break; }
    } catch { /* skip malformed pattern */ }
  }
}
if (blocked) fail(`disposable email provider blocked: ${emailDomain}`);

/* ------------------------------ displayName ------------------------------ */

const displayName = String(reg.displayName ?? '').trim().replace(/\s+/g, ' ');
if (displayName.length < 2 || displayName.length > 60) fail('displayName must be 2–60 characters');
if (/[\u0000-\u001f\u007f]/.test(displayName)) fail('displayName contains control characters');
if (!/[A-Za-z\u00c0-\u024f\u0370-\u1fff\u4e00-\u9fff\u3040-\u30ff]/.test(displayName)) fail('displayName needs at least one letter');

/* --------------------------------- role ---------------------------------- */

const roleId = reg.roleId ?? null;
if (roleId !== null) {
  const taxonomyPath = path.join(ROOT, 'taxonomy', 'ecosystem-roles.json');
  const known = new Set(
    JSON.parse(fs.readFileSync(taxonomyPath, 'utf-8')).roles.map((r) => r.id),
  );
  if (!known.has(roleId)) fail(`unknown roleId "${roleId}"`);
}

/* ---------------------- ids + uniqueness (users + dir) -------------------- */

const index = JSON.parse(fs.readFileSync(path.join(USERS, 'index.json'), 'utf-8'));
const members = JSON.parse(fs.readFileSync(path.join(ROOT, 'directory', 'members.json'), 'utf-8')).members;
const memberIds = new Set(members.map((m) => m.id));
const memberMembershipIds = new Set(members.map((m) => m.membershipId).filter(Boolean));
const takenUserIds = new Set(Object.values(index).map((e) => e.id));

const id = String(reg.id ?? '').trim() || `doc-${crypto.randomBytes(4).toString('hex')}`;
if (!/^doc-[0-9a-f]{8}$/.test(id)) fail(`profile id "${id}" must match doc-<8 hex>`);
if (memberIds.has(id) || takenUserIds.has(id)) fail(`profile id ${id} already taken`);

const membershipId = reg.membershipId ? String(reg.membershipId).trim().toUpperCase() : null;
if (membershipId !== null) {
  // Directory seeds use both FL-29841-OD (5-digit) and FL-1234-OD styles.
  if (!/^FL-\d{4,5}-OD$/.test(membershipId)) fail('membershipId must look like FL-1234-OD');
  if (memberMembershipIds.has(membershipId)) fail(`membershipId ${membershipId} already assigned in the directory`);
}
const takenMembershipIdsByUsers = new Set(
  fs.readdirSync(USERS).filter((f) => /^usr_[0-9a-f]{8}\.json$/.test(f))
    .map((f) => JSON.parse(fs.readFileSync(path.join(USERS, f), 'utf-8')).membershipId)
    .filter(Boolean),
);
if (membershipId !== null && takenMembershipIdsByUsers.has(membershipId)) {
  fail(`membershipId ${membershipId} already assigned to another user`);
}

/* ------------------------------ credential ------------------------------- */

const cred = reg.credential;
const BCRYPT_RE = /^\$2[aby]\$12\$[./A-Za-z0-9]{53}$/;
if (!cred || cred.algo !== 'bcrypt' || cred.cost !== COST || !BCRYPT_RE.test(String(cred.hash ?? ''))) {
  fail('credential must be a bcrypt cost-12 hash ($2b$12$…, 60 chars)');
}
const rotatedAt = typeof cred.rotatedAt === 'string' && !Number.isNaN(Date.parse(cred.rotatedAt))
  ? cred.rotatedAt
  : new Date().toISOString();

/* ------------------- optional recovery (sha256 salt+code) ------------------ */

// Optional `recovery` block: { algo: 'sha256', salt: <12 hex>, hash: <64 hex> }
// where hash = sha256(salt + code) of a high-entropy recovery code. The code
// itself NEVER transits or stores — only its salted digest, so the record can
// prove a reset request later without holding anything reversible.
let recovery = null;
if (reg.recovery !== undefined && reg.recovery !== null) {
  const rec = reg.recovery;
  if (!rec || typeof rec !== 'object' || Array.isArray(rec)) fail('recovery must be an object { algo, salt, hash }');
  if ('code' in rec) fail('plaintext recovery code received — send only sha256(salt + code) as recovery.hash');
  for (const k of Object.keys(rec)) {
    if (k !== 'algo' && k !== 'salt' && k !== 'hash') {
      fail(`recovery.${k} is not a recognized field — plaintext-looking fields are rejected (send only { algo, salt, hash })`);
    }
  }
  if (rec.algo !== 'sha256') fail('recovery.algo must be "sha256"');
  if (!/^[0-9a-f]{12}$/.test(String(rec.salt ?? ''))) fail('recovery.salt must be 12 lowercase hex chars');
  if (!/^[0-9a-f]{64}$/.test(String(rec.hash ?? ''))) fail('recovery.hash must be a lowercase sha256 hex digest');
  recovery = { algo: 'sha256', salt: String(rec.salt), hash: String(rec.hash) };
}

const avatar = reg.avatar ?? null;
if (avatar !== null && (!/^https:\/\/[^\s"'<>]+$/i.test(String(avatar)) || String(avatar).length > 500)) {
  fail('avatar must be an https URL or null');
}

/* ------------------- optional device write key (trusted writes) ----------- */

// The browser generates an ECDSA P-256 keypair at signup and registers the
// PUBLIC half here. Identity-bearing events dispatched later must then carry a
// signature this key verifies (tools/lib/dbkit.js requireWriteSig), so the
// publicly-bundled trigger token can never forge content under this identity.
// PUBLIC half only — a JWK carrying the private "d" parameter is rejected.
let writePubKey = null;
if (reg.writePubKey !== undefined && reg.writePubKey !== null) {
  const k = reg.writePubKey;
  if (!k || typeof k !== 'object' || Array.isArray(k)) fail('writePubKey must be a JWK object');
  if (k.kty !== 'EC' || k.crv !== 'P-256') fail('writePubKey must be an EC P-256 JWK');
  if (typeof k.x !== 'string' || !k.x || typeof k.y !== 'string' || !k.y) fail('writePubKey must carry x/y');
  if ('d' in k) fail('writePubKey must be the PUBLIC half — a private "d" parameter is rejected');
  for (const extra of Object.keys(k)) {
    if (!['kty', 'crv', 'x', 'y', 'ext', 'key_ops'].includes(extra)) fail(`writePubKey.${extra} is not a recognized JWK member`);
  }
  writePubKey = { kty: k.kty, crv: k.crv, x: k.x, y: k.y };
}

const createdAt = typeof reg.createdAt === 'string' && !Number.isNaN(Date.parse(reg.createdAt))
  ? reg.createdAt
  : new Date().toISOString();

if (index[emailSha]) fail(`email already registered (id ${index[emailSha].id})`);

/* ---------------------------- write user record --------------------------- */

const now = new Date().toISOString();
const file = `usr_${crypto.createHash('sha256').update(id).digest('hex').slice(0, 8)}.json`;
if (fs.existsSync(path.join(USERS, file))) fail(`user file collision: ${file}`);
const record = {
  schema: 'focuslinks.user/1',
  id,
  emailSha,
  membershipId,
  displayName,
  roleId,
  avatar,
  credential: { algo: 'bcrypt', cost: COST, hash: String(cred.hash), rotatedAt },
  ...(recovery ? { recovery } : {}),
  ...(writePubKey ? { writePubKey } : {}),
  seed: false,
  createdAt: now,
};
fs.writeFileSync(path.join(USERS, file), JSON.stringify(record, null, 2) + '\n');
index[emailSha] = { id, file };
fs.writeFileSync(path.join(USERS, 'index.json'), JSON.stringify(index, null, 2) + '\n');
/* ------------------ per-user profile + analytics initialization ------------------ */

const sha8 = crypto.createHash('sha256').update(id).digest('hex').slice(0, 8);
const profileFile = `profiles/prof_${sha8}.json`;
fs.mkdirSync(path.join(ROOT, 'profiles'), { recursive: true });
fs.writeFileSync(path.join(ROOT, profileFile), JSON.stringify({
  schema: 'focuslinks.profile/1', id, emailSha, membershipId, displayName, roleId, avatar,
  bannerImage: null, credentials: '', headline: '', about: '', currentRole: '', clinicName: '',
  location: '', cityState: '', licenseNumber: '', licenseState: '', npiNumber: '',
  openTo: { referrals: false, consulting: false, clinicalTrials: false, locumTenens: false },
  clinicalSpecialties: [], experiences: [], education: [], certifications: [],
  diagnosticTechnologies: [], publications: [], createdAt: now, updatedAt: now,
}, null, 2) + '\n');

const analyticsFile = `analytics/usr_${sha8}.json`;
fs.mkdirSync(path.join(ROOT, 'analytics'), { recursive: true });
fs.writeFileSync(path.join(ROOT, analyticsFile), JSON.stringify({
  schema: 'focuslinks.analytics/1', id, updatedAt: now, days: {},
  totals: { profileViews: 0, postViews: 0, searchAppearances: 0, engagements: 0 },
}, null, 2) + '\n');


/* --------------------------- refresh the manifest ------------------------- */

const sha256Buf = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const manifestPath = path.join(ROOT, 'db.manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
const refresh = (rel, records) => {
  const buf = fs.readFileSync(path.join(ROOT, rel));
  manifest.collections[rel] = {
    sha256: sha256Buf(buf),
    bytes: buf.length,
    records: records ?? manifest.collections[rel]?.records ?? 0,
  };
};
refresh(path.posix.join('users', file), 1);
refresh('users/index.json', Object.keys(index).length);
refresh(profileFile, 1);
refresh(analyticsFile, 0);
manifest.generatedAt = now;
manifest.version = `v1.0.0-${now.replace(/[-:T]/g, '').slice(0, 12)}`;
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

const configPath = path.join(ROOT, 'db.config.json');
const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
config.version = manifest.version;
const configBuf = JSON.stringify(config, null, 2) + '\n';
fs.writeFileSync(configPath, configBuf);
// db.config.json is itself manifest-tracked — refresh its entry after the bump.
manifest.collections['db.config.json'] = {
  sha256: sha256Buf(Buffer.from(configBuf)),
  bytes: Buffer.byteLength(configBuf),
  records: manifest.collections['db.config.json']?.records ?? 0,
};
fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

/* --------------------------------- report -------------------------------- */

const summary = `id=${id} file=users/${file} domain=${emailDomain} recovery: ${recovery ? 'on-file' : 'none'}`;
console.log(`ingest ok — ${summary}`);
if (process.env.GITHUB_ENV) {
  fs.appendFileSync(process.env.GITHUB_ENV, `INGEST_SUMMARY=${summary}\n`);
}
