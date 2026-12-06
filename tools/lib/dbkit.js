/** Shared helpers for FocusLinks-DBv2 ingest tools (CI-side). */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const USERS = path.join(ROOT, 'users');
export const COST = 12;

export const fail = (msg) => {
  console.error(`ingest rejected: ${msg}`);
  process.exit(1);
};

export const sha256Hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
/** Deterministic per-id file stem: usr_<sha8> / prof_<sha8> prefixes live with callers. */
export const idSha8 = (id) => sha256Hex(String(id)).slice(0, 8);

export const loadJSON = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf-8'));
export const saveJSON = (rel, data) => {
  const full = path.join(ROOT, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, JSON.stringify(data, null, 2) + '\n');
};
export const exists = (rel) => fs.existsSync(path.join(ROOT, rel));

/** The 12 ecosystem roles (mirror of taxonomy/ecosystem-roles.json ids). */
export function knownRoleIds() {
  return new Set(loadJSON('taxonomy/ecosystem-roles.json').roles.map((r) => r.id));
}

/** users/index.json lookup: does this profile id belong to a registered user? */
export function userExists(id) {
  const index = loadJSON('users/index.json');
  return Object.values(index).some((e) => e.id === id);
}

/** Refresh a collection's manifest entry and bump the DB version. */
export function refreshManifest(rel, records = null) {
  const manifestPath = path.join(ROOT, 'db.manifest.json');
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8'));
  const now = new Date().toISOString();
  const apply = (relPath, count) => {
    const buf = fs.readFileSync(path.join(ROOT, relPath));
    manifest.collections[relPath] = {
      sha256: sha256Hex(buf),
      bytes: buf.length,
      records: count ?? manifest.collections[relPath]?.records ?? 0,
    };
  };
  apply(rel, records);
  manifest.generatedAt = now;
  manifest.version = `v1.0.0-${now.replace(/[-:T]/g, '').slice(0, 12)}`;
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');

  const configRel = 'db.config.json';
  const config = JSON.parse(fs.readFileSync(path.join(ROOT, configRel), 'utf-8'));
  config.version = manifest.version;
  const configBuf = JSON.stringify(config, null, 2) + '\n';
  fs.writeFileSync(path.join(ROOT, configRel), configBuf);
  manifest.collections[configRel] = {
    sha256: sha256Hex(Buffer.from(configBuf)),
    bytes: Buffer.byteLength(configBuf),
    records: manifest.collections[configRel]?.records ?? 0,
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  return manifest.version;
}

export function emitSummary(line) {
  console.log(`ingest ok — ${line}`);
  if (process.env.GITHUB_ENV) {
    fs.appendFileSync(process.env.GITHUB_ENV, `INGEST_SUMMARY=${line}\n`);
  }
}

/* ------------------------- trusted writes (ECDSA) ------------------------- */

/**
 * Deterministic JSON canonicalization (RFC 8785-lite): recursively sorted
 * object keys, no whitespace. The BROWSER signs exactly these bytes with the
 * account's device write key (WebCrypto ECDSA P-256 / SHA-256, raw
 * ieee-p1363 signature) and requireWriteSig verifies them with node:crypto.
 * Both sides must agree byte-for-byte — this function is the single source
 * of truth; the client keeps an identical copy (src/lib/auth/writeKey.ts).
 */
export function canonicalize(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(',')}}`;
}

/** users/index.json → the user record file path for an id (fails if unknown). */
export function userFileFor(id) {
  const index = loadJSON('users/index.json');
  const entry = Object.values(index).find((e) => e?.id === id);
  if (!entry) fail(`id ${id} is not a registered user`);
  return `users/${entry.file}`;
}

/** A public write key: EC P-256 JWK with x/y, NEVER carrying a private "d". */
export function validWritePubKey(wpk) {
  return !!wpk && typeof wpk === 'object' && !Array.isArray(wpk)
    && wpk.kty === 'EC' && wpk.crv === 'P-256'
    && typeof wpk.x === 'string' && wpk.x.length > 0 && wpk.x.length <= 128
    && typeof wpk.y === 'string' && wpk.y.length > 0 && wpk.y.length <= 128
    && !('d' in wpk);
}

/**
 * Trusted-write gate. If the account has a writePubKey on file, every
 * identity-bearing event MUST carry `sig: { alg, by, sig }` — an ECDSA P-256 /
 * SHA-256 signature over the canonical bytes of the whole envelope minus the
 * sig field, made by the account's device key. Accounts without a key (seed /
 * legacy records) stay accepted unsigned during the migration window.
 *
 * Why this exists: the dispatch trigger token ships inside the public client
 * bundle (the app's documented "public-DB loophole"), so ANYONE can pull the
 * trigger. It must never be able to forge content under a protected identity —
 * the signature proves the request was made by whoever holds the account's
 * device key (i.e. the person who logged in with the password on that device).
 */
export function requireWriteSig(payload, id, label) {
  const record = loadJSON(userFileFor(id));
  const wpk = record.writePubKey;
  if (!wpk) return; // legacy account — unsigned writes still accepted
  const sig = payload.sig;
  if (!sig || typeof sig !== 'object' || Array.isArray(sig)) {
    fail(`${label}: this account is signature-protected — a device write-signature is required`);
  }
  if (sig.alg !== 'ECDSA-P256-SHA256') fail(`${label}: sig.alg must be "ECDSA-P256-SHA256"`);
  if (sig.by !== id) fail(`${label}: sig.by must be the acting user id`);
  const { sig: _omit, ...unsigned } = payload;
  const data = Buffer.from(canonicalize(unsigned), 'utf8');
  let ok = false;
  try {
    const key = crypto.createPublicKey({ key: wpk, format: 'jwk' });
    ok = crypto.verify('sha256', data, { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(String(sig.sig ?? ''), 'base64'));
  } catch { ok = false; }
  if (!ok) fail(`${label}: write signature does not verify against the account's registered device key`);
}
