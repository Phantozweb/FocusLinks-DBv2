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
