#!/usr/bin/env node
/**
 * FocusLinks-DBv2 validator — zero-dependency integrity gate.
 * Run: node tools/validate.js   (exit 0 = pass, 1 = fail)
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

const errors = [];
const warnings = [];

const walkJSON = (dir, rel = '') => {
  let out = [];
  for (const f of fs.readdirSync(dir, { withFileTypes: true })) {
    // CI installs tool deps (bcryptjs) into node_modules — those files are
    // not database content and must never enter the manifest check.
    if (f.isDirectory() && (f.name === 'node_modules' || f.name.startsWith('.git'))) continue;
    const full = path.join(dir, f.name);
    const r = path.posix.join(rel, f.name);
    if (f.isDirectory()) out = out.concat(walkJSON(full, r));
    else if (f.name.endsWith('.json')) out.push({ full, rel: r });
  }
  return out;
};

console.log(`FocusLinks-DBv2 validate — root: ${ROOT}\n`);

/* 1. every JSON file parses */
const files = walkJSON(ROOT).filter((f) => !f.rel.endsWith('package-lock.json'));
const parsed = new Map();
for (const f of files) {
  try {
    parsed.set(f.rel, JSON.parse(fs.readFileSync(f.full, 'utf-8')));
  } catch (e) {
    errors.push(`JSON parse failed: ${f.rel}`);
    console.log(`  ERR JSON parse failed: ${f.rel} — ${e.message}`);
  }
}
console.log(`  ok  ${parsed.size}/${files.length} JSON files parse cleanly`);

/* 2. manifest integrity */
const manifest = parsed.get('db.manifest.json');
if (!manifest) {
  errors.push('db.manifest.json missing');
  console.log('  ERR db.manifest.json missing');
} else {
  const listed = Object.keys(manifest.collections);
  const onDisk = files.map((f) => f.rel).filter((r) => !['db.manifest.json', 'db.config.json', 'package.json', 'package-lock.json'].includes(r) && !r.startsWith('.'));
  let mismatches = 0;
  for (const rel of listed) {
    const meta = manifest.collections[rel];
    const full = path.join(ROOT, rel);
    if (!fs.existsSync(full)) { console.log(`  ERR in manifest but not on disk: ${rel}`); errors.push(rel); mismatches++; continue; }
    const buf = fs.readFileSync(full);
    if (meta.sha256 !== sha256(buf)) { console.log(`  ERR sha256 mismatch: ${rel}`); errors.push(rel); mismatches++; }
    if (meta.bytes !== buf.length) { console.log(`  ERR bytes mismatch: ${rel}`); errors.push(rel); mismatches++; }
  }
  for (const rel of onDisk) if (!listed.includes(rel)) { console.log(`  ERR on disk but missing from manifest: ${rel}`); errors.push(rel); mismatches++; }
  if (mismatches === 0) console.log(`  ok  manifest matches disk (${listed.length} files, version ${manifest.version})`);
  const config = parsed.get('db.config.json');
  if (config && config.version !== manifest.version) { console.log(`  ERR db.config.version != manifest.version`); errors.push('version mismatch'); }
}

/* 3. users collection */
const index = parsed.get('users/index.json');
const userFiles = files.filter((f) => /^users\/usr_[0-9a-f]{8}\.json$/.test(f.rel));
const bcryptRe = /^\$2[aby]\$12\$[./A-Za-z0-9]{53}$/;
const shaRe = /^[0-9a-f]{64}$/;
const emailLeakRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const seenIds = new Set();
let userErr = 0;
if (!index) { console.log('  ERR users/index.json missing'); errors.push('users index'); }
else {
  const indexFiles = new Set(Object.values(index).map((e) => e.file));
  const diskFiles = new Set(userFiles.map((f) => f.rel.replace('users/', '')));
  for (const [sha, entry] of Object.entries(index)) {
    if (!shaRe.test(sha)) { console.log(`  ERR index key not sha256 hex`); errors.push('index key'); userErr++; }
    if (!fs.existsSync(path.join(ROOT, 'users', entry.file))) { console.log(`  ERR index -> missing file: ${entry.file}`); errors.push(entry.file); userErr++; }
  }
  for (const f of [...diskFiles].filter((f) => !indexFiles.has(f))) { console.log(`  ERR user file not indexed: ${f}`); errors.push(f); userErr++; }
  for (const f of userFiles) {
    const u = parsed.get(f.rel);
    const rel = f.rel;
    if (!u || !u.emailSha || !shaRe.test(u.emailSha)) { console.log(`  ERR ${rel}: emailSha invalid`); errors.push(rel); userErr++; continue; }
    if (!u.credential || u.credential.algo !== 'bcrypt' || !bcryptRe.test(u.credential.hash || '')) { console.log(`  ERR ${rel}: credential must be bcrypt cost-12 hash`); errors.push(rel); userErr++; }
    else if (u.credential.cost !== 12) { console.log(`  ERR ${rel}: bcrypt cost must be 12`); errors.push(rel); userErr++; }
    if (seenIds.has(u.id)) { console.log(`  ERR ${rel}: duplicate user id ${u.id}`); errors.push(rel); userErr++; }
    seenIds.add(u.id);
    const raw = fs.readFileSync(f.full, 'utf-8');
    const leak = raw.match(emailLeakRe);
    if (leak) { console.log(`  ERR ${rel}: possible raw email in public users/ collection ("${leak[0].slice(0, 3)}…")`); errors.push(rel); userErr++; }
    if (raw.toLowerCase().includes('"email"')) { console.log(`  ERR ${rel}: forbidden "email" key in public user record`); errors.push(rel); userErr++; }
  }
  if (userErr === 0) console.log(`  ok  users collection consistent (${userFiles.length} records, bcrypt cost-12, sha256 email keying, no raw emails)`);
}

/* 4. reference integrity (warnings only — phantom refs are documented) */
const members = parsed.get('directory/members.json');
const memberIds = new Set(members ? members.members.map((m) => m.id) : []);
const refChecks = [
  ['posts/items.json', (p) => p.posts.map((x) => x.authorId)],
  ['stories/stories.json', (p) => p.stories.map((x) => x.authorId)],
  ['circles/threads.json', (p) => p.threads.map((x) => x.authorId)],
  ['circles/messages.json', (p) => p.messages.map((x) => x.authorId)],
  ['consults/questions.json', (p) => p.questions.flatMap((q) => [q.authorId, ...(q.answers ?? []).map((a) => a.authorId)])],
];
let warns = 0;
for (const [rel, get] of refChecks) {
  const doc = parsed.get(rel);
  if (!doc) { console.log(`  ERR missing collection: ${rel}`); errors.push(rel); continue; }
  for (const id of get(doc)) {
    if (id === null) warns++;
    else if (!memberIds.has(id)) { console.log(`  warn ${rel}: authorId not in directory: ${id}`); warns++; }
  }
}
if (warns) console.log(`  warn ${warns} unresolved author refs (phantom members — documented in README)`);

const postItems = parsed.get('posts/items.json');
const postIndex = parsed.get('posts/index.json');
if (postItems && postIndex) {
  const ids = postItems.posts.map((p) => p.id);
  if (ids.length !== new Set(ids).size) { console.log('  ERR posts: duplicate ids'); errors.push('posts dup'); }
  else if (JSON.stringify([...postIndex.all].sort()) === JSON.stringify([...ids].sort())) console.log('  ok  posts index matches items');
  else { console.log('  ERR posts/index.json does not match items.json'); errors.push('posts index'); }
}

/* 5. media referenced by members exists */
if (members) {
  let mediaErr = 0;
  for (const m of members.members) {
    for (const field of ['avatar', 'bannerImage']) {
      const v = m[field];
      if (typeof v === 'string' && v.startsWith('media/') && !fs.existsSync(path.join(ROOT, v))) {
        console.log(`  ERR media file missing: ${v} (${m.id}.${field})`);
        errors.push(v);
        mediaErr++;
      }
    }
  }
  if (mediaErr === 0) console.log('  ok  media references checked');
}

console.log(`\n${errors.length} errors`);
if (errors.length) { console.log('VALIDATION FAILED'); process.exit(1); }
console.log('VALIDATION PASSED');
