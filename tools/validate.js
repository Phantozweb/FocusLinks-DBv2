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

/* 3b. credential + recovery hygiene across users/ (every usr record; recovery
       optional but strictly formatted; NOTHING plaintext may appear) */
const saltRe = /^[0-9a-f]{12}$/;
let credErr = 0;
for (const f of userFiles) {
  const u = parsed.get(f.rel);
  const rel = f.rel;
  if (!u || typeof u !== 'object') continue; // parse failures already reported above
  if (!u.credential || u.credential.algo !== 'bcrypt' || !bcryptRe.test(String(u.credential.hash ?? '')) || u.credential.cost !== 12) {
    console.log(`  ERR ${rel}: credential must be a bcrypt cost-12 hash ($2b$12$…, 60 chars)`);
    errors.push(rel);
    credErr++;
  }
  if (u.recovery !== undefined && u.recovery !== null) {
    const r = u.recovery;
    if (!r || typeof r !== 'object' || Array.isArray(r) || r.algo !== 'sha256'
      || !saltRe.test(String(r.salt ?? '')) || !shaRe.test(String(r.hash ?? ''))) {
      console.log(`  ERR ${rel}: recovery must be { algo:'sha256', salt:<12 hex>, hash:<64 hex> }`);
      errors.push(rel);
      credErr++;
    } else if (r.hash === u.credential?.hash) {
      console.log(`  ERR ${rel}: recovery.hash must not equal credential.hash`);
      errors.push(rel);
      credErr++;
    }
  }
}
for (const f of files.filter((x) => x.rel.startsWith('users/'))) {
  const leakKey = fs.readFileSync(f.full, 'utf-8').match(/"(password|code)"\s*:/i);
  if (leakKey) {
    console.log(`  ERR ${f.rel}: forbidden plaintext field ${leakKey[0].trim().replace(/\s+/g, ' ')} in users/`);
    errors.push(f.rel);
    credErr++;
  }
}
if (credErr === 0) console.log(`  ok  users credential + recovery hygiene (${userFiles.length} credentials bcrypt cost-12, recovery format + hash-separation checked, no plaintext password/code fields)`);

/* 3d. circles consistency (circles + memberships + threads + messages) */
const circlesDoc = parsed.get('circles/circles.json');
const membershipsDoc = parsed.get('circles/memberships.json');
const threadsDoc = parsed.get('circles/threads.json');
const messagesDoc = parsed.get('circles/messages.json');
let circlesErr = 0;
const registeredIds = new Set(index ? Object.values(index).map((e) => e.id) : []);
/** byUser entries carry the circleId either bare (string) or as { circleId, joinedAt }. */
const entryCircleId = (e) => (typeof e === 'string' ? e : e?.circleId);

if (!circlesDoc || !Array.isArray(circlesDoc.circles)) { console.log('  ERR circles/circles.json missing or malformed'); errors.push('circles doc'); circlesErr++; }
if (!membershipsDoc || typeof membershipsDoc.byUser !== 'object' || membershipsDoc.byUser === null || Array.isArray(membershipsDoc.byUser)) { console.log('  ERR circles/memberships.json missing or malformed'); errors.push('memberships doc'); circlesErr++; }
if (!threadsDoc || !Array.isArray(threadsDoc.threads)) { console.log('  ERR circles/threads.json missing or malformed'); errors.push('threads doc'); circlesErr++; }
if (!messagesDoc || !Array.isArray(messagesDoc.messages)) { console.log('  ERR circles/messages.json missing or malformed'); errors.push('messages doc'); circlesErr++; }

if (circlesErr === 0) {
  const circleIds = new Set();

  // every circle id unique; official seed circles keep isOfficial true
  const seenCircleIds = new Set();
  for (const c of circlesDoc.circles) {
    if (!c || typeof c !== 'object' || !c.id || typeof c.id !== 'string') { console.log('  ERR circles: record without an id'); errors.push('circles id'); circlesErr++; continue; }
    if (seenCircleIds.has(c.id)) { console.log(`  ERR circles: duplicate circle id ${c.id}`); errors.push(c.id); circlesErr++; }
    seenCircleIds.add(c.id);
    circleIds.add(c.id);
    if (/^grp-\d+$/.test(c.id) && c.isOfficial !== true) { console.log(`  ERR circles: official circle ${c.id} lost isOfficial:true`); errors.push(c.id); circlesErr++; }
    if (/^cir-[0-9a-f]{12}$/.test(c.id) && c.isOfficial === true) { console.log(`  ERR circles: user-created circle ${c.id} must not claim isOfficial:true`); errors.push(c.id); circlesErr++; }
  }

  // memberships: keys are registered user ids, referenced circles exist
  const memberCounts = new Map(); // circleId -> number of byUser entries referencing it
  for (const [uid, list] of Object.entries(membershipsDoc.byUser)) {
    if (!registeredIds.has(uid)) { console.log(`  ERR memberships: key ${uid} is not a registered user id`); errors.push(uid); circlesErr++; }
    if (!Array.isArray(list)) { console.log(`  ERR memberships: byUser[${uid}] is not an array`); errors.push(uid); circlesErr++; continue; }
    for (const e of list) {
      const cid = entryCircleId(e);
      if (!cid || !circleIds.has(cid)) { console.log(`  ERR memberships: user ${uid} references unknown circle ${cid ?? '(none)'}`); errors.push(String(cid)); circlesErr++; continue; }
      memberCounts.set(cid, (memberCounts.get(cid) ?? 0) + 1);
    }
  }

  // membersCount of each circle MUST equal its membership entry count (hard ERR)
  for (const c of circlesDoc.circles) {
    if (typeof c?.membersCount !== 'number' || c.membersCount < 0) { console.log(`  ERR circles: ${c?.id ?? '?'} membersCount must be a non-negative number`); errors.push(String(c?.id)); circlesErr++; continue; }
    const actual = memberCounts.get(c.id) ?? 0;
    if (c.membersCount !== actual) { console.log(`  ERR circles: ${c.id} membersCount=${c.membersCount} but memberships list ${actual} member(s)`); errors.push(c.id); circlesErr++; }
  }

  // threads: registered author, existing circle, bounded title/body
  const threadById = new Map();
  for (const t of threadsDoc.threads) {
    if (!t || !t.id || typeof t.id !== 'string') { console.log('  ERR threads: record without an id'); errors.push('threads id'); circlesErr++; continue; }
    threadById.set(t.id, t);
    if (!registeredIds.has(t.authorId)) { console.log(`  ERR threads: ${t.id} authorId is not a registered user: ${t.authorId}`); errors.push(t.id); circlesErr++; }
    if (!t.circleId || !circleIds.has(t.circleId)) { console.log(`  ERR threads: ${t.id} references unknown circle ${t.circleId ?? '(none)'}`); errors.push(t.id); circlesErr++; }
    if (typeof t.title !== 'string' || t.title.trim().length < 5 || t.title.trim().length > 140) { console.log(`  ERR threads: ${t.id} title must be 5–140 characters`); errors.push(t.id); circlesErr++; }
    if (typeof t.content !== 'string' || t.content.trim().length < 10 || t.content.trim().length > 4000) { console.log(`  ERR threads: ${t.id} body must be 10–4000 characters`); errors.push(t.id); circlesErr++; }
  }

  // messages: existing thread, registered author, bounded body
  for (const m of messagesDoc.messages) {
    if (!m || !m.id || typeof m.id !== 'string') { console.log('  ERR messages: record without an id'); errors.push('messages id'); circlesErr++; continue; }
    if (!m.threadId || !threadById.has(m.threadId)) { console.log(`  ERR messages: ${m.id} references unknown thread ${m.threadId ?? '(none)'}`); errors.push(m.id); circlesErr++; }
    if (!registeredIds.has(m.authorId)) { console.log(`  ERR messages: ${m.id} authorId is not a registered user: ${m.authorId}`); errors.push(m.id); circlesErr++; }
    if (typeof m.body !== 'string' || m.body.trim().length < 1 || m.body.trim().length > 2000) { console.log(`  ERR messages: ${m.id} body must be 1–2000 characters`); errors.push(m.id); circlesErr++; }
  }

  // replyCount of each thread MUST equal its message count (hard ERR)
  for (const t of threadsDoc.threads) {
    if (!t?.id || !threadById.has(t.id)) continue;
    const replies = messagesDoc.messages.filter((m) => m?.threadId === t.id).length;
    if (t.replyCount !== replies) { console.log(`  ERR threads: ${t.id} replyCount=${t.replyCount} but ${replies} message(s) reference it`); errors.push(t.id); circlesErr++; }
  }

  // no raw emails in the public circles collections
  for (const rel of ['circles/memberships.json', 'circles/threads.json', 'circles/messages.json']) {
    const leak = fs.readFileSync(path.join(ROOT, rel), 'utf-8').match(emailLeakRe);
    if (leak) { console.log(`  ERR ${rel}: possible raw email in public circles collection ("${leak[0].slice(0, 3)}…")`); errors.push(rel); circlesErr++; }
  }
}
if (circlesErr === 0 && circlesDoc && membershipsDoc && threadsDoc && messagesDoc) {
  console.log(`  ok  circles consistent (${circlesDoc.circles.length} circles, ${Object.keys(membershipsDoc.byUser ?? {}).length} membership users, ${threadsDoc.threads.length} threads, ${messagesDoc.messages.length} messages, membersCount/replyCount verified)`);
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
