#!/usr/bin/env node
/**
 * Merge a pending registration produced by the FocusLinks app into the DB.
 *
 * The static app cannot write to GitHub, so signups are exported from the app
 * as a registration JSON and merged here by a maintainer.
 *
 * Input JSON (file or stdin) — the app's exported registration envelope:
 *   { "registration": { "id": "...", "email": "...", "password": "...", ... } }
 *   — or the inner object directly.
 *
 * Run: node tools/merge-registration.js <registration.json>
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const bcrypt = require('bcryptjs');
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const USERS = path.join(ROOT, 'users');
const COST = 12;

const inputPath = process.argv[2];
if (!inputPath) { console.error('usage: node tools/merge-registration.js <registration.json>'); process.exit(1); }
const parsed = JSON.parse(fs.readFileSync(inputPath, 'utf-8'));
const reg = parsed.registration ?? parsed;
for (const k of ['email', 'password', 'displayName']) if (!reg[k]) { console.error(`registration missing field: ${k}`); process.exit(1); }

const emailSha = crypto.createHash('sha256').update(String(reg.email).trim().toLowerCase()).digest('hex');
const indexPath = path.join(USERS, 'index.json');
const index = JSON.parse(fs.readFileSync(indexPath, 'utf-8'));
if (index[emailSha]) { console.error(`email already registered (id ${index[emailSha].id}) — aborting`); process.exit(1); }

// membership id uniqueness against directory + existing users
const memberId = reg.membershipId ?? null;
if (memberId) {
  const members = JSON.parse(fs.readFileSync(path.join(ROOT, 'directory', 'members.json'), 'utf-8'));
  const takenByMember = members.members.some((m) => m.membershipId === memberId);
  const takenByUser = [...Object.values(index)].some(({ id }) => id === reg.id);
  const dupe = members.members.some((m) => m.id === reg.id);
  if (dupe || takenByMember) { console.error('membership/profile id collides with the directory — assign a fresh FL-XXXX-OD id'); process.exit(1); }
}

const id = reg.id ?? `doc-${crypto.randomBytes(4).toString('hex')}`;
const file = `usr_${crypto.createHash('sha256').update(id).digest('hex').slice(0, 8)}.json`;
const now = new Date().toISOString();
const record = {
  schema: 'focuslinks.user/1',
  id,
  emailSha,
  membershipId: memberId,
  displayName: reg.displayName,
  roleId: reg.roleId ?? null,
  avatar: reg.avatar ?? null,
  credential: { algo: 'bcrypt', cost: COST, hash: bcrypt.hashSync(String(reg.password), COST), rotatedAt: now },
  seed: false,
  createdAt: now,
};
fs.writeFileSync(path.join(USERS, file), JSON.stringify(record, null, 2) + '\n');
index[emailSha] = { id, file };
fs.writeFileSync(indexPath, JSON.stringify(index, null, 2) + '\n');
console.log(`merged registration -> users/${file} (id: ${id})\nNext: review the diff, commit & push. The app can log this user in on the next visit.`);
