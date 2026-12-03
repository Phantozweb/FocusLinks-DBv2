#!/usr/bin/env node
/**
 * Generate a user credential record and register it in users/index.json.
 *
 * Input JSON (file or stdin):
 *   { "id": "doc-jane-doe", "email": "jane@clinic.org", "password": "…",
 *     "displayName": "Dr. Jane Doe", "roleId": "ophthalmologist",
 *     "membershipId": "FL-1234-OD", "avatar": null }
 *
 * The raw email and password are used only in-memory: the stored record
 * contains sha256(lower(email)) as the lookup key and a bcrypt cost-12 hash.
 * Run: node tools/generate-credentials.js <input.json>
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
const BCRYPT_RE = /^\$2[aby]\$12\$[./A-Za-z0-9]{53}$/;

const inputPath = process.argv[2];
if (!inputPath) { console.error('usage: node tools/generate-credentials.js <input.json>'); process.exit(1); }
const input = JSON.parse(fs.readFileSync(inputPath, 'utf-8'));
for (const k of ['id', 'email', 'password']) if (!input[k]) { console.error(`missing field: ${k}`); process.exit(1); }
if (String(input.password).length < 8) { console.error('password must be at least 8 characters'); process.exit(1); }

const emailSha = crypto.createHash('sha256').update(String(input.email).trim().toLowerCase()).digest('hex');
const indexPath = path.join(USERS, 'index.json');
const index = JSON.parse(fs.readFileSync(indexPath, 'utf-8'));
if (index[emailSha]) { console.error(`email already registered (id ${index[emailSha].id})`); process.exit(1); }

const file = `usr_${crypto.createHash('sha256').update(input.id).digest('hex').slice(0, 8)}.json`;
const now = new Date().toISOString();
const record = {
  schema: 'focuslinks.user/1',
  id: input.id,
  emailSha,
  membershipId: input.membershipId ?? null,
  displayName: input.displayName ?? input.id,
  roleId: input.roleId ?? null,
  avatar: input.avatar ?? null,
  credential: { algo: 'bcrypt', cost: COST, hash: bcrypt.hashSync(String(input.password), COST), rotatedAt: now },
  seed: false,
  createdAt: now,
};
if (!BCRYPT_RE.test(record.credential.hash)) { console.error('generated hash failed format check'); process.exit(1); }

fs.writeFileSync(path.join(USERS, file), JSON.stringify(record, null, 2) + '\n');
index[emailSha] = { id: input.id, file };
fs.writeFileSync(indexPath, JSON.stringify(index, null, 2) + '\n');
console.log(`user ${input.id} written to users/${file} and indexed (raw email/password never stored)`);
