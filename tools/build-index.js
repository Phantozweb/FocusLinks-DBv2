#!/usr/bin/env node
/** Rebuild users/index.json from the user records on disk.
 * Run: node tools/build-index.js
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const USERS = path.join(ROOT, 'users');

const index = {};
for (const f of fs.readdirSync(USERS).sort()) {
  if (!/^usr_[0-9a-f]{8}\.json$/.test(f)) continue;
  const u = JSON.parse(fs.readFileSync(path.join(USERS, f), 'utf-8'));
  if (!u.emailSha || !u.id) throw new Error(`${f}: missing emailSha or id`);
  if (index[u.emailSha]) throw new Error(`${f}: emailSha collision with ${index[u.emailSha].id}`);
  index[u.emailSha] = { id: u.id, file: f };
}
fs.writeFileSync(path.join(USERS, 'index.json'), JSON.stringify(index, null, 2) + '\n');
console.log(`users/index.json rebuilt — ${Object.keys(index).length} entries`);
