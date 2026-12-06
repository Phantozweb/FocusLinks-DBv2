#!/usr/bin/env node
/**
 * Ingest a profile update (My Profile section edits) into FocusLinks-DBv2.
 *
 * Called by .github/workflows/db-ingest.yml with $PAYLOAD_JSON (env) or file arg:
 *   { "v": 1, "source": "focuslinks-web",
 *     "profileUpdate": { "id": "doc-…", "patch": { …fields… } } }
 *
 * Hard gates: the profile id must belong to a registered user (users/index.json),
 * the patch is whitelist+bound validated (string lengths, array sizes, https URLs,
 * known roleId), and the record never contains raw emails or credentials — the
 * validator's email-leak scan runs on profiles/ too. The profile record is
 * created on first update (initialized from the credential record) so every
 * registered user has a writable profile in the DB.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  ROOT, fail, idSha8, loadJSON, saveJSON, exists, knownRoleIds,
  userExists, requireWriteSig, refreshManifest, emitSummary,
} from './lib/dbkit.js';

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');
const upd = payload.profileUpdate;
if (!upd || typeof upd !== 'object') fail('missing profileUpdate object');
const id = String(upd.id ?? '').trim();
if (!/^doc-[0-9a-f]{8}$/.test(id)) fail(`profile id "${id}" must match doc-<8 hex>`);
if (!userExists(id)) fail(`profile id ${id} is not a registered user`);
// Identity-bearing write: signature-protected accounts must sign their patches.
requireWriteSig(payload, id, 'profile_update');
const patch = upd.patch;
if (!patch || typeof patch !== 'object' || Array.isArray(patch)) fail('missing patch object');

const URL_RE = /^https:\/\/[^\s"'<>]+$/i;
const strBounded = (v, max) => typeof v === 'string' && v.trim().length <= max && !/[\u0000-\u001f\u007f]/.test(v);

const FILE = `profiles/prof_${idSha8(id)}.json`;
const now = new Date().toISOString();

// Current record (or initialize from the credential record on first edit).
let record = exists(FILE) ? loadJSON(FILE) : null;
if (!record) {
  const index = loadJSON('users/index.json');
  const entry = Object.values(index).find((e) => e.id === id);
  const user = loadJSON(`users/${entry.file}`);
  record = {
    schema: 'focuslinks.profile/1',
    id,
    emailSha: user.emailSha,
    membershipId: user.membershipId ?? null,
    displayName: user.displayName,
    roleId: user.roleId ?? null,
    avatar: user.avatar ?? null,
    bannerImage: null,
    credentials: '',
    headline: '',
    about: '',
    currentRole: '',
    clinicName: '',
    location: '',
    cityState: '',
    licenseNumber: '',
    licenseState: '',
    npiNumber: '',
    openTo: { referrals: false, consulting: false, clinicalTrials: false, locumTenens: false },
    clinicalSpecialties: [],
    experiences: [],
    education: [],
    certifications: [],
    diagnosticTechnologies: [],
    publications: [],
    createdAt: now,
    updatedAt: now,
  };
}

/* ------------------------------ field validation ------------------------- */
const SCALARS = {
  displayName: [2, 60], credentials: [0, 80], headline: [0, 140], about: [0, 3000],
  currentRole: [0, 120], clinicName: [0, 120], location: [0, 120], cityState: [0, 120],
  licenseNumber: [0, 40], licenseState: [0, 40], npiNumber: [0, 20],
};
const LIST_FIELDS = ['clinicalSpecialties', 'experiences', 'education', 'certifications', 'diagnosticTechnologies', 'publications'];

const MULTILINE = new Set(['about', 'headline']);
for (const [field, [min, max]] of Object.entries(SCALARS)) {
  if (!(field in patch)) continue;
  const v = patch[field];
  if (v === null) { record[field] = field === 'displayName' ? record.displayName : ''; continue; }
  if (MULTILINE.has(field)) {
    // multiline fields keep newlines; other control chars are stripped
    const clean = v.replace(/\r\n/g, '\n').replace(/[\u0000-\u001f\u007f]/g, (c) => (c === '\n' ? '\n' : ' ')).trim();
    if (clean.length < min || clean.length > max) fail(`${field} must be ${min}–${max} chars`);
    record[field] = clean.replace(/\n{3,}/g, '\n\n');
  } else {
    if (!strBounded(v, max) || v.trim().length < min) fail(`${field} must be a string of ${min}–${max} chars`);
    record[field] = v.trim().replace(/\s+/g, ' ');
  }
}

if ('roleId' in patch && patch.roleId !== null && !knownRoleIds().has(patch.roleId)) {
  fail(`unknown roleId "${patch.roleId}"`);
}
if ('avatar' in patch && patch.avatar !== null && (!URL_RE.test(String(patch.avatar)) || String(patch.avatar).length > 500)) {
  fail('avatar must be an https URL or null');
}
if ('bannerImage' in patch && patch.bannerImage !== null && (!URL_RE.test(String(patch.bannerImage)) || String(patch.bannerImage).length > 500)) {
  fail('bannerImage must be an https URL or null');
}
if ('membershipId' in patch) {
  const mid = patch.membershipId ? String(patch.membershipId).trim().toUpperCase() : null;
  if (mid !== null && !/^FL-\d{4,5}-OD$/.test(mid)) fail('membershipId must look like FL-1234-OD');
  if (mid !== null) {
    const takenByMember = loadJSON('directory/members.json').members.some((m) => m.membershipId === mid);
    const takenByProfile = fs.readdirSync(path.join(ROOT, 'profiles')).some((f) => {
      if (!/^prof_[0-9a-f]{8}\.json$/.test(f)) return false;
      const p = loadJSON(`profiles/${f}`);
      return p.id !== id && p.membershipId === mid;
    });
    const usersIndex = loadJSON('users/index.json');
    const ownUserFile = new Map(Object.values(usersIndex).map((e) => [e.id, e.file])).get(id);
    const takenByUser = fs.readdirSync(path.join(ROOT, 'users')).some((f) => {
      if (!/^usr_[0-9a-f]{8}\.json$/.test(f) || f === ownUserFile) return false;
      return loadJSON(`users/${f}`).membershipId === mid;
    });
    if (takenByMember || takenByProfile || takenByUser) fail(`membershipId ${mid} is already assigned`);
  }
  record.membershipId = mid;
}
if ('openTo' in patch) {
  if (!patch.openTo || typeof patch.openTo !== 'object' || Array.isArray(patch.openTo)) fail('openTo must be an object');
  const flags = ['referrals', 'consulting', 'clinicalTrials', 'locumTenens'];
  record.openTo = { ...record.openTo, ...Object.fromEntries(flags.filter((f) => f in patch.openTo).map((f) => [f, Boolean(patch.openTo[f])])) };
}
for (const field of LIST_FIELDS) {
  if (!(field in patch)) continue;
  const arr = patch[field];
  if (!Array.isArray(arr) || arr.length > 30) fail(`${field} must be an array of ≤30 items`);
  for (const item of arr) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) fail(`${field} items must be objects`);
    for (const [k, v] of Object.entries(item)) {
      if (typeof v === 'string' && v.length > 400) fail(`${field} item field "${k}" exceeds 400 chars`);
      if (typeof v === 'string' && /[\u0000-\u001f\u007f]/.test(v)) fail(`${field} item field "${k}" has control characters`);
      if ((k === 'link' || k === 'doi' || k === 'url') && v && !URL_RE.test(v)) fail(`${field} item ${k} must be an https URL`);
    }
  }
  record[field] = arr;
}

/* ----------------------------- immutable guards -------------------------- */
if ('email' in patch || 'password' in patch || 'emailSha' in patch || 'credential' in patch) {
  fail('patch contains forbidden fields (email/credential data never flows through profile updates)');
}
record.roleId = 'roleId' in patch ? patch.roleId : record.roleId;
record.avatar = 'avatar' in patch ? patch.avatar : record.avatar;
record.bannerImage = 'bannerImage' in patch ? patch.bannerImage : record.bannerImage;
if (record.displayName.length < 2) fail('displayName must stay ≥2 chars');
record.updatedAt = now;

saveJSON(FILE, record);

/* ------------------------------- manifest -------------------------------- */
const version = refreshManifest(FILE, 1);
emitSummary(`profile id=${id} file=${FILE} version=${version}`);
