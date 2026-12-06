#!/usr/bin/env node
/**
 * Ingest a media_upload event into FocusLinks-DBv2 — the app's image DB.
 *
 * The dispatch API caps client_payload at ~64KB, so images travel in BASE64
 * CHUNKS. Each chunk is one repository_dispatch that commits one part file;
 * when the LAST chunk arrives this tool assembles, verifies, and commits the
 * final media file. The workflow's concurrency group serializes runs, so
 * chunks accumulate safely across runs in media/parts/<uploadId>/.
 *
 *   media_upload: { "v": 1, "source": "focuslinks-web",
 *                   "mediaUpload": {
 *                     "id": "doc-1a2b3c4d",         // owner (subdirectory per user)
 *                     "kind": "avatar|post|banner",
 *                     "part": { "uploadId": "mu-<12hex>", "index": 0, "total": 3,
 *                               "dataB64": "<≤48000 chars>" },
 *                     "meta": { "mime": "image/jpeg", "bytes": 123456,
 *                               "sha1": "<40 hex of the full decoded file>" }
 *                   },
 *                   "sig": { … device write-signature, REQUIRED … } }
 *
 * Gates: registered + SIGNATURE-PROTECTED owner (requireWriteSig — the exposed
 * trigger token must never be able to store media under someone else's name),
 * strict base64, per-file byte cap (1.2MB), magic-byte mime sniff must match
 * the declared mime, client-computed sha1 must match the assembled bytes.
 * Final file: media/u-<sha8(id)>/avatar-<sha1-10>.<ext> for avatars, else
 * media/u-<sha8(id)>/<sha1-12>.<ext> — content-addressed, so every new version
 * of an image is a NEW file (CDN caches never serve a stale avatar).
 *
 * The CLIENT constructs the final URL before dispatching (the sha1 is
 * client-computed), so the app can immediately reference the uploaded image:
 *   https://raw.githubusercontent.com/Phantozweb/FocusLinks-DBv2/refs/heads/main/<finalRel>
 *
 * Abandoned uploads are garbage-collected on a 7-day part TTL.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  fail, exists, userExists, requireWriteSig, refreshManifest,
  emitSummary, sha256Hex, ROOT,
} from './lib/dbkit.js';

const MIME_EXT = new Map([['image/jpeg', 'jpg'], ['image/png', 'png'], ['image/webp', 'webp']]);
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const DOC_RE = /^doc-[0-9a-f]{8}$/;
const UPLOAD_RE = /^mu-[0-9a-f]{12}$/;
const MAX_PART_B64 = 48_000;
const MAX_PARTS = 40;
const MAX_FILE_BYTES = 1_200_000;
const PART_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PARTS_ROOT = 'media/parts';

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');

const ev = payload.mediaUpload;
if (!ev || typeof ev !== 'object' || Array.isArray(ev)) fail('missing mediaUpload object');

/* ------------------------- owner + signature gate ------------------------- */

const id = String(ev.id ?? '').trim();
if (!DOC_RE.test(id)) fail(`media owner id "${id}" must match doc-<8 hex>`);
if (!userExists(id)) fail(`media owner ${id} is not a registered user`);
// Signature-protected accounts MUST sign every media chunk — files are stored
// under the owner's own directory, so an unsigned chunk is identity forgery.
requireWriteSig(payload, id, 'media_upload');

/* ------------------------------- kind + part ------------------------------ */

const kind = String(ev.kind ?? '');
if (!['avatar', 'post', 'banner'].includes(kind)) fail('kind must be avatar | post | banner');

const part = ev.part;
if (!part || typeof part !== 'object' || Array.isArray(part)) fail('missing part object');
const uploadId = String(part.uploadId ?? '');
if (!UPLOAD_RE.test(uploadId)) fail('part.uploadId must match mu-<12 hex>');
const index = Number(part.index);
const total = Number(part.total);
if (!Number.isInteger(index) || index < 0 || !Number.isInteger(total) || total < 1 || total > MAX_PARTS) {
  fail(`part.index/total must be integers with 0 ≤ index < total ≤ ${MAX_PARTS}`);
}
if (index >= total) fail('part.index must be < part.total');
const dataB64 = String(part.dataB64 ?? '');
if (dataB64.length === 0 || dataB64.length > MAX_PART_B64 || !B64_RE.test(dataB64)) {
  fail(`part.dataB64 must be 1–${MAX_PART_B64} strict base64 chars`);
}

const meta = ev.meta;
if (!meta || typeof meta !== 'object' || Array.isArray(meta)) fail('missing meta object');
const mime = String(meta.mime ?? '');
if (!MIME_EXT.has(mime)) fail('meta.mime must be image/jpeg | image/png | image/webp');
const declaredBytes = Number(meta.bytes);
if (!Number.isInteger(declaredBytes) || declaredBytes < 1 || declaredBytes > MAX_FILE_BYTES) {
  fail(`meta.bytes must be 1–${MAX_FILE_BYTES}`);
}
const declaredSha1 = String(meta.sha1 ?? '');
if (!/^[0-9a-f]{40}$/.test(declaredSha1)) fail('meta.sha1 must be a lowercase 40-hex sha1 of the full file');

/* ------------------------------ GC stale parts ---------------------------- */

const partsAbsRoot = path.join(ROOT, PARTS_ROOT);
if (exists(PARTS_ROOT)) {
  const nowMs = Date.now();
  for (const dir of fs.readdirSync(partsAbsRoot, { withFileTypes: true })) {
    if (!dir.isDirectory()) continue;
    const dirAbs = path.join(partsAbsRoot, dir.name);
    try {
      const mtime = fs.statSync(dirAbs).mtimeMs;
      if (nowMs - mtime > PART_TTL_MS) fs.rmSync(dirAbs, { recursive: true, force: true });
    } catch { /* raced GC — harmless */ }
  }
}

/* ------------------------------ store the chunk --------------------------- */

const partsDir = path.posix.join(PARTS_ROOT, uploadId);
const partsAbsDir = path.join(ROOT, partsDir);
fs.mkdirSync(partsAbsDir, { recursive: true });
fs.writeFileSync(path.join(partsAbsDir, `${index}.b64`), dataB64);

const chunkFiles = fs.readdirSync(partsAbsDir).filter((f) => /^\d+\.b64$/.test(f));
if (chunkFiles.length < total) {
  emitSummary(`media chunk ${index + 1}/${total} stored (${uploadId}, kind=${kind})`);
  process.exit(0);
}

/* ------------------------------- assemble --------------------------------- */

const ordered = Array.from({ length: total }, (_, i) => `${i}.b64`);
if (!ordered.every((f) => chunkFiles.includes(f))) {
  fail(`upload ${uploadId} is malformed — expected ${total} chunks 0..${total - 1}`);
}
const buf = Buffer.concat(ordered.map((f) => Buffer.from(fs.readFileSync(path.join(partsAbsDir, f), 'utf-8'), 'base64')));
if (buf.length !== declaredBytes) fail(`assembled size ${buf.length} != declared ${declaredBytes}`);
if (buf.length > MAX_FILE_BYTES) fail(`assembled file exceeds ${MAX_FILE_BYTES} bytes`);

// Magic-byte sniff must agree with the declared mime.
const magic = (hex, offset = 0) => Buffer.from(hex, 'hex').compare(buf.subarray(offset, offset + hex.length / 2)) === 0;
const sniffed = magic('ffd8ff') ? 'image/jpeg'
  : magic('89504e470d0a1a0a') ? 'image/png'
    : (magic('52494646') && magic('57454250', 8)) ? 'image/webp'
      : null;
if (sniffed !== mime) fail(`mime mismatch — declared ${mime}, magic bytes say ${sniffed ?? 'unknown'}`);

const sha1 = crypto.createHash('sha1').update(buf).digest('hex');
if (sha1 !== declaredSha1) fail('sha1 mismatch — assembled bytes differ from the client-computed digest');

/* ---------------------------- commit the file ----------------------------- */

const userSha8 = sha256Hex(id).slice(0, 8);
const stem = kind === 'avatar' ? `avatar-${sha1.slice(0, 10)}` : sha1.slice(0, 12);
const finalRel = path.posix.join('media', `u-${userSha8}`, `${stem}.${MIME_EXT.get(mime)}`);
const finalAbs = path.join(ROOT, finalRel);
fs.mkdirSync(path.dirname(finalAbs), { recursive: true });
fs.writeFileSync(finalAbs, buf);
fs.rmSync(partsAbsDir, { recursive: true, force: true });

// Track the media file in the manifest — validator checks every listed entry
// against disk, so committed images are integrity-covered too.
const version = refreshManifest(finalRel);

emitSummary(`media committed ${finalRel} kind=${kind} bytes=${buf.length} sha1=${sha1.slice(0, 10)} version=${version}`);
