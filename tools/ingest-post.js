#!/usr/bin/env node
/**
 * Ingest post create/delete events into FocusLinks-DBv2.
 *
 * Called by .github/workflows/db-ingest.yml with $PAYLOAD_JSON (env) or file arg:
 *   post_create: { "v": 1, "source": "focuslinks-web",
 *                  "post": { "id"?: "post-…", "authorId": "doc-…", "kind": "pearl|media|case|poll|article",
 *                            "pearlHeadline"?, "title"?, "content": "…", "images"?: [https…],
 *                            "tags"?: […], "clinicalData"?: {…}, "createdAt": "ISO" } }
 *   post_delete: { "v": 1, "source": "focuslinks-web",
 *                  "postDelete": { "postId": "post-…", "authorId": "doc-…" } }
 *
 * Gates: author must be a registered user; content bounded; images ≤4 https
 * URLs; tags ≤8; the items collection is capped at 2000 posts.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  fail, loadJSON, saveJSON, userExists, refreshManifest, emitSummary,
} from './lib/dbkit.js';

const KINDS = new Set(['pearl', 'media', 'case', 'poll', 'article']);
const MAX_POSTS = 2000;
const URL_RE = /^https:\/\/[^\s"'<>]+$/i;

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');

const items = loadJSON('posts/items.json');
const index = loadJSON('posts/index.json');
index.all ??= [];
index.byAuthor ??= {};

if (payload.postDelete) {
  const { postId, authorId } = payload.postDelete;
  if (!/^post-[0-9a-f]{8,16}$/.test(String(postId ?? ''))) fail('postId must match post-<hex>');
  if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
  const existing = items.posts.find((p) => p.id === postId);
  if (!existing) fail(`post ${postId} does not exist`);
  if (existing.authorId !== authorId) fail('only the author may delete a post');
  items.posts = items.posts.filter((p) => p.id !== postId);
  index.all = index.all.filter((pid) => pid !== postId);
  if (index.byAuthor[authorId]) index.byAuthor[authorId] = index.byAuthor[authorId].filter((pid) => pid !== postId);
  saveJSON('posts/items.json', items);
  saveJSON('posts/index.json', index);
  const version = refreshManifest('posts/items.json', items.posts.length);
  refreshManifest('posts/index.json', index.all.length);
  emitSummary(`post deleted id=${postId} author=${authorId} version=${version}`);
  process.exit(0);
}

const post = payload.post;
if (!post || typeof post !== 'object') fail('missing post object');
const authorId = String(post.authorId ?? '');
if (!/^doc-[0-9a-f]{8}$/.test(authorId)) fail('authorId must match doc-<8 hex>');
if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
if (!KINDS.has(post.kind)) fail(`unknown post kind "${post.kind}"`);
const content = String(post.content ?? '').trim();
if (content.length < 3 || content.length > 5000) fail('content must be 3–5000 characters');
if (/[\u0000-\u001f\u007f]/.test(content)) fail('content contains control characters');
const images = post.images ?? [];
if (!Array.isArray(images) || images.length > 4 || images.some((u) => !URL_RE.test(String(u)))) {
  fail('images must be ≤4 https URLs');
}
const tags = post.tags ?? [];
if (!Array.isArray(tags) || tags.length > 8 || tags.some((t) => typeof t !== 'string' || t.length > 30)) {
  fail('tags must be ≤8 strings of ≤30 chars');
}
if (post.pearlHeadline && (typeof post.pearlHeadline !== 'string' || post.pearlHeadline.length > 140)) fail('pearlHeadline must be ≤140 chars');
if (post.title && (typeof post.title !== 'string' || post.title.length > 200)) fail('title must be ≤200 chars');
if ('email' in post || 'password' in post) fail('post payload must not contain email/password fields');

if (items.posts.length >= MAX_POSTS) fail(`posts collection is full (${MAX_POSTS})`);
if (items.posts.some((p) => p.id === post.id)) fail(`post id ${post.id} already exists`);

const id = /^post-[0-9a-f]{8,16}$/.test(String(post.id ?? '')) ? post.id : `post-${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
const now = new Date().toISOString();
const record = {
  id,
  authorId,
  kind: post.kind,
  pearlHeadline: post.pearlHeadline ?? null,
  title: post.title ?? null,
  content,
  images,
  tags: tags.map((t) => String(t).trim()).filter(Boolean),
  clinicalData: post.clinicalData && typeof post.clinicalData === 'object' && !Array.isArray(post.clinicalData)
    ? post.clinicalData
    : null,
  createdAt: typeof post.createdAt === 'string' && !Number.isNaN(Date.parse(post.createdAt)) ? post.createdAt : now,
  likes: 0,
  isLiked: false,
};
items.posts.unshift(record);
index.all.unshift(id);
index.byAuthor[authorId] ??= [];
index.byAuthor[authorId].unshift(id);

saveJSON('posts/items.json', items);
saveJSON('posts/index.json', index);
const version = refreshManifest('posts/items.json', items.posts.length);
refreshManifest('posts/index.json', index.all.length);
emitSummary(`post created id=${id} author=${authorId} version=${version}`);
