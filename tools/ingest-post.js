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
  fail, loadJSON, saveJSON, userExists, requireWriteSig, refreshManifest, emitSummary,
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
  requireWriteSig(payload, authorId, 'post_delete');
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

/* --------------------------- helpers ------------------------------------- */
/** The notifications collection is capped — a full bell must never wedge ingest. */
function notifCapOk() {
  const notif = loadJSON('notifications/notifications.json');
  return (notif.notifications ?? []).length < 500;
}

/* ------------------------- post_comment ---------------------------------- */
if (payload.postComment) {
  const { postId, authorId, comment } = payload.postComment;
  if (!/^post-[0-9a-f]{8,16}$/.test(String(postId ?? ''))) fail('postId must match post-<hex>');
  if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
  requireWriteSig(payload, authorId, 'post_comment');
  if (!comment || typeof comment !== 'object') fail('missing comment object');
  const content = String(comment.content ?? '').trim();
  if (content.length < 1 || content.length > 1000) fail('comment must be 1-1000 characters');
  if (/[\u0000-\u001f\u007f]/.test(content)) fail('comment contains control characters');
  const existing = items.posts.find((p) => p.id === postId);
  if (!existing) fail(`post ${postId} does not exist`);
  existing.comments ??= [];
  if (existing.comments.length >= 200) fail('comment cap (200) reached for this post');
  const nowIso = new Date().toISOString();
  const row = {
    id: String(comment.id ?? `c-${crypto.randomBytes(6).toString('hex')}`).slice(0, 40),
    authorId,
    content,
    createdAt: typeof comment.createdAt === 'string' && !Number.isNaN(Date.parse(comment.createdAt)) ? comment.createdAt : nowIso,
    likes: 0,
  };
  existing.comments.push(row);
  saveJSON('posts/items.json', items);
  const version = refreshManifest('posts/items.json', items.posts.length);
  if (existing.authorId && existing.authorId !== authorId && notifCapOk()) {
    const members = loadJSON('directory/members.json');
    const actor = (members.members ?? members).find?.((m) => m.id === authorId);
    const notif = loadJSON('notifications/notifications.json');
    notif.notifications ??= [];
    notif.notifications.unshift({
      id: `n-${crypto.randomBytes(8).toString('hex')}`, type: 'comment',
      actorId: authorId, actorName: actor?.name ?? 'Verified member',
      actorCredentials: actor?.credentials ?? '', actorAvatar: actor?.avatar ?? '',
      text: 'commented on your post', targetId: postId, createdAt: row.createdAt, unread: true,
    });
    notif.count = notif.notifications.length; notif.updated = nowIso;
    saveJSON('notifications/notifications.json', notif);
    refreshManifest('notifications/notifications.json', notif.notifications.length);
  }
  emitSummary(`post_comment id=${row.id} post=${postId} author=${authorId} version=${version}`);
  process.exit(0);
}

/* ------------------------ post_engagement -------------------------------- */
if (payload.postEngagement) {
  const { postId, authorId, action } = payload.postEngagement;
  if (!['like', 'unlike', 'repost', 'unrepost'].includes(action)) fail('unknown engagement action');
  if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
  requireWriteSig(payload, authorId, 'post_engagement');
  const existing = items.posts.find((p) => p.id === postId);
  if (!existing) fail(`post ${postId} does not exist`);
  if (action === 'like' || action === 'unlike') {
    existing.likes = Math.max(0, (existing.likes ?? 0) + (action === 'like' ? 1 : -1));
  } else {
    existing.reposts = Math.max(0, (existing.reposts ?? 0) + (action === 'repost' ? 1 : -1));
  }
  saveJSON('posts/items.json', items);
  const version = refreshManifest('posts/items.json', items.posts.length);
  if (action === 'like' && existing.authorId && existing.authorId !== authorId && notifCapOk()) {
    const members = loadJSON('directory/members.json');
    const actor = (members.members ?? members).find?.((m) => m.id === authorId);
    const notif = loadJSON('notifications/notifications.json');
    notif.notifications ??= [];
    const nowIso = new Date().toISOString();
    notif.notifications.unshift({
      id: `n-${crypto.randomBytes(8).toString('hex')}`, type: 'like',
      actorId: authorId, actorName: actor?.name ?? 'Verified member',
      actorCredentials: actor?.credentials ?? '', actorAvatar: actor?.avatar ?? '',
      text: 'liked your post', targetId: postId, createdAt: nowIso, unread: true,
    });
    notif.count = notif.notifications.length; notif.updated = nowIso;
    saveJSON('notifications/notifications.json', notif);
    refreshManifest('notifications/notifications.json', notif.notifications.length);
  }
  emitSummary(`post_engagement action=${action} post=${postId} author=${authorId} likes=${existing.likes ?? 0} reposts=${existing.reposts ?? 0} version=${version}`);
  process.exit(0);
}

const post = payload.post;
if (!post || typeof post !== 'object') fail('missing post object');

const authorId = String(post.authorId ?? '');
if (!/^doc-[0-9a-f]{8}$/.test(authorId)) fail('authorId must match doc-<8 hex>');
if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
requireWriteSig(payload, authorId, 'post_create');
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

// Round-trip fidelity: the card's exact category plus poll/article payloads so
// a synced post reloads as the same card it was composed as.
const CARD_CATEGORIES = new Set(['slit-lamp', 'oct', 'topography', 'poll', 'pearl', 'grand-rounds', 'article', 'media']);
if (post.cardCategory != null && (typeof post.cardCategory !== 'string' || !CARD_CATEGORIES.has(post.cardCategory))) {
  fail(`unknown cardCategory "${post.cardCategory}"`);
}
let pollOut = null;
if (post.poll != null) {
  if (typeof post.poll !== 'object' || Array.isArray(post.poll)) fail('poll must be an object');
  const opts = post.poll.options;
  if (!Array.isArray(opts) || opts.length < 2 || opts.length > 4) fail('poll.options must be 2–4 entries');
  for (const o of opts) {
    if (!o || typeof o.id !== 'string' || o.id.length > 40 || typeof o.text !== 'string' || !o.text.trim() || o.text.length > 200) {
      fail('each poll option needs an id (≤40) and text (≤200)');
    }
  }
  pollOut = {
    options: opts.map((o) => ({ id: String(o.id), text: String(o.text).trim() })),
    multipleChoice: Boolean(post.poll.multipleChoice),
    votes: Object.fromEntries(opts.map((o) => [String(o.id), 0])),
  };
}
let articleOut = null;
if (post.article != null) {
  if (typeof post.article !== 'object' || Array.isArray(post.article)) fail('article must be an object');
  const a = post.article;
  const sections = a.sections == null ? null : a.sections;
  if (sections != null) {
    if (!Array.isArray(sections) || sections.length > 20) fail('article.sections must be ≤20 entries');
    for (const s of sections) {
      if (!s || typeof s.heading !== 'string' || s.heading.length > 200 || typeof s.body !== 'string' || s.body.length > 8000) {
        fail('each article section needs heading (≤200) and body (≤8000)');
      }
    }
  }
  const citations = a.citations == null ? null : a.citations;
  if (citations != null) {
    if (!Array.isArray(citations) || citations.length > 40 || citations.some((c) => typeof c !== 'string' || c.length > 400)) {
      fail('article.citations must be ≤40 strings of ≤400 chars');
    }
  }
  articleOut = {
    subtitle: typeof a.subtitle === 'string' ? a.subtitle.slice(0, 300) : null,
    abstract: typeof a.abstract === 'string' ? a.abstract.slice(0, 2000) : null,
    readTimeMinutes: Number.isFinite(a.readTimeMinutes) ? Math.max(1, Math.min(120, Math.round(a.readTimeMinutes))) : null,
    sections: sections ? sections.map((s) => ({ heading: String(s.heading), body: String(s.body) })) : null,
    citations: citations ? citations.map((c) => String(c)) : null,
    peerReviewed: Boolean(a.peerReviewed),
  };
}

if (items.posts.length >= MAX_POSTS) fail(`posts collection is full (${MAX_POSTS})`);
if (items.posts.some((p) => p.id === post.id)) fail(`post id ${post.id} already exists`);

const id = /^post-[0-9a-f]{8,16}$/.test(String(post.id ?? '')) ? post.id : `post-${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
const now = new Date().toISOString();
const record = {
  id,
  authorId,
  kind: post.kind,
  cardCategory: typeof post.cardCategory === 'string' ? post.cardCategory : null,
  pearlHeadline: post.pearlHeadline ?? null,
  title: post.title ?? null,
  content,
  images,
  tags: tags.map((t) => String(t).trim()).filter(Boolean),
  clinicalData: post.clinicalData && typeof post.clinicalData === 'object' && !Array.isArray(post.clinicalData)
    ? post.clinicalData
    : null,
  poll: pollOut,
  article: articleOut,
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
