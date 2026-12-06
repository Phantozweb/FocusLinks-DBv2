#!/usr/bin/env node
/**
 * Ingest circle events into FocusLinks-DBv2 (join / leave / create / thread / message).
 *
 * Called by .github/workflows/db-ingest.yml with $PAYLOAD_JSON (env) or file arg.
 * ONE tool run handles EXACTLY ONE event (exactly one of the five keys below):
 *   circleJoin:    { "v": 1, "source": "focuslinks-web",
 *                    "circleJoin": { "id": "doc-…", "circleId": "grp-…|cir-…" } }
 *   circleLeave:   { …, "circleLeave": { "id": "doc-…", "circleId": "…" } }   // official circles CAN be left
 *   circleCreate:  { …, "circleCreate": { "id": "doc-…",
 *                    "circle": { "name": "…", "description": "…", "specialtyTag"?: "…" } } }
 *   threadPost:    { …, "threadPost": { "id": "doc-…", "circleId": "…",
 *                    "thread": { "id"?: "th-<12hex>", "title": "…", "body": "…", "tags"?: […] } } }
 *   circleMessage: { …, "circleMessage": { "id": "doc-…", "threadId": "th-…",
 *                    "message": { "id"?: "msg-<12hex>", "body": "…" } } }
 *
 * Gates: actor must be a registered user; circle/thread must exist; membership
 * required to post threads or messages (creator auto-joins on circleCreate);
 * name 3–80 / description 10–500 / specialtyTag ≤40 / title 5–140 / thread body
 * 10–4000 (≤8 tags × ≤30) / message body 1–2000; duplicate circle names
 * (case-insensitive) rejected; collections capped. Join/leave keep
 * circles.json membersCount in lockstep with circles/memberships.json byUser
 * entries, and threadPost/circleMessage keep thread replyCount in lockstep
 * with circles/messages.json — tools/validate.js asserts both invariants.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  fail, loadJSON, saveJSON, userExists, requireWriteSig, refreshManifest, emitSummary,
} from './lib/dbkit.js';

const MAX_CIRCLES = 200;
const MAX_THREADS = 5000;
const MAX_MESSAGES = 20000;
const DOC_RE = /^doc-[0-9a-f]{8}$/;
const THREAD_ID_RE = /^th-[0-9a-f]{12}$/;
const MESSAGE_ID_RE = /^msg-[0-9a-f]{12}$/;
const URL_COVER_DEFAULT = 'https://images.unsplash.com/photo-1579684385127-1ef15d508118?w=800&auto=format&fit=crop&q=80';

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');

const EVENT_KEYS = ['circleJoin', 'circleLeave', 'circleCreate', 'threadPost', 'circleMessage'];
const present = EVENT_KEYS.filter((k) => payload[k] !== undefined);
if (present.length === 0) fail(`missing event key (exactly one of: ${EVENT_KEYS.join(', ')})`);
if (present.length > 1) fail(`exactly one event key allowed, got: ${present.join(', ')}`);
const event = payload[present[0]];
if (!event || typeof event !== 'object' || Array.isArray(event)) fail(`missing ${present[0]} object`);

// Identity-bearing write: the actor must prove device-key possession when the
// account is signature-protected (malformed/unknown ids fail in the branches).
const sigActor = String(event.id ?? '').trim();
if (/^doc-[0-9a-f]{8}$/.test(sigActor) && userExists(sigActor)) requireWriteSig(payload, sigActor, present[0]);

const circlesDoc = loadJSON('circles/circles.json');
const memberships = loadJSON('circles/memberships.json');
const threadsDoc = loadJSON('circles/threads.json');
const messagesDoc = loadJSON('circles/messages.json');
circlesDoc.circles ??= [];
memberships.byUser ??= {};
threadsDoc.threads ??= [];
messagesDoc.messages ??= [];

const now = new Date().toISOString();
const findCircle = (circleId) => circlesDoc.circles.find((c) => c.id === circleId);
const genId = (prefix) => `${prefix}-${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
/** byUser entries carry the circleId either bare (string) or as { circleId, joinedAt }. */
const entryCircleId = (e) => (typeof e === 'string' ? e : e?.circleId);
const isMember = (userId, circleId) =>
  Array.isArray(memberships.byUser[userId]) && memberships.byUser[userId].some((e) => entryCircleId(e) === circleId);

const requireUser = (id) => {
  const userId = String(id ?? '');
  if (!DOC_RE.test(userId)) fail(`id must match doc-<8 hex>`);
  if (!userExists(userId)) fail(`id ${userId} is not a registered user`);
  return userId;
};
const requireCircle = (circleId) => {
  const id = String(circleId ?? '');
  if (!id) fail('missing circleId');
  const circle = findCircle(id);
  if (!circle) fail(`circle ${id} does not exist`);
  return circle;
};
const requireMembership = (userId, circleId) => {
  if (!isMember(userId, circleId)) fail(`user ${userId} is not a member of circle ${circleId}`);
};

/* ------------------------------- circleJoin ------------------------------- */
if (payload.circleJoin) {
  const userId = requireUser(event.id);
  const circle = requireCircle(event.circleId);
  if (isMember(userId, circle.id)) fail(`user ${userId} is already a member of circle ${circle.id}`);
  (memberships.byUser[userId] ??= []).push({ circleId: circle.id, joinedAt: now });
  circle.membersCount = (Number(circle.membersCount) || 0) + 1;
  memberships.updatedAt = now;
  circlesDoc.updated = now;
  saveJSON('circles/memberships.json', memberships);
  saveJSON('circles/circles.json', circlesDoc);
  const version = refreshManifest('circles/memberships.json', Object.keys(memberships.byUser).length);
  refreshManifest('circles/circles.json', circlesDoc.circles.length);
  emitSummary(`circle join user=${userId} circle=${circle.id} members=${circle.membersCount} version=${version}`);
  process.exit(0);
}

/* ------------------------------ circleLeave ------------------------------- */
if (payload.circleLeave) {
  const userId = requireUser(event.id);
  const circle = requireCircle(event.circleId);
  requireMembership(userId, circle.id); // official circles CAN be left — no special gate
  memberships.byUser[userId] = memberships.byUser[userId].filter((e) => entryCircleId(e) !== circle.id);
  if (memberships.byUser[userId].length === 0) delete memberships.byUser[userId];
  circle.membersCount = Math.max(0, (Number(circle.membersCount) || 0) - 1);
  memberships.updatedAt = now;
  circlesDoc.updated = now;
  saveJSON('circles/memberships.json', memberships);
  saveJSON('circles/circles.json', circlesDoc);
  const version = refreshManifest('circles/memberships.json', Object.keys(memberships.byUser).length);
  refreshManifest('circles/circles.json', circlesDoc.circles.length);
  emitSummary(`circle leave user=${userId} circle=${circle.id} members=${circle.membersCount} version=${version}`);
  process.exit(0);
}

/* ------------------------------ circleCreate ------------------------------ */
if (payload.circleCreate) {
  const creatorId = requireUser(event.id);
  const circle = event.circle;
  if (!circle || typeof circle !== 'object' || Array.isArray(circle)) fail('missing circle object');

  const name = String(circle.name ?? '').trim();
  if (name.length < 3 || name.length > 80) fail('circle name must be 3–80 characters');
  if (/[\u0000-\u001f\u007f]/.test(name)) fail('circle name contains control characters');
  const description = String(circle.description ?? '').trim();
  if (description.length < 10 || description.length > 500) fail('circle description must be 10–500 characters');
  if (/[\u0000-\u001f\u007f]/.test(description)) fail('circle description contains control characters');
  let specialtyTag = null;
  if (circle.specialtyTag !== undefined && circle.specialtyTag !== null && String(circle.specialtyTag).trim() !== '') {
    specialtyTag = String(circle.specialtyTag).trim();
    if (specialtyTag.length > 40) fail('specialtyTag must be ≤40 characters');
  }
  const lower = name.toLowerCase();
  if (circlesDoc.circles.some((c) => String(c.name ?? '').trim().toLowerCase() === lower)) {
    fail(`a circle named "${name}" already exists (names are case-insensitively unique)`);
  }
  if (circlesDoc.circles.length >= MAX_CIRCLES) fail(`circles collection is full (${MAX_CIRCLES})`);

  let id = genId('cir');
  while (findCircle(id)) id = genId('cir'); // paranoia — randomUUID collisions are negligible
  const record = {
    id,
    name,
    description,
    membersCount: 1,
    category: specialtyTag ?? 'Community',
    coverImage: URL_COVER_DEFAULT, // same neutral cover the app's ProposeCircleModal uses
    isJoined: false, // join state lives in memberships.json, not on the circle record
    isFeatured: false,
    tags: specialtyTag ? [specialtyTag] : [],
    recentTopic: null,
    activeDiscussions: 0,
    type: 'reddit-community',
    channelHandle: null,
    activeOnline: 0,
    unreadCount: 0,
    channels: [{ id: 'ch-1', name: 'general', description: 'General discussion', category: 'discussion' }],
    rules: [],
    isOfficial: false,
  };
  circlesDoc.circles.push(record);
  circlesDoc.count = circlesDoc.circles.length;
  circlesDoc.updated = now;

  // creator auto-join
  (memberships.byUser[creatorId] ??= []).push({ circleId: id, joinedAt: now });
  memberships.updatedAt = now;

  saveJSON('circles/circles.json', circlesDoc);
  saveJSON('circles/memberships.json', memberships);
  const version = refreshManifest('circles/circles.json', circlesDoc.circles.length);
  refreshManifest('circles/memberships.json', Object.keys(memberships.byUser).length);
  emitSummary(`circle created id=${id} creator=${creatorId} members=1 version=${version}`);
  process.exit(0);
}

/* ------------------------------- threadPost ------------------------------- */
if (payload.threadPost) {
  const authorId = requireUser(event.id);
  const circle = requireCircle(event.circleId);
  requireMembership(authorId, circle.id);
  const thread = event.thread;
  if (!thread || typeof thread !== 'object' || Array.isArray(thread)) fail('missing thread object');

  const title = String(thread.title ?? '').trim();
  if (title.length < 5 || title.length > 140) fail('thread title must be 5–140 characters');
  const body = String(thread.body ?? '').trim();
  if (body.length < 10 || body.length > 4000) fail('thread body must be 10–4000 characters');
  if (/[\u0000-\u001f\u007f]/.test(body)) fail('thread body contains control characters');
  const tags = thread.tags ?? [];
  if (!Array.isArray(tags) || tags.length > 8 || tags.some((t) => typeof t !== 'string' || t.length > 30)) {
    fail('tags must be ≤8 strings of ≤30 chars');
  }
  if (threadsDoc.threads.length >= MAX_THREADS) fail(`threads collection is full (${MAX_THREADS})`);

  // Client-provided ids are strict: a malformed id would strand the client's
  // later circleMessage(threadId) reference, so reject instead of regenerating.
  let id = genId('th');
  if (thread.id !== undefined && thread.id !== null && String(thread.id).trim() !== '') {
    if (!THREAD_ID_RE.test(String(thread.id))) fail('if provided, thread id must match th-<12 hex>');
    id = thread.id;
  }
  if (threadsDoc.threads.some((t) => t.id === id)) fail(`thread id ${id} already exists`);

  // Record shape mirrors the app's CircleThread (Omit<'author'> + authorId):
  // CirclesView.tsx maps id, circleId, authorId, createdAt, title, content,
  // flair, flairColor, upvotes, commentsCount, image?, isPinned? — replyCount
  // and commentsCount are kept equal (messages.json is the source of truth).
  const record = {
    id,
    circleId: circle.id,
    authorId,
    createdAt: now,
    title,
    content: body,
    tags: tags.map((t) => String(t).trim()).filter(Boolean),
    flair: 'Discussion',
    flairColor: 'blue',
    upvotes: 0,
    replyCount: 0,
    commentsCount: 0,
    image: null,
    isPinned: false,
  };
  threadsDoc.threads.unshift(record);
  threadsDoc.count = threadsDoc.threads.length;
  threadsDoc.updated = now;
  if (typeof circle.activeDiscussions === 'number') circle.activeDiscussions += 1;
  circlesDoc.updated = now;

  saveJSON('circles/threads.json', threadsDoc);
  saveJSON('circles/circles.json', circlesDoc);
  const version = refreshManifest('circles/threads.json', threadsDoc.threads.length);
  refreshManifest('circles/circles.json', circlesDoc.circles.length);
  emitSummary(`thread posted id=${id} circle=${circle.id} author=${authorId} version=${version}`);
  process.exit(0);
}

/* ------------------------------ circleMessage ----------------------------- */
if (payload.circleMessage) {
  const authorId = requireUser(event.id);
  const threadId = String(event.threadId ?? '');
  const thread = threadsDoc.threads.find((t) => t.id === threadId);
  if (!thread) fail(`thread ${threadId} does not exist`);
  requireMembership(authorId, thread.circleId); // author must be a member of the thread's circle
  const message = event.message;
  if (!message || typeof message !== 'object' || Array.isArray(message)) fail('missing message object');

  const body = String(message.body ?? '').trim();
  if (body.length < 1 || body.length > 2000) fail('message body must be 1–2000 characters');
  if (/[\u0000-\u001f\u007f]/.test(body)) fail('message body contains control characters');
  if (messagesDoc.messages.length >= MAX_MESSAGES) fail(`messages collection is full (${MAX_MESSAGES})`);

  let id = genId('msg');
  if (message.id !== undefined && message.id !== null && String(message.id).trim() !== '') {
    if (!MESSAGE_ID_RE.test(String(message.id))) fail('if provided, message id must match msg-<12 hex>');
    id = message.id;
  }
  if (messagesDoc.messages.some((m) => m.id === id)) fail(`message id ${id} already exists`);

  const record = { id, threadId, authorId, body, createdAt: now };
  messagesDoc.messages.unshift(record);
  messagesDoc.count = messagesDoc.messages.length;
  messagesDoc.updated = now;
  thread.replyCount = (Number(thread.replyCount) || 0) + 1;
  if (typeof thread.commentsCount === 'number') thread.commentsCount = thread.replyCount;

  saveJSON('circles/messages.json', messagesDoc);
  saveJSON('circles/threads.json', threadsDoc);
  const version = refreshManifest('circles/messages.json', messagesDoc.messages.length);
  refreshManifest('circles/threads.json', threadsDoc.threads.length);
  emitSummary(`circle message id=${id} thread=${threadId} author=${authorId} replies=${thread.replyCount} version=${version}`);
  process.exit(0);
}
