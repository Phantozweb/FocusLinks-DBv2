#!/usr/bin/env node
/**
 * Ingest consult question/answer events into FocusLinks-DBv2.
 *
 * Called by .github/workflows/db-ingest.yml with a payload file:
 *   consult_question: { "v": 1, "source": "focuslinks-web",
 *                       "consultQuestion": { "authorId": "doc-…",
 *                         "question": { "id": "q-…", "topicId": "topic-…", "topicName": "…",
 *                                       "title": "…", "content": "…", "tags": […], "createdAt": "ISO" } } }
 *   consult_answer:   { "v": 1, "source": "focuslinks-web",
 *                       "consultAnswer": { "questionId": "q-…", "authorId": "doc-…",
 *                         "answer": { "id": "ans-…", "content": "…", "pearls"?: […], "createdAt": "ISO" } } }
 *
 * Gates: author must be registered; the topic must exist; title/content bounded;
 * tags ≤8; answers capped at 100 per question. Both events notify the peer.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  fail, loadJSON, saveJSON, userExists, requireWriteSig, refreshManifest, emitSummary,
} from './lib/dbkit.js';

const URL_RE = /^https:\/\/[^\s"'<>]+$/i;

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');

const questionsFile = loadJSON('consults/questions.json');
questionsFile.questions ??= [];
const topicsFile = loadJSON('consults/topics.json');
topicsFile.topics ??= [];

/** Actor display fields, resolved from the directory for notification rows. */
function actorFields(authorId) {
  const members = loadJSON('directory/members.json');
  const actor = (members.members ?? members).find?.((m) => m.id === authorId);
  return {
    actorId: authorId,
    actorName: actor?.name ?? 'Verified member',
    actorCredentials: actor?.credentials ?? '',
    actorAvatar: actor?.avatar ?? '',
  };
}

function notify(type, target, text, authorId, createdAt) {
  const notif = loadJSON('notifications/notifications.json');
  notif.notifications ??= [];
  if (notif.notifications.length >= 500) return;
  notif.notifications.unshift({
    id: `n-${crypto.randomBytes(8).toString('hex')}`,
    type,
    ...actorFields(authorId),
    text,
    targetId: target,
    createdAt,
    unread: true,
  });
  notif.count = notif.notifications.length;
  notif.updated = createdAt;
  saveJSON('notifications/notifications.json', notif);
  refreshManifest('notifications/notifications.json', notif.notifications.length);
}

function validIso(v, fallback) {
  return typeof v === 'string' && !Number.isNaN(Date.parse(v)) ? v : fallback;
}

/* ------------------------- consult_question ------------------------------- */
if (payload.consultQuestion) {
  const { authorId, question } = payload.consultQuestion;
  if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
  requireWriteSig(payload, authorId, 'consult_question');
  if (!question || typeof question !== 'object') fail('missing question object');
  const title = String(question.title ?? '').trim();
  const content = String(question.content ?? '').trim();
  if (title.length < 3 || title.length > 160) fail('question title must be 3-160 characters');
  if (content.length < 10 || content.length > 5000) fail('question content must be 10-5000 characters');
  if (/[\u0000-\u001f\u007f]/.test(title + content)) fail('question contains control characters');
  const topic = topicsFile.topics.find((t) => t.id === String(question.topicId ?? ''));
  if (!topic) fail(`unknown topic "${question.topicId}"`);
  const tags = question.tags ?? [];
  if (!Array.isArray(tags) || tags.length > 8 || tags.some((t) => typeof t !== 'string' || t.length > 30)) {
    fail('tags must be ≤8 strings of ≤30 chars');
  }
  const images = question.images ?? [];
  if (!Array.isArray(images) || images.length > 4 || images.some((u) => !URL_RE.test(String(u)))) {
    fail('images must be ≤4 https URLs');
  }
  if (questionsFile.questions.some((q) => q.id === question.id)) {
    // Idempotent redelivery — the ask modal retries on flaky networks.
    emitSummary(`consult_question id=${question.id} already committed`);
    process.exit(0);
  }
  if (questionsFile.questions.length >= 5000) fail('question cap (5000) reached');
  const nowIso = new Date().toISOString();
  const record = {
    id: String(question.id ?? `q-${crypto.randomBytes(6).toString('hex')}`).slice(0, 40),
    authorId,
    topicId: topic.id,
    topicName: topic.name ?? topic.label ?? '',
    title,
    content,
    tags: tags.map((t) => String(t).trim()).filter(Boolean),
    images: images.length ? images : undefined,
    createdAt: validIso(question.createdAt, nowIso),
    upvotes: 1,
    downvotes: 0,
    answers: [],
    answersCount: 0,
    viewsCount: 1,
  };
  questionsFile.questions.unshift(record);
  saveJSON('consults/questions.json', questionsFile);
  const version = refreshManifest('consults/questions.json', questionsFile.questions.length);
  emitSummary(`consult_question id=${record.id} topic=${record.topicId} author=${authorId} version=${version}`);
  process.exit(0);
}

/* -------------------------- consult_answer -------------------------------- */
if (payload.consultAnswer) {
  const { questionId, authorId, answer } = payload.consultAnswer;
  if (!userExists(authorId)) fail(`authorId ${authorId} is not a registered user`);
  requireWriteSig(payload, authorId, 'consult_answer');
  if (!answer || typeof answer !== 'object') fail('missing answer object');
  const content = String(answer.content ?? '').trim();
  if (content.length < 1 || content.length > 3000) fail('answer must be 1-3000 characters');
  if (/[\u0000-\u001f\u007f]/.test(content)) fail('answer contains control characters');
  const pearls = answer.pearls ?? [];
  if (!Array.isArray(pearls) || pearls.length > 6 || pearls.some((p) => typeof p !== 'string' || p.length > 160)) {
    fail('pearls must be ≤6 strings of ≤160 chars');
  }
  const existing = questionsFile.questions.find((q) => q.id === String(questionId ?? ''));
  if (!existing) fail(`question ${questionId} does not exist`);
  existing.answers ??= [];
  if (existing.answers.length >= 100) fail('answer cap (100) reached for this question');
  if (existing.answers.some((a) => a.id === answer.id)) {
    emitSummary(`consult_answer id=${answer.id} already committed`);
    process.exit(0);
  }
  const nowIso = new Date().toISOString();
  const row = {
    id: String(answer.id ?? `ans-${crypto.randomBytes(6).toString('hex')}`).slice(0, 40),
    authorId,
    content,
    pearls: pearls.length ? pearls.map(String) : undefined,
    createdAt: validIso(answer.createdAt, nowIso),
    upvotes: 1,
    downvotes: 0,
    isAcceptedAnswer: false,
  };
  existing.answers.unshift(row);
  existing.answersCount = existing.answers.length;
  saveJSON('consults/questions.json', questionsFile);
  const version = refreshManifest('consults/questions.json', questionsFile.questions.length);

  // Notify the asker when someone else answers.
  if (existing.authorId && existing.authorId !== authorId) {
    notify('comment', existing.id, 'answered your consult question', authorId, nowIso);
  }
  emitSummary(`consult_answer id=${row.id} question=${questionId} author=${authorId} version=${version}`);
  process.exit(0);
}

fail('no consultQuestion or consultAnswer object in payload');
