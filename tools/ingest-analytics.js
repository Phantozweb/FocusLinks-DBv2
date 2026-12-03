#!/usr/bin/env node
/**
 * Ingest per-user analytics events into FocusLinks-DBv2.
 *
 * Called by .github/workflows/db-ingest.yml with $PAYLOAD_JSON (env) or file arg:
 *   { "v": 1, "source": "focuslinks-web",
 *     "analyticsEvents": [ { "id": "doc-…", "day": "2026-12-03",
 *                            "metric": "profileViews", "delta": 1 }, … ] }
 *
 * Design: the DB stores DAILY AGGREGATE COUNTERS per user (never event-level
 * data, never who viewed whom) in analytics/usr_<sha8(id)>.json. Deltas are
 * clamped (1–5 per event, ≤500/day/metric) and days older than 120 are pruned,
 * so even a hostile token can only nudge public counters within bounds.
 */
import fs from 'node:fs';
import {
  fail, idSha8, loadJSON, saveJSON, exists, userExists, refreshManifest, emitSummary,
} from './lib/dbkit.js';

const METRICS = new Set(['profileViews', 'postViews', 'searchAppearances', 'engagements']);
const MAX_EVENTS = 50;
const DAY_CAP = 500;
const RETENTION_DAYS = 120;

const raw = process.argv[2] ? fs.readFileSync(process.argv[2], 'utf-8') : process.env.PAYLOAD_JSON;
if (!raw) fail('no payload (set PAYLOAD_JSON or pass a file path)');
let payload;
try { payload = JSON.parse(raw); } catch { fail('payload is not valid JSON'); }
if (payload?.v !== 1 || payload.source !== 'focuslinks-web') fail('unsupported envelope (expected v:1, focuslinks-web)');
const events = payload.analyticsEvents;
if (!Array.isArray(events) || events.length === 0 || events.length > MAX_EVENTS) {
  fail(`analyticsEvents must be an array of 1–${MAX_EVENTS} events`);
}

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const today = new Date();
const iso = (d) => d.toISOString().slice(0, 10);
const yesterday = new Date(today.getTime() - 86_400_000);
const tomorrow = new Date(today.getTime() + 86_400_000);
const allowedDays = new Set([iso(today), iso(yesterday), iso(tomorrow)]);

const files = new Map(); // id -> record
let touched = 0;

for (const ev of events) {
  const id = String(ev?.id ?? '');
  if (!/^doc-[0-9a-f]{8}$/.test(id)) fail(`event id "${id}" must match doc-<8 hex>`);
  if (!userExists(id)) fail(`analytics id ${id} is not a registered user`);
  if (!DAY_RE.test(String(ev?.day ?? '')) || !allowedDays.has(ev.day)) fail(`event day "${ev?.day}" must be today/±1 day (YYYY-MM-DD)`);
  if (!METRICS.has(ev?.metric)) fail(`unknown metric "${ev?.metric}" (${[...METRICS].join(', ')})`);
  const delta = ev?.delta;
  if (!Number.isInteger(delta) || delta < 1 || delta > 5) fail('delta must be an integer 1–5 (counters move in small clamped steps)');

  const FILE = `analytics/usr_${idSha8(id)}.json`;
  let record = files.get(FILE);
  if (!record) {
    record = exists(FILE)
      ? loadJSON(FILE)
      : { schema: 'focuslinks.analytics/1', id, updatedAt: new Date().toISOString(), days: {}, totals: Object.fromEntries([...METRICS].map((m) => [m, 0])) };
  }
  record.days[ev.day] ??= Object.fromEntries([...METRICS].map((m) => [m, 0]));
  const bucket = record.days[ev.day];
  bucket[ev.metric] = Math.min(DAY_CAP, bucket[ev.metric] + delta);

  // prune days outside retention
  const cutoff = new Date(today.getTime() - RETENTION_DAYS * 86_400_000).toISOString().slice(0, 10);
  for (const day of Object.keys(record.days)) {
    if (day < cutoff) delete record.days[day];
  }
  for (const totalsKey of METRICS) {
    record.totals[totalsKey] = Object.values(record.days).reduce((sum, d) => sum + (d[totalsKey] || 0), 0);
  }
  record.updatedAt = new Date().toISOString();
  files.set(FILE, record);
  touched++;
}

let last = null;
for (const [file, record] of files) {
  saveJSON(file, record);
  last = refreshManifest(file, Object.keys(record.days).length);
}
emitSummary(`analytics events=${touched} files=${files.size} version=${last}`);
