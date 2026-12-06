#!/usr/bin/env node
/**
 * Burst guard for the repository_dispatch write bridge — runs BEFORE any
 * ingest tool. The dispatch trigger token ships in the public client bundle,
 * so anyone can pull it; this gate caps how many events the queue will
 * actually process per 10-minute window and per day. State is committed
 * (ingest-state.json), and the workflow's concurrency group serializes runs,
 * so the ring buffer is race-free.
 *
 * A rejected event exits 1 at this step: no tool runs, nothing commits, and
 * the run ends in seconds — flooding yields ~25 real writes / 10min and a
 * pile of fast-failed runs. Revoking/rotating the trigger token stops a
 * flood instantly.
 */
import {
  fail, loadJSON, saveJSON, exists, refreshManifest, emitSummary,
} from './lib/dbkit.js';

const REL = 'ingest-state.json';
const WINDOW_MS = 10 * 60 * 1000;
const MAX_PER_WINDOW = 25;
const MAX_PER_DAY = 300;

const state = exists(REL) ? loadJSON(REL) : { recent: [], day: '', dayCount: 0 };
const now = Date.now();
const today = new Date().toISOString().slice(0, 10);
if (state.day !== today) { state.day = today; state.dayCount = 0; }

state.recent = (Array.isArray(state.recent) ? state.recent : [])
  .filter((ts) => {
    const t = Date.parse(ts);
    return Number.isFinite(t) && now - t < WINDOW_MS;
  });

if (state.recent.length >= MAX_PER_WINDOW) {
  fail(`rate guard: ${MAX_PER_WINDOW} write events per 10 minutes exceeded — slow down (this is the exposed trigger token's blast radius)`);
}
if (state.dayCount >= MAX_PER_DAY) {
  fail('rate guard: 300 write events per day exceeded');
}

state.recent.push(new Date(now).toISOString());
state.dayCount += 1;
saveJSON(REL, state);
refreshManifest(REL, 1);
emitSummary(`rate guard ok — ${state.recent.length}/${MAX_PER_WINDOW} in window, ${state.dayCount}/${MAX_PER_DAY} today`);
