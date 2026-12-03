# FocusLinks-DBv2

The file-based public database for **FocusLinks v2** — the verified, peer-only network for the entire eye care ecosystem.

The database **is this repository**: collections live as plain JSON files, git history is the version log, and GitHub's CDN (raw.githubusercontent.com / jsDelivr) is the query layer. The FocusLinks app fetches these files at runtime and also ships a bundled mirror (`public/db/`, synced from this repo) so the app works offline and during development.

## Why a file-based DB on GitHub?

- **Zero infrastructure** — no servers, no keys, no egress bills.
- **Fastest retrieval** — one small JSON file per collection, `index.json` maps for O(1) lookups, served from GitHub's Fastly edge or jsDelivr.
- **Versioning & audit for free** — every write is a reviewable commit; `db.manifest.json` pins content hashes per release.
- **Client-friendly** — plain `fetch()` + `localStorage` caching keyed by manifest version; no query round-trips, no loading spinners on warm cache.

## Layout

```
db.manifest.json          release manifest: version + sha256 per file (fetched first, tiny)
db.config.json            database configuration (auth scheme, retrieval order)
users/                    credentials + identity (bcrypt cost-12; email stored ONLY as sha256)
  index.json                sha256(lower(email)) -> { id, file }
  usr_<8hex>.json           one record per user
directory/members.json    public professional profiles (24 seed members, 12 ecosystem roles)
posts/                    items.json + index.json (byAuthor lookup)
stories/, circles/, notifications/, events/
consults/                 topic categories, topics, questions (+ answers)
community/                courses, notes, audiobooks, podcasts, webinars, labs, resources, stats
taxonomy/                 ecosystem roles, directory filters, ecosystem stats
leaderboard/seed.json     snapshot seed (derived ranking data)
media/                    images referenced by profiles (avatar/banner)
tools/                    validate.js · build-index.js · generate-credentials.js · merge-registration.js
.github/workflows/        CI: validate on every push
```

## Collections

| Path | Records | Notes |
| --- | --- | --- |
| `directory/members.json` | 24 | Full `DoctorProfile` records; `membershipId` assigned at migration for members that lacked one |
| `posts/items.json` | 12 | Normalized: embedded author object → `authorId` ref |
| `stories/stories.json` | 6 | author → `authorId` |
| `circles/*.json` | 6 circles · 3 threads · 6 messages | channels embedded in circles |
| `consults/*.json` | 6 categories · 22 topics · 21 questions (+28 answers) | authors → `authorId` |
| `community/*.json` | 8 courses · 8 notes · 6 audiobooks · 6 webinars · 6 labs · 8 resources · podcasts (300-episode FocusCast catalog) | `instructorId` / `authorId` / `speakerIds` / `leadId` added where resolvable |
| `users/index.json` | 24 seed users | bcrypt cost-12 credentials; **no raw emails** |
| `leaderboard/seed.json` | 462 | deterministic snapshot; will move to server-side aggregation as activity becomes real |

Legacy fields kept for schema compatibility: `distanceMiles`, `peerConcordance` (unused by the current profile UI).

**Known data integrity note:** the seed dataset contains references to a "Dr. Elena Vance" who has no directory profile (event speaker, comment author). These references are stored honestly as `speakerId: null` / unresolved refs rather than fabricating a profile. Assign her a profile or re-point the references in a future commit.

## Retrieval

The app resolves files in this order:

1. **Remote manifest** (`https://raw.githubusercontent.com/<owner>/FocusLinks-DBv2/main/db.manifest.json`, ~3s timeout) → if its `version` differs from the cached one, re-fetch changed collections from the same base URL.
2. **Bundled mirror** (`<BASE_URL>db/…`) — the same files synced into the app repo at build time; always available, works offline.
3. **localStorage cache** keyed by `<manifest.version>:<path>` — warm visits render with zero network.

Images stored as `media/…` resolve against the bundled mirror (`<BASE_URL>db/media/…`). Absolute https URLs (e.g. Unsplash) are used as-is.

## Auth model (forms-based, bcrypt)

- No Google/OAuth. Login = email + password form.
- Lookup: `sha256(lower(email))` → `users/index.json` → user record → `bcrypt.compare`.
- **bcrypt cost 12**; hashes tolerate public storage better than plaintext, but see Risks below.
- **Raw emails are never stored** — only their SHA-256. Public exposure of the index does not leak addresses.
- **Static-host reality:** a GitHub Pages app cannot write to a repo by itself, so signups are generated client-side into a *pending registration* (kept in the browser + exportable JSON). Two paths land it here:
  - **Automated — write bridge (default):** the app POSTs the envelope to the GitHub `repository_dispatch` API with a PAT held in an env var, and the `Ingest registration` Action validates + commits it (see next section).
  - **Manual fallback:** export the registration file and merge it locally:
    `node tools/merge-registration.js registration.json` — validates, writes `users/`, rebuilds the index; commit & push.

## Write bridge (GitHub Actions + PAT)

The public-DB "loophole", used deliberately: a **PAT in an env var** lets the browser trigger the
[`ingest-registration`](.github/workflows/ingest-registration.yml) workflow via `repository_dispatch`,
and the **Action does the writing** with its own `GITHUB_TOKEN`.

- **Envelope (privacy-preserving by design):** `{ v:1, source:"focuslinks-web", registration:{ emailDomain, emailSha, displayName, roleId?, membershipId?, avatar?, credential{bcrypt cost-12 hash}, … } }`
  — the **raw email and the plaintext password never leave the device** (a payload containing an `email` or `password` field is rejected outright).
- **Hard gates in `tools/ingest-registration.js`:** anti-tempmail blocklist (`taxonomy/disposable-email-domains.json` — exact + subdomain + pattern matching), sha256 email-keying format, bcrypt cost-12 hash format, profile-id / membership-id uniqueness against the directory and existing users, schema-validated record. The workflow then re-runs `tools/validate.js` before committing — only clean registrations reach `users/`.
- **Rate/abuse notes:** every dispatch consumes one Action run and every commit is public git history (revertable). A leaked write token can at worst pollute this one public DB with garbage that fails validation. Scope the PAT to this repo (Contents: Read & Write) and rotate it freely — the app reads it from `VITE_DB_WRITE_TOKEN`, so rotation needs no code change.
- **Anti-tempmail:** disposable providers are blocked twice — client-side pre-check in the signup page (instant inline feedback) and the CI hard gate above. The canonical list lives in `taxonomy/disposable-email-domains.json`; the app bundles a synced copy (`src/lib/auth/disposable-domains.json`). Extend the taxonomy file and re-sync to update both.

### Seed credentials (demo)

All 24 seed users share the demo password `FocusLinks#2026`. Example emails: `doc-sirenjeev@focuslinks.dev`, `doc-marcus-chen@focuslinks.dev`, `doc-amara-thorne@focuslinks.dev` (pattern: `<member-id>@focuslinks.dev`).

> **Rotate before real launch:** replace seed records via `tools/generate-credentials.js` with real emails + unique passwords.

### Risks of public bcrypt storage (honest assessment)

bcrypt is one-way, but a public repo lets anyone mount an *offline dictionary attack* against every hash simultaneously. Mitigations in place: cost 12, strong password policy in the app, no personal data beyond display name, throttled client attempts, and hashed email keying. This is acceptable for a demo/seed dataset — for real users, move credentials to a private store and keep this repo's `users/` empty or removed.

## Tools

| Command | Purpose |
| --- | --- |
| `node tools/validate.js` | Full integrity gate: JSON parse, manifest sha256/bytes match, index↔records consistency, bcrypt format, raw-email leak scan, ref checks (CI runs this on every push) |
| `node tools/build-index.js` | Rebuild `users/index.json` from disk |
| `node tools/generate-credentials.js in.json` | Create a user record (raw email/password in memory only) |
| `node tools/merge-registration.js reg.json` | Merge an app-exported registration |
| `node tools/ingest-registration.js` | Same gates as the merge tool but for the CI write bridge (`PAYLOAD_JSON` env or file arg); hash-only, no raw email/password |

## Syncing to the app

```bash
# from the Focuslinks---v2 repo
bash scripts/sync-db-to-app.sh     # copies collections + media into public/db/
```

## Rebuilding the seed from app data

```bash
# from the Focuslinks---v2 repo
node scripts/build-focuslinks-db.mjs   # regenerates the whole repo from src data modules
```

## License

MIT — see [LICENSE](LICENSE).
