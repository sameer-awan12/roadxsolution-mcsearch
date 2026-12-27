<p align="center"><img src="roadxsolutions-logo.jpg" alt="RoadXSolutions logo" width="420"></p>

# RoadxSolution-mcsearch

A standalone, deployable copy of the TSS MC-scanning dispatcher dashboard
(`tss-qdyl.onrender.com`), rebuilt from a read-only reverse-engineering
exploration. It scans FMCSA MC-number ranges **live against SAFER**
(safer.fmcsa.dot.gov), keeps authorised carriers whose cargo matches the
selected types, and gives call lists, notes and pickup-line scripts.

Branded **RoadxSolution-mcsearch** everywhere. Not "Truck Services Solutions"
(the source app's name).

## Features

- **Sign Up / Log In**. Email + username + password (hashed with Werkzeug,
  never stored plain; minimum 8 characters). Signup is open, but it never
  creates an admin. On a fresh database with no admin, the site opens
  the first run setup page and the owner creates the admin account
  there. The admin can also be seeded from the `ROAD_ADMIN_EMAIL` /
  `ROAD_ADMIN_PASSWORD` environment variables at startup, and then
  the setup page never appears (see "Security" below). Sessions via Flask session cookie
  (HttpOnly, Secure, SameSite=Lax); changing a password signs out every
  other session, and logging out signs out every device.
- **Forgot password**. User requests a reset and gets a one-time code.
  Codes are stored hashed, so nobody can read a live code back. The admin
  can also set any user's password directly.
- **Admin page** (admin only). All signed-up users (signup date, last
  login, login count), login-activity feed, password reset requests.
- **Dashboard**. MC-range scan (Start/End MC), Start/Stop, live progress
  (checked, qualified, retrying, elapsed, time left, speed, status), live log
  (latest 25), Download CSV, cargo-type guide, pickup-line card. The scan
  runs as a server-side background thread, so it keeps going across page
  loads.
- **Live SAFER checks**. Each MC's Company Snapshot is fetched live and
  parsed (legal name, DBA, entity type, authority status, cargo carried,
  address, city, state, phone, power units). Classified as:
  `Qualified` / `Not Found` / `Skipped: Not authorized` /
  `Skipped: Record inactive` / `Skipped: Cargo mismatch`. A failed check
  is never a final Error. It waits in the retry queue and is checked
  again until SAFER answers or the user stops the scan.
- **Qualified Carriers**. Search, state filter, cargo filter, **commodity
  filter**, sort, CSV export, star/save, call-status tracking
  (Call / Call Back / Do Not Call).
- **Commodity filter**. Select a commodity (e.g. **Electronics**) and see
  the MCs of carriers whose trucks haul it, using the equipment→commodity
  mapping in `commodity.py` matched against each carrier's SAFER cargo.
- **Motus Search / Motus Register**. Paste USDOT numbers; each is checked
  live against SAFER with the same rules. (There is no public FMCSA
  AuthHist / Daily Register feed, so pasted USDOTs are the input.)
- **Restarted Carriers**. Carriers seen NOT AUTHORIZED in an earlier check
  and AUTHORIZED in a later check, from this app's own check history.
- **Saved MCs** (starred), **Notes** (MC, title, text, tags, priority,
  reminder date), **Pickup Lines** (category chips + copy), **Scan History**,
  **Waiting Checks** with automatic retry, **Reports** (totals, qualification rate, cargo
  tallies, top states, 14-day activity), **Settings** (scanner defaults,
  cargo types, theme, notifications, export data, delete account), **About**.

## Honest differences from the original

- Motus date-range register/AuthHist pulls have no public FMCSA feed, so
  those pages check USDOT numbers you paste (same live SAFER check).
- Restarted Carriers is detected from this site's own check history.
- Scan speed: checks run in parallel (10 workers by default) and rotate
  through proxies, like the original. Measured ~205 checks/min direct
  locally (was ~1 check/sec sequential). The original's ~400/min uses
  proxies too; ours falls back to direct fetching when no proxy works.
- Qualification rule here is transparent: AUTHORIZED for-hire carrier whose
  cargo matches a selected type. The original had an extra, undisclosed
  server-side check (some authorised + general-freight carriers were
  qualified:false there).

## Run locally

```bash
cd roadxsolution-mcsearch
python3 -m venv.venv && source.venv/bin/activate
pip install -r requirements.txt
python app.py
# open http://127.0.0.1:5000. Sign Up to create a normal account.
# To get an admin account locally, set ROAD_ADMIN_EMAIL and
# ROAD_ADMIN_PASSWORD before starting (see "Security" below).
```

Optional env vars: `PORT` (default 5000), `SECRET_KEY` (set a long random
value in production. If unset, a random key is generated for that process
only and sessions will not survive a restart), `ROAD_DB_PATH` (SQLite file
location), `ROAD_ADMIN_EMAIL` / `ROAD_ADMIN_PASSWORD` (seed the admin
account), `SESSION_COOKIE_SECURE` (`1` by default; set to `0` only for
plain-HTTP local testing), `ROAD_SOCRATA_APP_TOKEN` (free Socrata token. Raises the census and
owner-name lookup limit), `BREVO_API_KEY` + `BREVO_FROM` (send login,
signup and password reset codes through the Brevo HTTPS API. Render
free blocks outbound SMTP, so an HTTPS API is the working email path
there. BREVO_FROM must be a verified sender or domain in Brevo, as a
plain address or "Name <address>"), `RESEND_API_KEY` + `RESEND_FROM`
(the same codes through the Resend HTTPS API, tried after Brevo.
RESEND_FROM must be on a domain verified in Resend), `SENTRY_DSN` (report
unexpected errors to Sentry. Unset means nothing is sent),
`ROAD_SAFER_MAX_CONCURRENT` (global cap on scan, bulk and recheck
SAFER checks running at once, default 20).

Scan speed: a Census pre-filter runs first, pipelined in parallel
batches ahead of the SAFER workers (`ROAD_CENSUS_PARALLEL`, default
3 with a Socrata token and 2 without). Batches of 250 MCs are
looked up in the FMCSA Company Census File (Socrata `az4n-8mr2`) in
one query, MCs census proves cannot qualify (inactive record/authority,
cargo or fleet mismatch) are skipped without a SAFER call, and only
candidates are SAFER-verified (Qualified always needs SAFER). Census
rows are cached in the database for `ROAD_CENSUS_CACHE_TTL` seconds
(default 6 hours), so a repeat scan does not ask Socrata again. Any
census failure/429 falls back to pure SAFER and backs census off for
`ROAD_CENSUS_COOLDOWN` seconds (default 600). Tune with
`ROAD_CENSUS_BATCH` (default 250) or disable with
`ROAD_CENSUS_PREFILTER=0`. Set `ROAD_SOCRATA_APP_TOKEN` (free app token
from data.transportation.gov). Anonymous Socrata throttles hard.
Repeat scans reuse found SAFER records for `ROAD_SCAN_CACHE_TTL`
seconds (default 600; `0` = always live). The pause after each
SAFER check adapts on its own. It shrinks while SAFER answers
cleanly and jumps back up on a block, a server error or a stall
(`ROAD_SAFER_DELAY_MIN`/`_MAX` bound it, `ROAD_SAFER_ADAPTIVE_DELAY=0`
turns it off). A scan check that runs past `ROAD_SAFER_HEDGE_AFTER`
seconds (default 4) is raced against the next egress IP and the
first clean answer wins. `ROAD_SAFER_HEDGE=0` turns hedging off.
Hedging costs an extra SAFER request for that MC, so it only
starts when an attempt is already slow.
Checks then run in a sliding window (workers adapt to the number of
egress IPs, 10-20; `ROAD_SCAN_WORKERS` overrides; a finished check is
replaced immediately) over pooled connections. SAFER rate-limits/blocks a single egress IP
after a burst (~500 fast checks), so egress order matters: scans try
proxies (`ROAD_PROXIES`, comma-separated `http://host:port`, your own
or a paid service; `ROAD_NO_PROXY=1` disables) -> direct -> relays.
A 403/429 cools that one IP down (exponential, capped;
`ROAD_SAFER_COOLDOWN_BASE`/`_MAX` to tune) and the fetch rotates to
the next IP. A check that fails for any reason never becomes a
final Error. The MC waits in the retry queue with a growing wait
(30s, 1m, 2m, then 5m; `ROAD_SCAN_RETRY_BASE`/`_CAP` tune it), the
rest of the scan carries on, and it is tried again until SAFER
answers or the user presses Stop. While it waits, matching Census
facts show as provisional, clearly not Qualified, and the reason
shows in plain words on the dashboard and the Waiting Checks page.
Not Found is a final answer and is never retried. Old error MCs
are rechecked automatically in the background, in batches, when
the Waiting Checks page opens or a scan finishes. Stopping and
resuming never skips an MC (`current_mc` is a contiguous
watermark; a few finished MCs may be re-checked).

### Multiple SAFER relays (extra IPs, free)

Each relay is the tiny forwarder in `cloudflare-worker.js` running on
a different egress IP. Set one relay with `ROAD_SAFER_RELAY_URL`, or
several with `ROAD_SAFER_RELAY_URLS` (comma-separated base URLs, no
trailing slashes; both vars may be set, duplicates are ignored):

```bash
ROAD_SAFER_RELAY_URLS=https://relay1.example.workers.dev,https://relay2.example.workers.dev
```

Relays are tried round-robin so load does not pile onto one IP, and a
relay SAFER blocks is cooled down while the others keep working.
IMPORTANT: each relay must run on a different service/account. Several relays on the same account/egress still share one IP and get
blocked together. Proxies (`ROAD_PROXIES`) also add IPs but are paid.

Relay secret (stops anyone who learns a relay URL from burning its
free quota), in this order so no step breaks the site: (a) deploy the
new app code and Worker file with no secret anywhere; (b) set
`ROAD_RELAY_SECRET` (long random value) in the Render dashboard and
redeploy. The app sends it as `X-Roadx-Relay-Secret`, Workers without
a secret ignore it; (c) set the same value as a `ROAD_RELAY_SECRET`
secret on every relay Worker. From then on missing/wrong headers
get 403. See the header comment in `cloudflare-worker.js`.

## Deploy on Render (free tier)

1. Push this folder to a GitHub repo.
2. In Render: **New → Web Service → Build and deploy from a Git repo**,
   pick the repo. Render detects `render.yaml` (service name
   `roadxsolution-mcsearch`, free plan). Or set it manually:
   - Build command: `pip install -r requirements.txt`
   - Start command: `gunicorn app:app --workers 2 --threads 4 --timeout 120`
   - `SECRET_KEY` is generated by Render (`generateValue: true`).
   - `ROAD_ADMIN_EMAIL` is set in `render.yaml`; set `ROAD_ADMIN_PASSWORD`
     in the Render dashboard (Environment → Add Environment Variable).      never commit the password anywhere.
3. Deploy. The free URL will be
   **https://roadxsolution-mcsearch.onrender.com** (or
   `roadxsolutions-mcsearch.onrender.com` if that name is taken. Rename in
   `render.yaml`).
4. Open the URL and log in with the seeded admin account
   (`ROAD_ADMIN_EMAIL` / `ROAD_ADMIN_PASSWORD`). Regular users sign up
   normally. Signup never creates an admin. A paid custom domain can be
   attached later in Render → Settings → Custom Domain.

> **Free-tier note:** Render's free filesystem is ephemeral. The SQLite
> database (`data/roadx.db`) resets when the service restarts or
> redeploys, so users, scans and notes do not survive a restart. For
> durable storage, attach a Render persistent disk and set `ROAD_DB_PATH`
> to a path on it, or move to a hosted database. Also note the free tier
> sleeps after inactivity, so the first load after a while is slow.

## Security

Fixed 2026-11-21 (audit: `SECURITY_AUDIT.md`, 21 findings. All 21
addressed; re-audit after any big change):

- **Admin takeover (C1):** while the database has no admin, every page
  goes to the first run setup page and whoever completes it becomes
  the admin, so finish setup straight after a database reset. The
  admin can instead be seeded from `ROAD_ADMIN_EMAIL` /
  `ROAD_ADMIN_PASSWORD` at startup, and then setup never appears. The
  admin is never overwritten, signup never creates an admin, and the
  setup page closes for good once an admin exists.
- **Secret key (H4):** no hardcoded fallback. If `SECRET_KEY` is unset a
  random key is generated for that process only (with a loud warning).
- **Rate limits (H1/H2/H3/H5):** login 5/min + 20/hour per IP; reset-code
  guesses 5 per email per 15 min and the live code is invalidated after 5
  failed guesses; public search 30/min per IP, bulk search 10/hour
  (anonymous) or 30/hour (logged in); scans and Motus runs 10 starts per
  user per hour. Over the limit returns HTTP 429.
- **CSRF (M1):** every POST form and fetch call carries a per-session
  token; `SameSite=Lax` is set explicitly.
- **Sessions (M2/M3/M4):** a per-user session version is checked on every
  request and bumped on any password change/reset and on logout, so old
  sessions die immediately (a stolen cookie stops working the moment the
  password changes or the user logs out); sessions are cleared and
  re-created on login (no fixation); the cookie is HttpOnly, Secure (by
  default) and SameSite=Lax.
- **Headers (M5):** `X-Frame-Options: DENY`, `X-Content-Type-Options:
  nosniff`, `Referrer-Policy: no-referrer`, and a restrictive CSP that
  still allows the app's own inline scripts.
- **XSS (M6):** scan-log rows and the commodity note are built with
  escaped values / DOM text nodes, never raw `innerHTML`.
- **Limits (M7):** `MAX_CONTENT_LENGTH` is 10 MB; usernames, passwords and
  note fields have length caps.
- **Proxy (M8):** `ProxyFix` is on, so logged IPs and `is_secure` are the
  real client behind Render's proxy.
- **Dependencies (L1):** Flask 3.1.3, requests 2.33.0, Werkzeug 3.1.9.
- **Small fixes (L2/L4/L5/L6/L7):** the forgot-password page never reveals
  whether an email has an account; anonymous error messages are generic
  (details go to the server log); the one-scan / one-Motus-run check is
  enforced in the database so it holds across both gunicorn workers; the
  officer cache is bounded at 1,000 entries; the admin password field is
  `type="password"`, non-integer user ids no longer 500, the app refuses
  to start with `FLASK_DEBUG` set, and signup respects the Remember-me
  choice; every admin password change and reset-code use is written to an
  audit log shown on the Admin page.

Accepted risks (documented, not fixed. They are inherent to the design):

- **Reset codes are stored hashed**. They are single-use, expire in
  1 hour, and are invalidated after 5 failed guesses.
- **Rate limits are in process memory**. With 2 gunicorn workers an
  attacker gets twice the allowance, and limits reset on restart.
- **Free-tier SQLite is ephemeral**. After a restart the admin is
  re-seeded from the env vars, but users, scans and notes are gone
  unless a persistent disk / hosted database is attached.

## Project layout

```
app.py            Flask app: routes, auth, scan/motus background engines
safer.py          Live SAFER fetch + parse + classify
commodity.py      Equipment→commodity mapping + cargo-keyword matching
pickup_lines.py   Pickup-line library
db.py             SQLite schema + connection helper
templates/        Jinja pages (base sidebar layout + one per page)
static/style.css  Original-style design (white sidebar, orange accents)
requirements.txt  Flask, gunicorn, requests, beautifulsoup4
Procfile          gunicorn entrypoint
render.yaml       Render free-plan service definition
```
